"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { api } from "../lib/api";

interface GraphNode { id: string; kind: string; label: string; meta?: string; }
interface GraphEdge { from: string; to: string; label: string; }
interface CheckItem { id: string; step: string; done: boolean; }

const KIND_COLOR: Record<string, string> = {
  actor: "#f97316", ip: "#38bdf8", resource: "#a855f7", rule: "#eab308", incident: "#f43f5e",
};

export function IncidentAttackGraph({ orgId, incidentId }: { orgId: string; incidentId: string }) {
  const [graph, setGraph] = useState<{ nodes: GraphNode[]; edges: GraphEdge[]; kill_chain_stages: string[]; triage_checklist: CheckItem[]; incident?: any } | null>(null);
  const [draft, setDraft] = useState<string>("");
  const [fpReason, setFpReason] = useState("");
  const [msg, setMsg] = useState("");

  async function load() {
    const r = await api<any>("GET", `/api/v1/organisations/${orgId}/incidents/${incidentId}/attack-graph`);
    if (r.ok && r.data) setGraph(r.data);
  }
  useEffect(() => { void load(); }, [orgId, incidentId]);

  async function toggleCheck(itemId: string) {
    if (!graph) return;
    const next = graph.triage_checklist.map((i) => i.id === itemId ? { ...i, done: !i.done } : i);
    setGraph({ ...graph, triage_checklist: next });
    await api("PATCH", `/api/v1/organisations/${orgId}/incidents/${incidentId}/triage-checklist`, { items: next });
  }

  async function markFalsePositive(e: React.FormEvent) {
    e.preventDefault();
    if (!fpReason.trim()) return;
    const r = await api("POST", `/api/v1/organisations/${orgId}/incidents/${incidentId}/false-positive`, {
      false_positive: true, reason: fpReason.trim(),
    });
    if (r.ok) { setMsg("Incident marked as false positive and recorded for rule tuning."); setFpReason(""); load(); }
  }

  async function draftAi(kind: "custom_rule" | "code_fix") {
    const r = await api<any>("POST", `/api/v1/organisations/${orgId}/ai/draft-remediation`, {
      kind, incident_id: incidentId, framework: "express",
    });
    if (r.ok && r.data) setDraft(JSON.stringify(r.data, null, 2));
  }

  if (!graph) return null;

  return (
    <div className="card" style={{ marginBottom: 16 }}>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
        <h2 style={{ margin: 0 }}>Attack Graph, Kill-Chain &amp; Triage Checklist</h2>
        <div className="row" style={{ gap: 6 }}>
          <button type="button" className="sec" onClick={() => draftAi("custom_rule")}>AI Draft Custom Rule</button>
          <button type="button" className="sec" onClick={() => draftAi("code_fix")}>AI Draft Code Fix</button>
        </div>
      </div>

      {msg && <p className="okm">{msg}</p>}

      {graph.kill_chain_stages.length > 0 && (
        <div className="row" style={{ gap: 6, marginTop: 8, flexWrap: "wrap" }}>
          <span className="muted" style={{ fontSize: 12 }}>Kill-Chain Stages:</span>
          {graph.kill_chain_stages.map((s) => <span key={s} className="badge" style={{ borderColor: "#f97316" }}>{s}</span>)}
        </div>
      )}

      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 12 }}>
        {graph.nodes.map((n) => (
          <div key={n.id} style={{ border: `1px solid ${KIND_COLOR[n.kind] ?? "#64748b"}`, borderRadius: 8, padding: "6px 10px", fontSize: 12 }}>
            <span className="badge" style={{ background: KIND_COLOR[n.kind], color: "#fff", marginRight: 6 }}>{n.kind}</span>
            {n.kind === "actor"
              ? <Link href={`/app/${orgId}/actors/${encodeURIComponent(n.label)}`}><strong>{n.label}</strong></Link>
              : <strong>{n.label}</strong>}
            {n.meta && <span className="muted"> · {n.meta}</span>}
          </div>
        ))}
      </div>

      {graph.edges.length > 0 && (
        <div style={{ marginTop: 10, fontSize: 12 }} className="muted">
          {graph.edges.slice(0, 12).map((e, i) => (
            <div key={i}><code>{e.from.split(":")[1]}</code> → <em>{e.label}</em> → <code>{e.to.split(":")[1]}</code></div>
          ))}
        </div>
      )}

      <div className="grid2" style={{ marginTop: 14, gap: 12 }}>
        <div>
          <h3 style={{ marginTop: 0, fontSize: 14 }}>Interactive Triage Checklist</h3>
          {graph.triage_checklist.map((item) => (
            <label key={item.id} className="row" style={{ gap: 8, alignItems: "center", fontSize: 13, marginBottom: 6 }}>
              <input type="checkbox" checked={item.done} onChange={() => toggleCheck(item.id)} style={{ width: "auto" }} />
              <span style={{ textDecoration: item.done ? "line-through" : undefined }}>{item.step}</span>
            </label>
          ))}
        </div>
        <div>
          <h3 style={{ marginTop: 0, fontSize: 14 }}>False-Positive Feedback</h3>
          <form onSubmit={markFalsePositive} className="row" style={{ gap: 6 }}>
            <input placeholder="Reason (e.g. scheduled load test)" value={fpReason} onChange={(e) => setFpReason(e.target.value)} minLength={3} required />
            <button type="submit" className="sec">Mark False Positive</button>
          </form>
        </div>
      </div>

      {draft && (
        <pre style={{ marginTop: 12, padding: 10, borderRadius: 8, overflowX: "auto", fontSize: 12, background: "var(--elev)" }}>
          <code>{draft}</code>
        </pre>
      )}
    </div>
  );
}
