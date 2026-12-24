"use client";
import { useEffect, useState, use } from "react";
import Link from "next/link";
import { api, errMsg } from "../../../../../lib/api";
import { Sparkles } from "lucide-react";
import { AppShell } from "../../../../../components/AppShell";
import { IncidentAttackGraph } from "../../../../../components/IncidentAttackGraph";
import {
  ActionLink,
  PageHeader,
  SeverityBadge,
  StatusBadge,
  StatusBanner,
} from "../../../../../components/ui/Primitives";

export default function IncidentDetail({ params }: { params: Promise<{ orgId: string; id: string }> }) {
  const { orgId, id } = use(params);
  const base = `/api/v1/organisations/${orgId}/incidents/${id}`;
  const [data, setData] = useState<any>(null);
  const [invs, setInvs] = useState<any[]>([]);
  const [report, setReport] = useState<any>(null);
  const [copAnswer, setCopAnswer] = useState<any>(null);
  const [proposals, setProposals] = useState<any[]>([]);
  const [exported, setExported] = useState<any>(null);
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");

  async function load() {
    const r = await api("GET", base);
    if (r.status === 401) { location.href = "/signin"; return; }
    if (!r.ok) { setErr(errMsg(r)); return; }
    setData(r.data);
    const pr = await api("GET", `/api/v1/organisations/${orgId}/responses`);
    if (pr.ok) setProposals((pr.data.proposals ?? []).filter((x: any) => x.incident_id === id));
    const ir = await api("GET", `${base}/investigations`);
    if (ir.ok) {
      setInvs(ir.data.investigations ?? []);
      const done = ir.data.investigations?.find((x: any) => x.status === "completed");
      if (done) {
        const det = await api("GET", `/api/v1/organisations/${orgId}/investigations/${done.id}`);
        if (det.ok) setReport(det.data.report);
      }
    }
  }
  useEffect(() => { load(); }, []);

  async function startInvestigation() {
    setErr("");
    const r = await api("POST", `${base}/investigations`, {});
    if (r.ok) { setNote("Investigation queued."); load(); } else setErr(errMsg(r));
  }

  async function askCopilot(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr("");
    const f = new FormData(e.currentTarget);
    const r = await api("POST", `${base}/copilot/messages`, { question: f.get("question") });
    if (r.ok) setCopAnswer(r.data); else setErr(errMsg(r));
  }

  async function proposeRevoke(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr("");
    const f = new FormData(e.currentTarget);
    const r = await api("POST", `/api/v1/organisations/${orgId}/responses`, {
      incident_id: id, action: "session.revoke", target_type: "demo_session", target_id: f.get("target_id"),
    });
    if (r.ok) { setNote("Response proposal created."); load(); } else setErr(errMsg(r));
  }

  async function rejectProp(propId: string, version: number) {
    const r = await api("POST", `/api/v1/organisations/${orgId}/responses/${propId}/reject`, { reason: "Rejected via UI review", version });
    if (r.ok) { setNote("Proposal rejected."); load(); } else setErr(errMsg(r));
  }

  async function generateReport() {
    setErr("");
    const r = await api("POST", `${base}/reports`, {});
    if (r.ok) { setExported(r.data); setNote("Report generated."); } else setErr(errMsg(r));
  }

  async function comment(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr("");
    const f = new FormData(e.currentTarget);
    const r = await api("POST", `${base}/comments`, { body: f.get("body") });
    if (r.ok) { (e.currentTarget as HTMLFormElement).reset(); load(); } else setErr(errMsg(r));
  }

  async function resolve(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr("");
    const f = new FormData(e.currentTarget);
    const r = await api("POST", `${base}/resolve`, {
      status: f.get("status"), rationale: f.get("rationale"), version: data.incident.version,
    });
    if (r.ok) { setNote("Incident updated."); load(); } else setErr(errMsg(r));
  }

  async function reopen() {
    const rationale = prompt("Reason for reopening:");
    if (!rationale || rationale.length < 3) return;
    const r = await api("POST", `${base}/reopen`, { rationale, version: data.incident.version });
    if (r.ok) { setNote("Incident reopened."); load(); } else setErr(errMsg(r));
  }

  if (err && !data) return <p role="alert" className="err">{err}</p>;
  if (!data) return <p>Loading…</p>;
  const { incident, alerts, history, comments } = data;
  const closed = ["resolved", "false_positive", "benign"].includes(incident.status);

  return (<AppShell orgId={orgId}>
    <PageHeader
      breadcrumbs={[
        { label: "Overview", href: `/app/${orgId}` },
        { label: "Incidents" },
        { label: incident.title },
      ]}
      title={incident.title}
      badge={
        <div className="btn-group">
          <SeverityBadge severity={incident.severity} />
          <StatusBadge status={incident.status} />
          <span className="badge badge-neutral">v{incident.version}</span>
        </div>
      }
      subtitle={incident.closure_rationale ? `Closure rationale: ${incident.closure_rationale}` : undefined}
      actions={
        <Link
          href={`/app/${orgId}/copilot?scope=incident&incidentId=${id}&prompt=${encodeURIComponent(`Analyse incident "${incident.title}", summarise observed facts, unknowns, and containment options.`)}`}
          className="btn"
        >
          <Sparkles size={14} aria-hidden="true" />
          <span>Open in AI Copilot</span>
        </Link>
      }
    />
    {note && <StatusBanner tone="success" role="status">{note}</StatusBanner>}
    {err && <StatusBanner tone="error" role="alert">{err}</StatusBanner>}

    <h2>Correlated Alerts ({alerts.length})</h2>
    <div className="card">
      <div className="table-wrap">
        <table><thead><tr><th>Rule</th><th>Title</th><th>Severity</th><th>Actor</th></tr></thead><tbody>
          {alerts.map((a: any) => (
            <tr key={a.id}>
              <td><code>{a.rule_id}</code></td>
              <td>{a.title}</td>
              <td><SeverityBadge severity={a.severity} /></td>
              <td>{a.actor_id ? <ActionLink href={`/app/${orgId}/actors/${encodeURIComponent(a.actor_id)}`}><code>{a.actor_id}</code></ActionLink> : "—"}</td>
            </tr>
          ))}
        </tbody></table>
      </div>
    </div>

    {!closed ? (
      <form className="card" onSubmit={resolve}>
        <h3>Close / Resolve Incident</h3>
        <div className="row">
          <div><label htmlFor="st">Outcome</label><select id="st" name="status"><option value="resolved">resolved</option><option value="false_positive">false_positive</option><option value="benign">benign</option></select></div>
          <div><label htmlFor="rat">Rationale</label><input id="rat" name="rationale" required minLength={3} /></div>
          <button>Update status</button>
        </div>
      </form>
    ) : <button className="sec" onClick={reopen}>Reopen incident</button>}

    <h2>Comments</h2>
    <IncidentAttackGraph orgId={orgId} incidentId={id} />
    <div className="card">
      {comments.map((c: any) => <p key={c.id}><b>{c.author_id.slice(0, 8)}</b> ({new Date(c.created_at).toLocaleString()}): {c.body}</p>)}
      <form onSubmit={comment}><label htmlFor="cbody">Add note</label><input id="cbody" name="body" required /><button>Post</button></form>
    </div>

    <h2>AI Investigation</h2>
    <div className="card">
      <button onClick={startInvestigation}>Run AI investigation</button>
      {invs.length > 0 && <p>Latest run: <b>{invs[0].status}</b> ({invs[0].provider} / {invs[0].model})</p>}
      {report && <>
        <p><b>Summary:</b> {report.summary}</p>
        <p><b>Suspected explanation:</b> {report.suspected_explanation ?? "None"}</p>
        <p><b>Citations:</b> {(report.citations ?? []).join(", ")}</p>
      </>}
    </div>

    <h2>Incident Copilot</h2>
    <div className="card">
      <p style={{ marginTop: 0 }}>
        <ActionLink href={`/app/${orgId}/copilot?scope=incident&incidentId=${id}&prompt=${encodeURIComponent(`Analyse incident "${incident.title}", summarise observed facts, unknowns, and containment options.`)}`}>
          Open in full multi-turn AI Copilot
        </ActionLink>
      </p>
      <form onSubmit={askCopilot}><div className="row">
        <div><label htmlFor="q">Question</label><input id="q" name="question" required minLength={2} /></div>
        <button>Ask</button>
      </div></form>
      {copAnswer && <p><b>Answer:</b> {copAnswer.answer} <br /><small>Citations: {(copAnswer.citations ?? []).join(", ")}</small></p>}
    </div>

    <h2>Response Proposals &amp; Reporting</h2>
    <div className="card">
      <form onSubmit={proposeRevoke}><div className="row">
        <div><label htmlFor="target_id">Target demo session ID (session.revoke)</label><input id="target_id" name="target_id" required /></div>
        <button>Propose response</button>
      </div></form>
      {proposals.length > 0 && <table><thead><tr><th>Action</th><th>Target</th><th>Status</th><th>Proposer</th><th /></tr></thead><tbody>
        {proposals.map((p: any) => <tr key={p.id}><td><code>{p.action}</code></td><td><code>{p.target_id}</code></td><td><span className="badge">{p.status}</span></td><td>{p.proposer_kind}</td><td>
          {p.status === "pending_approval" && <button className="sec" onClick={() => rejectProp(p.id, p.version)}>Reject</button>}
        </td></tr>)}
      </tbody></table>}
      <p><button className="sec" onClick={generateReport}>Generate incident report</button></p>
      {exported && <p className="okm">Report ready: <code>{exported.id}</code> ({exported.kind})</p>}
    </div>

    <h2>Timeline</h2>
    <div className="card"><table><thead><tr><th>From</th><th>To</th><th>Note</th><th>Time</th></tr></thead><tbody>
      {history.map((h: any, idx: number) => <tr key={idx}><td>{h.from_status ?? "—"}</td><td>{h.to_status}</td><td>{h.note ?? "—"}</td><td>{new Date(h.created_at).toLocaleString()}</td></tr>)}
    </tbody></table></div>
  </AppShell>);
}
