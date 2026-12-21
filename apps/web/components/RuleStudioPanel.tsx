"use client";
import { useEffect, useState } from "react";
import { api } from "../lib/api";

export function RuleStudioPanel({ orgId }: { orgId: string }) {
  const [customRules, setCustomRules] = useState<any[]>([]);
  const [suppressions, setSuppressions] = useState<any[]>([]);
  const [name, setName] = useState("");
  const [eventType, setEventType] = useState("authorization.denied");
  const [threshold, setThreshold] = useState(3);
  const [severity, setSeverity] = useState("high");
  const [supRuleId, setSupRuleId] = useState("RULE-16");
  const [supReason, setSupReason] = useState("");
  const [supHours, setSupHours] = useState(24);
  const [msg, setMsg] = useState("");

  async function load() {
    const [r, s] = await Promise.all([
      api<{ custom_rules: any[] }>("GET", `/api/v1/organisations/${orgId}/custom-rules`),
      api<{ suppressions: any[] }>("GET", `/api/v1/organisations/${orgId}/suppressions`),
    ]);
    if (r.ok && r.data) setCustomRules(r.data.custom_rules ?? []);
    if (s.ok && s.data) setSuppressions(s.data.suppressions ?? []);
  }
  useEffect(() => { void load(); }, [orgId]);

  async function createRule(e: React.FormEvent) {
    e.preventDefault();
    const r = await api("POST", `/api/v1/organisations/${orgId}/custom-rules`, {
      name, event_type: eventType, threshold_count: Number(threshold), severity, rule_kind: "threshold", window_minutes: 15,
    });
    if (r.ok) { setName(""); setMsg("Custom detection rule created."); load(); }
    else setMsg((r.data as any)?.error?.message ?? "Failed to create custom rule");
  }

  async function dryRun(id: string) {
    const r = await api<{ rule_name: string; would_trigger_count: number }>("POST", `/api/v1/organisations/${orgId}/custom-rules/${id}/dry-run`, {});
    if (r.ok && r.data) setMsg(`Dry-run replay for "${r.data.rule_name}": would have triggered ${r.data.would_trigger_count} time(s) in the past 7 days.`);
  }

  async function addSuppression(e: React.FormEvent) {
    e.preventDefault();
    const r = await api("POST", `/api/v1/organisations/${orgId}/suppressions`, {
      rule_id: supRuleId, reason: supReason, duration_hours: Number(supHours),
    });
    if (r.ok) { setSupReason(""); setMsg("Time-boxed suppression window created."); load(); }
    else setMsg((r.data as any)?.error?.message ?? "Failed to add suppression");
  }

  return (
    <div className="grid2" style={{ marginTop: 16, gap: 16 }}>
      <div className="card">
        <h3>Custom Detection Rule Studio ({customRules.length})</h3>
        {msg && <p className="okm">{msg}</p>}
        <form onSubmit={createRule} className="col" style={{ gap: 8, marginBottom: 12 }}>
          <input placeholder="Rule name (e.g. Repeated Admin Denials)" value={name} onChange={(e) => setName(e.target.value)} required />
          <div className="row" style={{ gap: 6 }}>
            <select value={eventType} onChange={(e) => setEventType(e.target.value)}>
              <option value="authorization.denied">authorization.denied</option>
              <option value="authentication.failure">authentication.failure</option>
              <option value="api.rate_limit_exceeded">api.rate_limit_exceeded</option>
              <option value="api.restricted_endpoint_access">api.restricted_endpoint_access</option>
              <option value="resource.public_shared">resource.public_shared</option>
              <option value="resource.downloaded">resource.downloaded</option>
            </select>
            <input type="number" min={1} value={threshold} onChange={(e) => setThreshold(Number(e.target.value))} style={{ width: 90 }} />
            <select value={severity} onChange={(e) => setSeverity(e.target.value)} style={{ width: 110 }}>
              <option value="low">low</option><option value="medium">medium</option><option value="high">high</option><option value="critical">critical</option>
            </select>
          </div>
          <button type="submit">Create Custom Rule</button>
        </form>
        {customRules.map((cr) => (
          <div key={cr.id} className="row" style={{ justifyContent: "space-between", alignItems: "center", borderTop: "1px solid var(--border)", padding: "6px 0", fontSize: 13 }}>
            <div><strong>{cr.name}</strong> <span className="muted">({cr.event_type} ≥ {cr.threshold_count})</span></div>
            <button type="button" className="sec" onClick={() => dryRun(cr.id)}>Dry-Run 7d</button>
          </div>
        ))}
      </div>

      <div className="card">
        <h3>Time-Boxed Rule Suppressions ({suppressions.length})</h3>
        <form onSubmit={addSuppression} className="col" style={{ gap: 8, marginBottom: 12 }}>
          <div className="row" style={{ gap: 6 }}>
            <input placeholder="Rule ID (e.g. RULE-16)" value={supRuleId} onChange={(e) => setSupRuleId(e.target.value)} required />
            <input type="number" min={1} max={720} value={supHours} onChange={(e) => setSupHours(Number(e.target.value))} style={{ width: 100 }} />
          </div>
          <input placeholder="Reason (e.g. Scheduled load test window)" value={supReason} onChange={(e) => setSupReason(e.target.value)} minLength={3} required />
          <button type="submit" className="sec">Add Maintenance Suppression</button>
        </form>
        {suppressions.map((s) => (
          <div key={s.id} style={{ borderTop: "1px solid var(--border)", padding: "6px 0", fontSize: 12.5 }}>
            <span className="badge">{s.rule_id}</span> {s.reason} <span className="muted">· expires {new Date(s.expires_at).toLocaleString()}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
