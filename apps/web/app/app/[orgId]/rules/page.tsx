"use client";
import { useEffect, useState, use } from "react";
import { api, errMsg } from "../../../../lib/api";
import { AppShell } from "../../../../components/AppShell";
import { RuleStudioPanel } from "../../../../components/RuleStudioPanel";
import { PageHeader, StatusBanner } from "../../../../components/ui/Primitives";

export default function RulesPage({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params);
  const base = `/api/v1/organisations/${orgId}`;
  const [rules, setRules] = useState<any[]>([]);
  const [baselines, setBaselines] = useState<any[]>([]);
  const [anomOnly, setAnomOnly] = useState(false);
  const [envs, setEnvs] = useState<any[]>([]);
  const [envId, setEnvId] = useState("");
  const [msg, setMsg] = useState(""); const [err, setErr] = useState("");

  async function load(selectedEnv?: string, onlyAnom = anomOnly) {
    const apps = (await api("GET", `${base}/applications`)).data?.applications ?? [];
    const allEnvs: any[] = [];
    for (const a of apps) {
      const er = (await api("GET", `${base}/applications/${a.id}/environments`)).data?.environments ?? [];
      for (const en of er) allEnvs.push({ ...en, appName: a.name });
    }
    setEnvs(allEnvs);
    const eid = selectedEnv ?? envId ?? allEnvs[0]?.id ?? "";
    if (eid && !envId) setEnvId(eid);
    const [rr, br] = await Promise.all([
      api("GET", eid ? `${base}/rules?environment_id=${eid}` : `${base}/rules`),
      api("GET", `${base}/analytics/baselines${onlyAnom ? "?anomalous_only=true" : ""}`),
    ]);
    if (rr.status === 401) { location.href = "/signin"; return; }
    setRules(rr.data?.rules ?? []);
    setBaselines(br.data?.baselines ?? []);
  }
  useEffect(() => { load(); }, []);

  async function updateThreshold(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); setMsg("");
    const f = new FormData(e.currentTarget);
    const r = await api("PATCH", `${base}/rule-configurations`, {
      environment_id: envId, rule_id: f.get("rule_id"), threshold: Number(f.get("threshold")), severity: f.get("severity"),
    });
    if (r.ok) { setMsg("Rule configuration updated."); load(envId); } else setErr(errMsg(r));
  }

  return (
    <AppShell orgId={orgId}>
      <PageHeader
        breadcrumbs={[{ label: "Overview", href: `/app/${orgId}` }, { label: "Rules & Analytics" }]}
        title="Detection Rules & Behavioural Analytics (UEBA)"
        subtitle="22 configurable rules mapped to OWASP API Security Top 10 and MITRE ATT&CK, plus per-application Welford statistical actor baselines (identities are never correlated across apps without mapping)."
      />
      {msg && <StatusBanner tone="success" role="status">{msg}</StatusBanner>}
      {err && <StatusBanner tone="error" role="alert">{err}</StatusBanner>}
      {envs.length > 0 && <div className="card">
        <label htmlFor="envsel">Environment</label>
        <select id="envsel" value={envId} onChange={(e) => { setEnvId(e.target.value); load(e.target.value); }}>
          {envs.map((en) => <option key={en.id} value={en.id}>{en.appName} / {en.name} ({en.type})</option>)}
        </select>
      </div>}
      {envId && <form className="card" onSubmit={updateThreshold}><div className="row">
        <div><label htmlFor="rid">Rule</label><select id="rid" name="rule_id">{rules.map((r) => <option key={r.rule_id ?? r.id} value={r.rule_id ?? r.id}>{r.rule_id ?? r.id}: {r.name}</option>)}</select></div>
        <div><label htmlFor="thr">Threshold</label><input id="thr" name="threshold" type="number" min={1} defaultValue={5} required /></div>
        <div><label htmlFor="sev">Severity</label><select id="sev" name="severity"><option>low</option><option value="medium">medium</option><option>high</option><option>critical</option></select></div>
        <button>Save rule config</button>
      </div></form>}
      <div className="card" style={{ overflowX: "auto" }}>
        <h2 style={{ marginTop: 0 }}>Detection Rule Catalogue ({rules.length})</h2>
        <table><thead><tr><th>ID</th><th>Category</th><th>Name</th><th>OWASP API / MITRE ATT&amp;CK</th><th>Severity</th><th>Threshold</th><th>Window (m)</th></tr></thead><tbody>
          {rules.map((r) => (
            <tr key={r.rule_id ?? r.id}>
              <td><code>{r.rule_id ?? r.id}</code></td>
              <td><span className="badge">{r.category ?? "core"}</span></td>
              <td><strong>{r.name}</strong><div className="mut" style={{ fontSize: 12 }}>{r.description}</div></td>
              <td style={{ fontSize: 12 }}>
                {r.owasp_api_ref && <div><code>{r.owasp_api_ref}</code></div>}
                {r.mitre_attack_ref && <div className="mut">{r.mitre_attack_ref}</div>}
              </td>
              <td><span className="badge">{r.severity ?? r.default_severity}</span></td>
              <td>{r.threshold ?? r.default_threshold}</td>
              <td>{r.window_minutes}</td>
            </tr>
          ))}
        </tbody></table>
      </div>
      <div className="card" style={{ overflowX: "auto", marginTop: 16 }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
          <h2 style={{ margin: 0 }}>Behavioural Analytics Baselines ({baselines.length})</h2>
          <label style={{ display: "flex", alignItems: "center", gap: 6, margin: 0, cursor: "pointer" }}>
            <input type="checkbox" checked={anomOnly} onChange={(e) => { setAnomOnly(e.target.checked); load(envId, e.target.checked); }} style={{ width: "auto" }} />
            Anomalies only (z ≥ 3.0)
          </label>
        </div>
        {baselines.length === 0 ? (
          <p className="mut">No actor behavioural baselines recorded yet. Baselines build automatically as per-application telemetry arrives.</p>
        ) : (
          <table>
            <thead><tr><th>Application</th><th>Actor</th><th>Event Type</th><th>Samples</th><th>Mean / hr</th><th>StdDev</th><th>Last Hr</th><th>Z-Score</th><th>Status</th></tr></thead>
            <tbody>
              {baselines.map((b) => (
                <tr key={b.id}>
                  <td>{b.application_name}</td>
                  <td><code>{b.actor_id}</code></td>
                  <td><code>{b.event_type}</code></td>
                  <td>{b.sample_count}</td>
                  <td>{Number(b.mean_hourly_rate).toFixed(2)}</td>
                  <td>{Number(b.stddev_hourly_rate).toFixed(2)}</td>
                  <td>{b.last_hourly_count}</td>
                  <td><strong>{Number(b.last_z_score).toFixed(2)}</strong></td>
                  <td><span className="badge" style={b.is_anomalous ? { borderColor: "var(--bad)", color: "var(--bad)" } : undefined}>{b.is_anomalous ? "anomalous" : "baseline"}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      <RuleStudioPanel orgId={orgId} />
    </AppShell>
  );
}
