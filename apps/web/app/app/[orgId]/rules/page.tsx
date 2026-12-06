"use client";
import { useEffect, useState, use } from "react";
import { api, errMsg } from "../../../../lib/api";
import { AppShell } from "../../../../components/AppShell";

export default function RulesPage({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params);
  const base = `/api/v1/organisations/${orgId}`;
  const [rules, setRules] = useState<any[]>([]);
  const [envs, setEnvs] = useState<any[]>([]);
  const [envId, setEnvId] = useState("");
  const [msg, setMsg] = useState(""); const [err, setErr] = useState("");

  async function load(selectedEnv?: string) {
    const apps = (await api("GET", `${base}/applications`)).data?.applications ?? [];
    const allEnvs: any[] = [];
    for (const a of apps) {
      const er = (await api("GET", `${base}/applications/${a.id}/environments`)).data?.environments ?? [];
      for (const en of er) allEnvs.push({ ...en, appName: a.name });
    }
    setEnvs(allEnvs);
    const eid = selectedEnv ?? envId ?? allEnvs[0]?.id ?? "";
    if (eid && !envId) setEnvId(eid);
    const rr = await api("GET", eid ? `${base}/rules?environment_id=${eid}` : `${base}/rules`);
    if (rr.status === 401) { location.href = "/signin"; return; }
    setRules(rr.data?.rules ?? []);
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
      <h1>Detection Rules &amp; Context</h1>
      <p role="status" className="okm">{msg}</p><p role="alert" className="err">{err}</p>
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
      <div className="card">
        <table><thead><tr><th>ID</th><th>Name</th><th>Severity</th><th>Threshold</th><th>Window (m)</th></tr></thead><tbody>
          {rules.map((r) => <tr key={r.rule_id ?? r.id}><td><code>{r.rule_id ?? r.id}</code></td><td>{r.name}</td><td><span className="badge">{r.severity ?? r.default_severity}</span></td><td>{r.threshold ?? r.default_threshold}</td><td>{r.window_minutes}</td></tr>)}
        </tbody></table>
      </div>
    </AppShell>
  );
}
