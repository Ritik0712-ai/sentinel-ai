"use client";
import { useEffect, useState, use } from "react";
import { api, errMsg } from "../../../../lib/api";
import { AppShell } from "../../../../components/AppShell";

export default function ReportsPage({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params);
  const base = `/api/v1/organisations/${orgId}`;
  const [reports, setReports] = useState<any[]>([]);
  const [usage, setUsage] = useState<any>(null);
  const [ret, setRet] = useState<any>(null);
  const [preview, setPreview] = useState<any>(null);
  const [msg, setMsg] = useState(""); const [err, setErr] = useState("");

  async function load() {
    const r = await api("GET", `${base}/reports`);
    if (r.status === 401) { location.href = "/signin"; return; }
    setReports(r.data?.reports ?? []);
    setUsage((await api("GET", `${base}/usage`)).data ?? null);
    setRet((await api("GET", `${base}/retention`)).data ?? null);
  }
  useEffect(() => { load(); }, []);

  async function saveRet(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); setMsg("");
    const f = new FormData(e.currentTarget);
    const r = await api("PUT", `${base}/retention`, { telemetry_days: Number(f.get("tel")), report_days: Number(f.get("rep")) });
    if (r.ok) { setMsg("Retention policy saved."); load(); } else setErr(errMsg(r));
  }
  async function download(id: string) {
    const r = await api("GET", `${base}/reports/${id}/download`);
    if (r.ok) setPreview(r.data); else setErr(errMsg(r));
  }

  return (
    <AppShell orgId={orgId}>
      <h1>Reports, Usage &amp; Retention</h1>
      <p role="status" className="okm">{msg}</p><p role="alert" className="err">{err}</p>
      {usage && <div className="card row">
        <div><b>Investigations</b><br />{usage.investigations_total}</div>
        <div><b>AI model calls</b><br />{usage.model_calls_total}</div>
        <div><b>Today&apos;s quota</b><br />{usage.daily_quotas?.[0]?.events_accepted ?? 0} / {usage.daily_quotas?.[0]?.daily_limit ?? 10000}</div>
      </div>}
      {ret && <form className="card" onSubmit={saveRet}><div className="row">
        <div><label htmlFor="tel">Telemetry retention (days)</label><input id="tel" name="tel" type="number" defaultValue={ret.telemetry_days} min={1} max={365} /></div>
        <div><label htmlFor="rep">Report retention (days)</label><input id="rep" name="rep" type="number" defaultValue={ret.report_days} min={7} max={730} /></div>
        <button>Save retention</button>
      </div></form>}
      <div className="card">
        <table><thead><tr><th>Kind</th><th>Status</th><th>Expires</th><th /></tr></thead><tbody>
          {reports.map((r) => <tr key={r.id}><td>{r.kind}</td><td><span className="badge">{r.status}</span></td><td>{new Date(r.expires_at).toLocaleDateString()}</td><td>
            <button className="sec" onClick={() => download(r.id)}>View / Download JSON</button>
          </td></tr>)}
        </tbody></table>
      </div>
      {preview && <pre className="card">{JSON.stringify(preview, null, 2)}</pre>}
    </AppShell>
  );
}
