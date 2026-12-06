"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { api, errMsg } from "../../lib/api";

export default function PlatformPage() {
  const [health, setHealth] = useState<any>(null);
  const [flags, setFlags] = useState<any[]>([]);
  const [jobs, setJobs] = useState<any[]>([]);
  const [err, setErr] = useState("");

  async function load() {
    const h = await api("GET", "/api/v1/platform/health");
    if (h.status === 401) { location.href = "/signin"; return; }
    if (!h.ok) { setErr(errMsg(h)); return; }
    setHealth(h.data);
    setFlags((await api("GET", "/api/v1/platform/flags")).data?.flags ?? []);
    setJobs((await api("GET", "/api/v1/platform/jobs")).data?.jobs ?? []);
  }
  useEffect(() => { load(); }, []);

  async function toggleFlag(id: string, enabled: boolean) {
    const r = await api("POST", `/api/v1/platform/flags/${id}`, { enabled });
    if (r.ok) load(); else setErr(errMsg(r));
  }

  return (<main>
    <p><Link href="/app">← Workspaces</Link></p>
    <h1>Platform Operator Console</h1>
    <p role="alert" className="err">{err}</p>
    {health && <>
      <div className="card"><b>System status:</b> <span className="badge">{health.status}</span></div>
      <h2>Feature Flags</h2>
      <div className="card"><table><thead><tr><th>Flag</th><th>Enabled</th><th>Description</th><th /></tr></thead><tbody>
        {flags.map((f) => <tr key={f.id}><td><code>{f.id}</code></td><td>{String(f.enabled)}</td><td>{f.description}</td><td>
          <button className="sec" onClick={() => toggleFlag(f.id, !f.enabled)}>{f.enabled ? "Disable" : "Enable"}</button>
        </td></tr>)}
      </tbody></table></div>
      <h2>Outbox Jobs ({jobs.length})</h2>
      <div className="card"><table><thead><tr><th>Type</th><th>Status</th><th>Attempts</th><th>Created</th></tr></thead><tbody>
        {jobs.map((j) => <tr key={j.id}><td><code>{j.job_type}</code></td><td><span className="badge">{j.status}</span></td><td>{j.attempt}</td><td>{new Date(j.created_at).toLocaleString()}</td></tr>)}
      </tbody></table></div>
    </>}
  </main>);
}
