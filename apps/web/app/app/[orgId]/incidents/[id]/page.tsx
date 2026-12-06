"use client";
import { useEffect, useState, use } from "react";
import Link from "next/link";
import { api, errMsg } from "../../../../../lib/api";

export default function IncidentDetail({ params }: { params: Promise<{ orgId: string; id: string }> }) {
  const { orgId, id } = use(params);
  const base = `/api/v1/organisations/${orgId}/incidents/${id}`;
  const [data, setData] = useState<any>(null);
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");

  async function load() {
    const r = await api("GET", base);
    if (r.status === 401) { location.href = "/signin"; return; }
    if (!r.ok) { setErr(errMsg(r)); return; }
    setData(r.data);
  }
  useEffect(() => { load(); }, []);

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

  return (<>
    <p><Link href={`/app/${orgId}`}>← Workspace</Link></p>
    <h1>{incident.title}</h1>
    <p>Severity: <b>{incident.severity}</b> · Status: <b>{incident.status}</b> · Version: {incident.version}</p>
    {incident.closure_rationale && <p>Closure rationale: {incident.closure_rationale}</p>}
    <p role="status" className="okm">{note}</p><p role="alert" className="err">{err}</p>

    <h2>Correlated Alerts ({alerts.length})</h2>
    <div className="card"><table><thead><tr><th>Rule</th><th>Title</th><th>Severity</th><th>Actor</th></tr></thead><tbody>
      {alerts.map((a: any) => <tr key={a.id}><td><code>{a.rule_id}</code></td><td>{a.title}</td><td>{a.severity}</td><td>{a.actor_id ?? "—"}</td></tr>)}
    </tbody></table></div>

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
    <div className="card">
      {comments.map((c: any) => <p key={c.id}><b>{c.author_id.slice(0, 8)}</b> ({new Date(c.created_at).toLocaleString()}): {c.body}</p>)}
      <form onSubmit={comment}><label htmlFor="cbody">Add note</label><input id="cbody" name="body" required /><button>Post</button></form>
    </div>

    <h2>Timeline</h2>
    <div className="card"><table><thead><tr><th>From</th><th>To</th><th>Note</th><th>Time</th></tr></thead><tbody>
      {history.map((h: any, idx: number) => <tr key={idx}><td>{h.from_status ?? "—"}</td><td>{h.to_status}</td><td>{h.note ?? "—"}</td><td>{new Date(h.created_at).toLocaleString()}</td></tr>)}
    </tbody></table></div>
  </>);
}
