"use client";
import { useEffect, useState, use } from "react";
import Link from "next/link";
import { api, errMsg } from "../../../lib/api";
const ROLES = ["admin", "security_manager", "analyst", "developer", "auditor", "viewer"];
export default function Org({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params); const base = `/api/v1/organisations/${orgId}`;
  const [org, setOrg] = useState<any>(null); const [members, setMembers] = useState<any[]>([]); const [invs, setInvs] = useState<any[]>([]);
  const [audit, setAudit] = useState<any[]>([]); const [err, setErr] = useState(""); const [note, setNote] = useState(""); const [mfaNeeded, setMfaNeeded] = useState(false);
  async function load() {
    const o = await api("GET", base);
    if (o.status === 401) { location.href = "/signin"; return; }
    if (!o.ok) { setErr("Workspace not found."); return; }
    setOrg(o.data);
    setMembers((await api("GET", `${base}/members`)).data?.members ?? []);
    const i = await api("GET", `${base}/invitations`);
    if (i.status === 403 && i.data?.error?.code === "mfa_required") setMfaNeeded(true);
    setInvs(i.data?.invitations ?? []);
    setAudit((await api("GET", `${base}/audit`)).data?.records ?? []);
  }
  useEffect(() => { load(); }, []);
  async function invite(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const r = await api("POST", `${base}/invitations`, { email: f.get("email"), role: f.get("role") });
    if (r.ok) { setNote("Invitation sent."); load(); } else setErr(errMsg(r));
  }
  async function act(method: string, url: string, body?: unknown) {
    const r = await api(method, url, body); if (!r.ok) setErr(errMsg(r)); else { setErr(""); load(); }
  }
  if (err && !org) return <p role="alert" className="err">{err}</p>;
  if (!org) return <p>Loading…</p>;
  const manage = ["owner", "admin"].includes(org.role);
  return (<>
    <p><Link href="/app">← Workspaces</Link></p>
    <h1>{org.name}</h1><p>Your role: <b>{org.role}</b></p>
    {mfaNeeded && <p className="card err" role="alert">Your role requires two-factor authentication. <Link href="/account/security">Enrol TOTP</Link> to use management features.</p>}
    <h2>Members</h2>
    <div className="card"><table><thead><tr><th>Email</th><th>Role</th><th /></tr></thead><tbody>
      {members.map((m) => <tr key={m.id}><td>{m.email}</td><td>{m.role}</td><td>
        {manage && m.role !== "owner" && <button className="sec" onClick={() => act("DELETE", `${base}/members/${m.id}`)}>Remove</button>}
      </td></tr>)}
    </tbody></table></div>
    {manage && <><h2>Invite</h2>
      <form className="card" onSubmit={invite}><div className="row">
        <div><label htmlFor="email">Email</label><input id="email" name="email" type="email" required /></div>
        <div><label htmlFor="role">Role</label><select id="role" name="role">{ROLES.map((r) => <option key={r}>{r}</option>)}</select></div>
        <button>Send invite</button></div></form>
      <div className="card"><table><thead><tr><th>Email</th><th>Role</th><th>Status</th><th /></tr></thead><tbody>
        {invs.map((i) => <tr key={i.id}><td>{i.email}</td><td>{i.role}</td><td>{i.status}</td><td>
          {i.status === "pending" && <button className="sec" onClick={() => act("POST", `${base}/invitations/${i.id}/revoke`, {})}>Revoke</button>}</td></tr>)}
      </tbody></table></div></>}
    <p role="status" className="okm">{note}</p><p role="alert" className="err">{err}</p>
    <h2>Audit log</h2>
    <div className="card">{audit.length === 0 ? <p>No access, or no records.</p> : <table><thead><tr><th>#</th><th>Action</th><th>Result</th><th>Time</th></tr></thead><tbody>
      {audit.map((a) => <tr key={a.seq}><td>{a.seq}</td><td>{a.action}</td><td>{a.result}</td><td>{new Date(a.created_at).toLocaleString()}</td></tr>)}
    </tbody></table>}</div>
  </>);
}
