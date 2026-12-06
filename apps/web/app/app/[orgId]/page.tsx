"use client";
import { useEffect, useState, use } from "react";
import Link from "next/link";
import { api, errMsg } from "../../../lib/api";
const ROLES = ["admin", "security_manager", "analyst", "developer", "auditor", "viewer"];
export default function Org({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params); const base = `/api/v1/organisations/${orgId}`;
  const [org, setOrg] = useState<any>(null); const [members, setMembers] = useState<any[]>([]); const [invs, setInvs] = useState<any[]>([]);
  const [apps, setApps] = useState<any[]>([]); const [audit, setAudit] = useState<any[]>([]);
  const [err, setErr] = useState(""); const [note, setNote] = useState(""); const [mfaNeeded, setMfaNeeded] = useState(false);
  async function load() {
    const o = await api("GET", base);
    if (o.status === 401) { location.href = "/signin"; return; }
    if (!o.ok) { setErr("Workspace not found."); return; }
    setOrg(o.data);
    setMembers((await api("GET", `${base}/members`)).data?.members ?? []);
    setApps((await api("GET", `${base}/applications`)).data?.applications ?? []);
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
  async function rename(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const r = await api("PATCH", `${base}/settings`, { name: f.get("name"), version: org.version });
    if (r.ok) { setNote("Settings updated."); load(); } else setErr(errMsg(r));
  }
  async function transfer(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const su = await api("POST", "/api/v1/account/step-up", { method: "totp", code: f.get("totp") });
    if (!su.ok) { setErr(errMsg(su)); return; }
    const r = await api("POST", `${base}/transfer-owner`, { memberId: f.get("memberId"), version: org.version });
    if (r.ok) { setNote("Ownership transferred."); load(); } else setErr(errMsg(r));
  }
  async function createApp(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const r = await api("POST", `${base}/applications`, { name: f.get("name"), criticality: f.get("criticality") });
    if (r.ok) { setNote("Application created."); load(); } else setErr(errMsg(r));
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
    <p role="status" className="okm">{note}</p><p role="alert" className="err">{err}</p>
    <h2>Applications</h2>
    <div className="card"><table><thead><tr><th>Name</th><th>Criticality</th><th>Status</th></tr></thead><tbody>
      {apps.map((a) => <tr key={a.id}><td>{a.name}</td><td>{a.criticality}</td><td>{a.status}</td></tr>)}
    </tbody></table></div>
    {["owner", "admin", "security_manager"].includes(org.role) && <form className="card" onSubmit={createApp}><div className="row">
      <div><label htmlFor="appname">New application</label><input id="appname" name="name" required minLength={2} /></div>
      <div><label htmlFor="crit">Criticality</label><select id="crit" name="criticality"><option>low</option><option value="medium">medium</option><option>high</option><option>critical</option></select></div>
      <button>Add app</button></div></form>}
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
      </tbody></table></div>
      <h2>Workspace settings</h2>
      <form className="card" onSubmit={rename}><div className="row">
        <div><label htmlFor="orgname">Workspace name</label><input id="orgname" name="name" defaultValue={org.name} required minLength={2} maxLength={80} /></div>
        <button>Save</button></div></form></>}
    {org.role === "owner" && members.some((m) => m.role !== "owner") && <><h2>Transfer ownership</h2>
      <form className="card" onSubmit={transfer}><div className="row">
        <div><label htmlFor="newowner">New owner</label><select id="newowner" name="memberId">
          {members.filter((m) => m.role !== "owner").map((m) => <option key={m.id} value={m.id}>{m.email} ({m.role})</option>)}
        </select></div>
        <div><label htmlFor="totp">Authenticator code (step-up)</label><input id="totp" name="totp" inputMode="numeric" pattern="[0-9]{6}" required /></div>
        <button>Transfer</button></div></form></>}
    <h2>Audit log</h2>
    <div className="card">{audit.length === 0 ? <p>No access, or no records.</p> : <table><thead><tr><th>#</th><th>Action</th><th>Result</th><th>Time</th></tr></thead><tbody>
      {audit.map((a) => <tr key={a.seq}><td>{a.seq}</td><td>{a.action}</td><td>{a.result}</td><td>{new Date(a.created_at).toLocaleString()}</td></tr>)}
    </tbody></table>}</div>
  </>);
}
