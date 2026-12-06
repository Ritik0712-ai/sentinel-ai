"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { api, errMsg } from "../../lib/api";
type Org = { id: string; name: string; slug: string; role: string };
export default function Dashboard() {
  const [orgs, setOrgs] = useState<Org[] | null>(null); const [err, setErr] = useState("");
  async function load() {
    const r = await api("GET", "/api/v1/organisations");
    if (r.status === 401) { location.href = "/signin"; return; }
    setOrgs(r.data.organisations);
  }
  useEffect(() => { load(); }, []);
  async function create(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const r = await api("POST", "/api/v1/organisations", { name: f.get("name"), slug: f.get("slug") });
    if (r.ok) location.href = `/app/${r.data.id}`; else setErr(errMsg(r));
  }
  async function signOut() { await api("POST", "/api/auth/sign-out", {}); location.href = "/signin"; }
  return (<main>
    <h1>Workspaces</h1>
    <p><Link href="/account/security">Account security</Link> · <button className="sec" onClick={signOut}>Sign out</button></p>
    {orgs === null ? <p>Loading…</p> : orgs.length === 0 ? <p>No workspace yet. Create one below.</p> :
      <div className="card"><table><thead><tr><th>Name</th><th>Role</th></tr></thead><tbody>
        {orgs.map((o) => <tr key={o.id}><td><Link href={`/app/${o.id}`}>{o.name}</Link></td><td>{o.role}</td></tr>)}
      </tbody></table></div>}
    <h2>Create workspace</h2>
    <form className="card" onSubmit={create}>
      <label htmlFor="name">Name</label><input id="name" name="name" required minLength={2} maxLength={80} />
      <label htmlFor="slug">Slug (lowercase letters, digits, hyphens)</label><input id="slug" name="slug" required pattern="[a-z0-9][a-z0-9\-]{1,38}[a-z0-9]" />
      <button>Create</button><p role="alert" className="err">{err}</p>
    </form>
  </main>);
}
