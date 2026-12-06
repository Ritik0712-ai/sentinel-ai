"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { api, errMsg } from "../../../lib/api";
type Sess = { id: string; created_at: string; expires_at: string; ip: string | null; user_agent: string | null; current: boolean };
export default function Security() {
  const [uri, setUri] = useState(""); const [codes, setCodes] = useState<string[]>([]);
  const [sessions, setSessions] = useState<Sess[]>([]); const [msg, setMsg] = useState(""); const [err, setErr] = useState("");
  async function loadSessions() {
    const r = await api("GET", "/api/v1/account/sessions");
    if (r.status === 401) { location.href = "/signin"; return; }
    if (r.ok) setSessions(r.data.sessions);
  }
  useEffect(() => { loadSessions(); }, []);
  async function start(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const r = await api("POST", "/api/auth/two-factor/enable", { password: f.get("password") });
    if (r.status === 401) { location.href = "/signin"; return; }
    if (!r.ok) { setErr(errMsg(r)); return; }
    setUri(r.data.totpURI); setCodes(r.data.backupCodes ?? []);
  }
  async function verify(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const r = await api("POST", "/api/auth/two-factor/verify-totp", { code: f.get("code") });
    if (r.ok) { setMsg("Two-factor authentication is enabled."); setUri(""); } else setErr("Invalid code");
  }
  async function revoke(id: string) {
    const r = await api("DELETE", `/api/v1/account/sessions/${id}`);
    if (r.ok) loadSessions(); else setErr(errMsg(r));
  }
  async function revokeOthers() {
    const r = await api("POST", "/api/v1/account/sessions/revoke-others", {});
    if (r.ok) { setMsg(`Signed out ${r.data.revoked} other session(s).`); loadSessions(); } else setErr(errMsg(r));
  }
  const secret = uri ? new URL(uri).searchParams.get("secret") : "";
  return (<main>
    <p><Link href="/app">← Workspaces</Link></p><h1>Account security</h1>
    <h2>Authenticator app (TOTP)</h2>
    {!uri ? <form className="card" onSubmit={start}>
      <label htmlFor="password">Confirm your password</label><input id="password" name="password" type="password" required autoComplete="current-password" />
      <button>Start enrolment</button></form> :
      <div className="card">
        <p>Add this key to your authenticator app, then enter a code:</p><p><code>{secret}</code></p>
        <p>Recovery codes (shown once — store them safely):</p><pre>{codes.join("\n")}</pre>
        <form onSubmit={verify}><label htmlFor="code">Code</label><input id="code" name="code" inputMode="numeric" pattern="[0-9]{6}" required autoComplete="one-time-code" /><button>Verify and enable</button></form>
      </div>}
    <h2>Active sessions</h2>
    <div className="card">
      <table><thead><tr><th>Created</th><th>IP</th><th>Agent</th><th /></tr></thead><tbody>
        {sessions.map((s) => <tr key={s.id}><td>{new Date(s.created_at).toLocaleString()} {s.current && <b>(current)</b>}</td><td>{s.ip ?? "—"}</td><td>{s.user_agent ?? "—"}</td><td>
          {!s.current && <button className="sec" onClick={() => revoke(s.id)}>Revoke</button>}
        </td></tr>)}
      </tbody></table>
      {sessions.length > 1 && <button className="sec" onClick={revokeOthers}>Sign out all other sessions</button>}
    </div>
    <p role="status" className="okm">{msg}</p><p role="alert" className="err">{err}</p>
  </main>);
}
