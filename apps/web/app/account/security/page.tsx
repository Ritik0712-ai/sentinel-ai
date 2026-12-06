"use client";
import { useState } from "react";
import Link from "next/link";
import { api, errMsg } from "../../../lib/api";
export default function Security() {
  const [uri, setUri] = useState(""); const [codes, setCodes] = useState<string[]>([]); const [msg, setMsg] = useState(""); const [err, setErr] = useState("");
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
  const secret = uri ? new URL(uri).searchParams.get("secret") : "";
  return (<>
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
    <p role="status" className="okm">{msg}</p><p role="alert" className="err">{err}</p>
  </>);
}
