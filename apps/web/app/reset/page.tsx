"use client";
import { useState, useEffect } from "react";
import { api, errMsg } from "../../lib/api";
export default function Reset() {
  const [token, setToken] = useState<string | null>(null); const [msg, setMsg] = useState(""); const [err, setErr] = useState("");
  useEffect(() => { setToken(new URLSearchParams(location.search).get("token")); }, []);
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    if (token) {
      const r = await api("POST", "/api/auth/reset-password", { newPassword: f.get("password"), token });
      if (r.ok) setMsg("Password updated. All sessions were signed out. You can sign in now."); else setErr(errMsg(r));
    } else {
      await api("POST", "/api/auth/request-password-reset", { email: f.get("email"), redirectTo: `${location.origin}/reset` });
      setMsg("If an account exists, a reset link has been sent.");
    }
  }
  return (<main>
    <h1>{token ? "Choose a new password" : "Reset password"}</h1>
    <form className="card" onSubmit={submit}>
      {token ? (<><label htmlFor="password">New password (15+ characters)</label><input id="password" name="password" type="password" minLength={15} required autoComplete="new-password" /></>)
             : (<><label htmlFor="email">Email</label><input id="email" name="email" type="email" required /></>)}
      <button>Submit</button><p role="alert" className="err">{err}</p><p role="status" className="okm">{msg}</p>
    </form>
  </main>);
}
