"use client";
import { useState } from "react";
import Link from "next/link";
import { api } from "../../lib/api";
export default function SignIn() {
  const [err, setErr] = useState(""); const [mfa, setMfa] = useState(false); const [useBackup, setUseBackup] = useState(false); const [info, setInfo] = useState("");
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr("");
    const f = new FormData(e.currentTarget);
    if (mfa) {
      const r = useBackup
        ? await api("POST", "/api/auth/two-factor/verify-backup-code", { code: f.get("code") })
        : await api("POST", "/api/auth/two-factor/verify-totp", { code: f.get("code") });
      if (r.ok) location.href = "/app"; else setErr("Invalid code");
      return;
    }
    const r = await api("POST", "/api/auth/sign-in/email", { email: f.get("email"), password: f.get("password") });
    if (r.ok && r.data?.twoFactorRedirect) { setMfa(true); return; }
    if (r.ok) { location.href = "/app"; return; }
    if (r.status === 403) { setErr("Verify your email first."); return; }
    setErr(r.status === 429 ? "Too many attempts. Try again later." : "Invalid email or password.");
  }
  async function resend(email: string) {
    await api("POST", "/api/auth/send-verification-email", { email, callbackURL: "/signin" }); setInfo("If the account exists, a new verification email was sent.");
  }
  return (<main>
    <h1>Sign in</h1>
    <form className="card" onSubmit={submit}>
      {!mfa ? (<>
        <label htmlFor="email">Email</label><input id="email" name="email" type="email" required autoComplete="username" />
        <label htmlFor="password">Password</label><input id="password" name="password" type="password" required autoComplete="current-password" />
      </>) : (<>
        <label htmlFor="code">{useBackup ? "Recovery code" : "Authenticator code"}</label>
        <input id="code" name="code" required autoComplete="one-time-code" />
      </>)}
      <button>{mfa ? "Verify" : "Sign in"}</button>
      {mfa && <button type="button" className="sec" style={{ marginLeft: 8 }} onClick={() => { setUseBackup(!useBackup); setErr(""); }}>
        {useBackup ? "Use authenticator app" : "Use recovery code"}</button>}
      <p role="alert" className="err">{err}</p><p role="status">{info}</p>
    </form>
    <Link href="/reset">Forgot password?</Link> · <Link href="/signup">Create account</Link>
    {err.startsWith("Verify") && <p><button className="sec" onClick={() => { const v = (document.getElementById("email") as HTMLInputElement).value; if (v) resend(v); }}>Resend verification email</button></p>}
  </main>);
}
