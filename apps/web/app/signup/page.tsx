"use client";
import { useState } from "react";
import Link from "next/link";
import { api, errMsg } from "../../lib/api";
export default function SignUp() {
  const [msg, setMsg] = useState(""); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); setBusy(true);
    const f = new FormData(e.currentTarget);
    const r = await api("POST", "/api/auth/sign-up/email", { name: f.get("name"), email: f.get("email"), password: f.get("password"), callbackURL: "/signin" });
    setBusy(false);
    if (r.ok) setMsg("If this address can be registered, a verification link has been sent. Check your inbox (local dev: Mailpit at http://localhost:8025)."); else setErr(errMsg(r));
  }
  return (<main>
    <h1>Create account</h1>
    <form className="card" onSubmit={submit}>
      <label htmlFor="name">Name</label><input id="name" name="name" required autoComplete="name" />
      <label htmlFor="email">Email</label><input id="email" name="email" type="email" required autoComplete="email" />
      <label htmlFor="password">Password (15+ characters; paste and password managers welcome)</label>
      <input id="password" name="password" type="password" required minLength={15} maxLength={128} autoComplete="new-password" />
      <button disabled={busy}>Create account</button>
      <p role="alert" className="err">{err}</p><p role="status" className="okm">{msg}</p>
    </form>
    <Link href="/signin">Already have an account? Sign in</Link>
  </main>);
}
