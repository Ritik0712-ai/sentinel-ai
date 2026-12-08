"use client";
import { useState } from "react";
import Link from "next/link";
import { api, errMsg } from "../../lib/api";

export default function SignUp() {
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [lastEmail, setLastEmail] = useState("");

  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setErr("");
    setMsg("");
    setBusy(true);
    const f = new FormData(e.currentTarget);
    const submittedEmail = String(f.get("email") ?? "").trim();
    const r = await api("POST", "/api/auth/sign-up/email", {
      name: f.get("name"),
      email: submittedEmail,
      password: f.get("password"),
      callbackURL: "/signin?verified=1",
    });
    setBusy(false);
    if (r.ok) {
      setLastEmail(submittedEmail);
      setMsg("If this address can be registered, a verification link has been sent to your email inbox. Open the link to verify your account and sign in.");
    } else {
      setErr(errMsg(r));
    }
  }

  async function resend() {
    if (!lastEmail) return;
    setErr("");
    setBusy(true);
    const r = await api("POST", "/api/auth/send-verification-email", {
      email: lastEmail,
      callbackURL: "/signin?verified=1",
    });
    setBusy(false);
    if (r.ok) {
      setMsg("If an unverified account exists for this address, a fresh verification link has been sent to your inbox.");
    } else {
      setErr(errMsg(r));
    }
  }

  return (
    <main>
      <h1>Create account</h1>
      <form className="card" onSubmit={submit}>
        <label htmlFor="name">Name</label>
        <input id="name" name="name" required autoComplete="name" />
        <label htmlFor="email">Email</label>
        <input id="email" name="email" type="email" required autoComplete="email" />
        <label htmlFor="password">Password (15+ characters; paste and password managers welcome)</label>
        <input id="password" name="password" type="password" required minLength={15} maxLength={128} autoComplete="new-password" />
        <button disabled={busy}>{busy ? "Creating..." : "Create account"}</button>
        <p role="alert" className="err">{err}</p>
        <p role="status" className="okm">{msg}</p>
        {lastEmail && (
          <button type="button" className="sec" disabled={busy} onClick={resend}>
            Resend verification email
          </button>
        )}
      </form>
      <Link href="/signin">Already have an account? Sign in (or resend verification)</Link>
    </main>
  );
}
