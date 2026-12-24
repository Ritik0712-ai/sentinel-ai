"use client";
import { useState } from "react";
import Link from "next/link";
import { Loader2, MailCheck } from "lucide-react";
import { api, errMsg } from "../../lib/api";
import { AuthShell } from "../../components/ui/AuthShell";
import { StatusBanner } from "../../components/ui/Primitives";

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
    <AuthShell
      title="Create account"
      subtitle="Register an account to access Sentinel AI security workspaces."
      footer={
        <Link href="/signin" className="action-link">
          Already have an account? Sign in (or resend verification)
        </Link>
      }
    >
      <form onSubmit={submit}>
        <div className="field">
          <label htmlFor="name">Name</label>
          <input id="name" name="name" required autoComplete="name" placeholder="Your full name" />
        </div>
        <div className="field">
          <label htmlFor="email">Email</label>
          <input id="email" name="email" type="email" required autoComplete="email" placeholder="you@company.com" />
        </div>
        <div className="field">
          <label htmlFor="password">Password (15+ characters; paste and password managers welcome)</label>
          <input id="password" name="password" type="password" required minLength={15} maxLength={128} autoComplete="new-password" />
        </div>
        {err && <StatusBanner tone="error" role="alert">{err}</StatusBanner>}
        {msg && <StatusBanner tone="success" role="status">{msg}</StatusBanner>}
        <button type="submit" disabled={busy} style={{ width: "100%" }}>
          {busy && <Loader2 size={15} className="spin" aria-hidden="true" />}
          <span>{busy ? "Creating..." : "Create account"}</span>
        </button>
        {lastEmail && (
          <button type="button" className="sec" disabled={busy} onClick={resend} style={{ width: "100%", marginTop: 8 }}>
            <MailCheck size={14} aria-hidden="true" />
            <span>Resend verification email</span>
          </button>
        )}
      </form>
    </AuthShell>
  );
}
