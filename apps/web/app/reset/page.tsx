"use client";
import { useState, useEffect } from "react";
import Link from "next/link";
import { api, errMsg } from "../../lib/api";
import { AuthShell } from "../../components/ui/AuthShell";
import { StatusBanner } from "../../components/ui/Primitives";

export default function Reset() {
  const [token, setToken] = useState<string | null>(null);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setToken(new URLSearchParams(location.search).get("token"));
  }, []);

  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setErr("");
    setMsg("");
    setBusy(true);
    const f = new FormData(e.currentTarget);
    if (token) {
      const r = await api("POST", "/api/auth/reset-password", { newPassword: f.get("password"), token });
      if (r.ok) setMsg("Password updated. All sessions were signed out. You can sign in now.");
      else setErr(errMsg(r));
    } else {
      await api("POST", "/api/auth/request-password-reset", { email: f.get("email"), redirectTo: `${location.origin}/reset` });
      setMsg("If an account exists, a reset link has been sent.");
    }
    setBusy(false);
  }

  return (
    <AuthShell
      title={token ? "Choose a new password" : "Reset password"}
      subtitle={
        token
          ? "Updating your password signs out all other active sessions."
          : "Enter your account email to receive a password reset link."
      }
      footer={
        <Link href="/signin" className="action-link">
          Back to sign in
        </Link>
      }
    >
      <form onSubmit={submit}>
        {token ? (
          <div className="field">
            <label htmlFor="password">New password (15+ characters)</label>
            <input id="password" name="password" type="password" minLength={15} required autoComplete="new-password" />
          </div>
        ) : (
          <div className="field">
            <label htmlFor="email">Email</label>
            <input id="email" name="email" type="email" required autoComplete="email" placeholder="you@company.com" />
          </div>
        )}
        {err && <StatusBanner tone="error" role="alert">{err}</StatusBanner>}
        {msg && <StatusBanner tone="success" role="status">{msg}</StatusBanner>}
        <button type="submit" disabled={busy} style={{ width: "100%" }}>
          {busy ? "Submitting…" : "Submit"}
        </button>
      </form>
    </AuthShell>
  );
}
