"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { api, errMsg } from "../../lib/api";

export default function SignIn() {
  const [email, setEmail] = useState("");
  const [err, setErr] = useState("");
  const [info, setInfo] = useState("");
  const [mfa, setMfa] = useState(false);
  const [useBackup, setUseBackup] = useState(false);
  const [showResend, setShowResend] = useState(false);
  const [resendEmail, setResendEmail] = useState("");
  const [resendBusy, setResendBusy] = useState(false);

  useEffect(() => {
    const params = new URLSearchParams(location.search);
    if (params.get("verified") === "1") {
      setInfo("Email verified! Sign in with your email and password below.");
    }
    const errParam = params.get("error");
    if (errParam) {
      setErr(
        errParam === "TOKEN_EXPIRED"
          ? "That verification link has expired. Request a fresh verification link below."
          : "Verification link could not be validated. Request a fresh verification link below.",
      );
      setShowResend(true);
    }
  }, []);

  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setErr("");
    setInfo("");
    const f = new FormData(e.currentTarget);
    if (mfa) {
      const r = useBackup
        ? await api("POST", "/api/auth/two-factor/verify-backup-code", { code: f.get("code") })
        : await api("POST", "/api/auth/two-factor/verify-totp", { code: f.get("code") });
      if (r.ok) location.href = "/app";
      else setErr("Invalid code");
      return;
    }
    const submittedEmail = String(f.get("email") ?? "").trim();
    setEmail(submittedEmail);
    const r = await api("POST", "/api/auth/sign-in/email", {
      email: submittedEmail,
      password: f.get("password"),
    });
    if (r.ok && r.data?.twoFactorRedirect) {
      setMfa(true);
      return;
    }
    if (r.ok) {
      location.href = "/app";
      return;
    }
    if (r.status === 403) {
      setErr("Verify your email first. Request a fresh verification email below if needed.");
      setResendEmail(submittedEmail);
      setShowResend(true);
      return;
    }
    setErr(r.status === 429 ? "Too many attempts. Try again later." : "Invalid email or password.");
  }

  async function submitResend(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const target = (resendEmail || email).trim();
    if (!target) {
      setErr("Enter your account email address to resend verification.");
      return;
    }
    setErr("");
    setInfo("");
    setResendBusy(true);
    const r = await api("POST", "/api/auth/send-verification-email", {
      email: target,
      callbackURL: "/signin?verified=1",
    });
    setResendBusy(false);
    if (r.ok) {
      setInfo("If an unverified account exists for this address, a fresh verification link has been sent to your inbox.");
    } else if (r.status === 429) {
      setErr("Verification resend rate limit reached. Please check your inbox or wait before requesting another link.");
    } else {
      setErr(errMsg(r));
    }
  }

  return (
    <main>
      <h1>Sign in</h1>
      <form className="card" onSubmit={submit}>
        {!mfa ? (
          <>
            <label htmlFor="email">Email</label>
            <input
              id="email"
              name="email"
              type="email"
              required
              autoComplete="username"
              value={email}
              onChange={(e) => {
                setEmail(e.target.value);
                if (!resendEmail) setResendEmail(e.target.value);
              }}
            />
            <label htmlFor="password">Password</label>
            <input id="password" name="password" type="password" required autoComplete="current-password" />
          </>
        ) : (
          <>
            <label htmlFor="code">{useBackup ? "Recovery code" : "Authenticator code"}</label>
            <input id="code" name="code" required autoComplete="one-time-code" />
          </>
        )}
        <button>{mfa ? "Verify" : "Sign in"}</button>
        {mfa && (
          <button
            type="button"
            className="sec"
            style={{ marginLeft: 8 }}
            onClick={() => {
              setUseBackup(!useBackup);
              setErr("");
            }}
          >
            {useBackup ? "Use authenticator app" : "Use recovery code"}
          </button>
        )}
        <p role="alert" className="err">{err}</p>
        <p role="status" className="okm">{info}</p>
      </form>

      <p style={{ marginTop: 12 }}>
        <Link href="/reset">Forgot password?</Link> · <Link href="/signup">Create account</Link> ·{" "}
        <button
          type="button"
          className="sec"
          style={{ padding: "4px 10px", minHeight: 30, fontSize: 13 }}
          onClick={() => {
            setShowResend((v) => !v);
            if (!resendEmail && email) setResendEmail(email);
          }}
        >
          Resend verification email
        </button>
      </p>

      {showResend && (
        <form className="card" onSubmit={submitResend} style={{ marginTop: 12 }}>
          <h2 style={{ marginTop: 0, fontSize: 16 }}>Resend verification email</h2>
          <p className="mut" style={{ fontSize: 13.5, marginTop: 0 }}>
            Registered earlier while offline or missed your confirmation email? Enter your email address to receive a fresh verification link in your inbox.
          </p>
          <label htmlFor="resend-email">Account email</label>
          <input
            id="resend-email"
            name="resend_email"
            type="email"
            required
            autoComplete="email"
            value={resendEmail}
            onChange={(e) => setResendEmail(e.target.value)}
          />
          <button disabled={resendBusy}>{resendBusy ? "Sending..." : "Send fresh verification link"}</button>
        </form>
      )}
    </main>
  );
}
