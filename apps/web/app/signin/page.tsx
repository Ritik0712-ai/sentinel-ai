"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { Loader2, ShieldCheck } from "lucide-react";
import { api, errCode, errMsg } from "../../lib/api";
import { OtpSixDigitInput } from "../../components/TotpControls";
import { AuthShell } from "../../components/ui/AuthShell";

export default function SignIn() {
  const [email, setEmail] = useState("");
  const [err, setErr] = useState("");
  const [info, setInfo] = useState("");
  const [busy, setBusy] = useState(false);

  // Two-factor sign-in challenge state
  const [mfa, setMfa] = useState(false);
  const [useBackup, setUseBackup] = useState(false);
  const [otpCode, setOtpCode] = useState("");
  const [backupCode, setBackupCode] = useState("");
  const [mfaFailCount, setMfaFailCount] = useState(0);

  // Verification resend state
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

    if (mfa) {
      if (!useBackup && otpCode.replace(/\D/g, "").length !== 6) {
        setErr("Enter all 6 digits from your authenticator app.");
        return;
      }
      if (useBackup && backupCode.trim().length < 5) {
        setErr("Enter a valid unused recovery code.");
        return;
      }

      setBusy(true);
      const r = useBackup
        ? await api("POST", "/api/auth/two-factor/verify-backup-code", { code: backupCode.trim() })
        : await api("POST", "/api/auth/two-factor/verify-totp", { code: otpCode.replace(/\D/g, "") });
      setBusy(false);

      if (r.ok) {
        location.href = "/app";
        return;
      }
      if (r.networkError) {
        setErr(errMsg(r));
        return;
      }
      const code = errCode(r);
      if (code === "INVALID_TWO_FACTOR_COOKIE" || code === "TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE") {
        setMfa(false);
        setOtpCode("");
        setBackupCode("");
        setErr("Your two-factor challenge expired or reached its attempt limit. Sign in again to start a fresh challenge.");
        return;
      }
      if (r.status === 429 || code === "ACCOUNT_TEMPORARILY_LOCKED") {
        setErr("Account temporarily locked after repeated failed two-factor attempts. Please wait 15 minutes and try again.");
        return;
      }
      if (useBackup) {
        setErr("Invalid or already-used recovery code.");
        return;
      }
      const nextFails = mfaFailCount + 1;
      setMfaFailCount(nextFails);
      setOtpCode("");
      setErr(
        nextFails >= 2
          ? "Invalid 6-digit code. Wait for the next 30-second code in your authenticator app and verify your device's automatic date & time sync."
          : "Invalid 6-digit authenticator code.",
      );
      return;
    }

    const f = new FormData(e.currentTarget);
    const submittedEmail = String(f.get("email") ?? "").trim();
    setEmail(submittedEmail);
    setBusy(true);
    const r = await api("POST", "/api/auth/sign-in/email", {
      email: submittedEmail,
      password: f.get("password"),
    });
    setBusy(false);

    if (r.ok && r.data?.twoFactorRedirect) {
      setMfa(true);
      setOtpCode("");
      setBackupCode("");
      setMfaFailCount(0);
      return;
    }
    if (r.ok) {
      location.href = "/app";
      return;
    }
    if (r.networkError) {
      setErr(errMsg(r));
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
    <AuthShell
      title={mfa ? "Two-factor verification" : "Sign in"}
      subtitle={
        mfa
          ? "Complete second-factor verification to access your account."
          : "Sign in to your Sentinel AI security workspace."
      }
      footer={
        !mfa ? (
          <>
            <Link href="/reset" className="action-link">Forgot password?</Link>
            <span aria-hidden="true" style={{ color: "var(--line-strong)" }}>•</span>
            <Link href="/signup" className="action-link">Create account</Link>
            <span aria-hidden="true" style={{ color: "var(--line-strong)" }}>•</span>
            <button
              type="button"
              className="ghost btn-sm"
              onClick={() => {
                setShowResend((v) => !v);
                if (!resendEmail && email) setResendEmail(email);
              }}
            >
              Resend verification email
            </button>
          </>
        ) : undefined
      }
    >
      <form onSubmit={submit}>
        {!mfa ? (
          <>
            <label htmlFor="email">Email</label>
            <input
              id="email"
              name="email"
              type="email"
              required
              disabled={busy}
              autoComplete="username"
              value={email}
              onChange={(e) => {
                setEmail(e.target.value);
                if (!resendEmail) setResendEmail(e.target.value);
              }}
            />
            <label htmlFor="password">Password</label>
            <input id="password" name="password" type="password" required disabled={busy} autoComplete="current-password" />
          </>
        ) : (
          <div>
            <p className="mut" style={{ margin: "0 0 12px", fontSize: 13.5, display: "flex", alignItems: "center", gap: 6 }}>
              <ShieldCheck size={16} style={{ color: "var(--acc)", flexShrink: 0 }} />
              {useBackup
                ? "Enter one of your single-use Sentinel AI recovery codes:"
                : "Enter or paste the 6-digit code from your authenticator app:"}
            </p>
            {!useBackup ? (
              <OtpSixDigitInput
                value={otpCode}
                onChange={(v) => {
                  setOtpCode(v);
                  if (err) setErr("");
                }}
                disabled={busy}
                autoFocus
                idPrefix="signin-otp"
              />
            ) : (
              <>
                <label htmlFor="code">Single-use recovery code</label>
                <input
                  id="code"
                  name="code"
                  required
                  disabled={busy}
                  placeholder="e.g. CND4h-kK7wO"
                  autoComplete="one-time-code"
                  value={backupCode}
                  onChange={(e) => setBackupCode(e.target.value)}
                />
              </>
            )}
          </div>
        )}

        {err && (
          <p
            role="alert"
            className="err"
            style={{
              margin: "12px 0 0",
              padding: "9px 12px",
              borderRadius: 8,
              background: "var(--elev)",
              border: "1px solid var(--bad)",
              fontSize: 13.5,
              fontWeight: 600,
            }}
          >
            {err}
          </p>
        )}
        {info && (
          <p
            role="status"
            className="okm"
            style={{
              margin: "12px 0 0",
              padding: "9px 12px",
              borderRadius: 8,
              background: "var(--elev)",
              border: "1px solid var(--ok)",
              fontSize: 13.5,
              fontWeight: 600,
            }}
          >
            {info}
          </p>
        )}

        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 14 }}>
          <button disabled={busy} style={{ marginTop: 0, display: "inline-flex", alignItems: "center", gap: 8 }}>
            {busy && <Loader2 size={16} />}
            {mfa ? (busy ? "Verifying…" : "Verify & sign in") : busy ? "Signing in…" : "Sign in"}
          </button>
          {mfa && (
            <>
              <button
                type="button"
                className="sec"
                disabled={busy}
                style={{ marginTop: 0 }}
                onClick={() => {
                  setUseBackup(!useBackup);
                  setErr("");
                }}
              >
                {useBackup ? "Use authenticator app" : "Use recovery code"}
              </button>
              <button
                type="button"
                className="sec"
                disabled={busy}
                style={{ marginTop: 0 }}
                onClick={() => {
                  setMfa(false);
                  setUseBackup(false);
                  setErr("");
                }}
              >
                Back
              </button>
            </>
          )}
        </div>
      </form>

      {showResend && !mfa && (
        <form onSubmit={submitResend} style={{ marginTop: 16, paddingTop: 16, borderTop: "1px solid var(--line)" }}>
          <h2 style={{ marginTop: 0, fontSize: 15 }}>Resend verification email</h2>
          <p className="sub" style={{ marginBottom: 10 }}>
            Registered earlier while offline or missed your confirmation email? Enter your email address to receive a fresh verification link in your inbox.
          </p>
          <div className="field">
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
          </div>
          <button disabled={resendBusy} style={{ width: "100%" }}>{resendBusy ? "Sending…" : "Send fresh verification link"}</button>
        </form>
      )}
    </AuthShell>
  );
}
