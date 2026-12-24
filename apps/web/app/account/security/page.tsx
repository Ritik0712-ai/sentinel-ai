"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import {
  ArrowLeft,
  CheckCircle2,
  Clock,
  KeyRound,
  Laptop,
  Loader2,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Smartphone,
} from "lucide-react";
import { api, errCode, errMsg } from "../../../lib/api";
import { ThemeToggle } from "../../../components/AppShell";
import {
  ManualSetupKeyBox,
  OtpSixDigitInput,
  RecoveryCodesVault,
  TotpQrCode,
  parseAndNormalizeTotpUri,
} from "../../../components/TotpControls";

type Sess = {
  id: string;
  created_at: string;
  expires_at: string;
  ip: string | null;
  user_agent: string | null;
  current: boolean;
};

type MfaStatus = {
  email: string;
  enabled: boolean;
  pending_enrolment: boolean;
  remaining_recovery_codes: number | null;
  locked_until: string | null;
  server_unix_ms: number;
};

type ManageAction = null | "regenerate" | "reconfigure" | "disable";

export default function Security() {
  const [mfaStatus, setMfaStatus] = useState<MfaStatus | null>(null);
  const [clockDriftSec, setClockDriftSec] = useState(0);
  const [loadingPage, setLoadingPage] = useState(true);

  // Enrolment wizard state
  const [uri, setUri] = useState("");
  const [codes, setCodes] = useState<string[]>([]);
  const [vaultOnlyMode, setVaultOnlyMode] = useState(false);
  const [startBusy, setStartBusy] = useState(false);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [otpCode, setOtpCode] = useState("");
  const [failStreak, setFailStreak] = useState(0);
  const [mfaMsg, setMfaMsg] = useState("");
  const [mfaErr, setMfaErr] = useState("");

  // Post-enrolment manage modal/panel state (regenerate / reconfigure / disable)
  const [manageAction, setManageAction] = useState<ManageAction>(null);
  const [managePassword, setManagePassword] = useState("");
  const [manageUseBackup, setManageUseBackup] = useState(false);
  const [manageOtp, setManageOtp] = useState("");
  const [manageBackupCode, setManageBackupCode] = useState("");
  const [manageBusy, setManageBusy] = useState(false);
  const [manageErr, setManageErr] = useState("");

  // Notification preferences state
  const [emailEnabled, setEmailEnabled] = useState(true);
  const [inAppEnabled, setInAppEnabled] = useState(true);
  const [prefsSaving, setPrefsSaving] = useState(false);
  const [prefsMsg, setPrefsMsg] = useState("");
  const [prefsErr, setPrefsErr] = useState("");

  // Active sessions state
  const [sessions, setSessions] = useState<Sess[]>([]);
  const [sessBusyId, setSessBusyId] = useState<string | null>(null);
  const [sessMsg, setSessMsg] = useState("");
  const [sessErr, setSessErr] = useState("");

  async function loadAll() {
    const clientBefore = Date.now();
    const [st, sRes, pRes] = await Promise.all([
      api<MfaStatus>("GET", "/api/v1/account/mfa/status"),
      api<{ sessions: Sess[] }>("GET", "/api/v1/account/sessions"),
      api<{ email_enabled: boolean; in_app_enabled: boolean }>("GET", "/api/v1/account/notification-preferences"),
    ]);
    if (st.status === 401 || sRes.status === 401) {
      location.href = "/signin";
      return;
    }
    if (st.ok && st.data) {
      setMfaStatus(st.data);
      const midpoint = Math.round((clientBefore + Date.now()) / 2);
      setClockDriftSec(Math.round(Math.abs(midpoint - st.data.server_unix_ms) / 1000));
    }
    if (sRes.ok && sRes.data) setSessions(sRes.data.sessions);
    if (pRes.ok && pRes.data) {
      setEmailEnabled(Boolean(pRes.data.email_enabled));
      setInAppEnabled(Boolean(pRes.data.in_app_enabled));
    }
    setLoadingPage(false);
  }

  useEffect(() => {
    void loadAll();
  }, []);

  function redirectExpiredSession(setLocalErr: (m: string) => void) {
    setLocalErr("Your session has expired. Redirecting to sign in…");
    setTimeout(() => {
      location.href = "/signin";
    }, 900);
  }

  async function startEnrolment(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setMfaErr("");
    setMfaMsg("");
    const f = new FormData(e.currentTarget);
    const password = String(f.get("password") ?? "");
    if (!password) return;

    setStartBusy(true);
    const r = await api("POST", "/api/auth/two-factor/enable", { password });
    setStartBusy(false);

    if (r.status === 401) {
      redirectExpiredSession(setMfaErr);
      return;
    }
    if (!r.ok) {
      const code = errCode(r);
      if (code === "INVALID_PASSWORD") {
        setMfaErr("Incorrect account password. Please double-check your password and try again.");
      } else if (code === "TOTP_ALREADY_ENABLED") {
        setMfaMsg("Two-factor authentication is already active on your account.");
        await loadAll();
      } else {
        setMfaErr(errMsg(r));
      }
      return;
    }

    setUri(String(r.data?.totpURI ?? ""));
    setCodes(Array.isArray(r.data?.backupCodes) ? r.data.backupCodes : []);
    setVaultOnlyMode(false);
    setOtpCode("");
    setFailStreak(0);
  }

  async function cancelEnrolment() {
    setMfaErr("");
    setUri("");
    setCodes([]);
    setOtpCode("");
    setFailStreak(0);
    await api("DELETE", "/api/v1/account/mfa/pending");
    await loadAll();
  }

  async function verifyEnrolment(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setMfaErr("");
    setMfaMsg("");

    const clean = otpCode.replace(/\D/g, "");
    if (clean.length !== 6) {
      setMfaErr("Enter all 6 digits shown in your authenticator app.");
      return;
    }

    setVerifyBusy(true);
    const r = await api("POST", "/api/auth/two-factor/verify-totp", { code: clean });
    setVerifyBusy(false);

    if (r.ok) {
      setUri("");
      setOtpCode("");
      setFailStreak(0);
      setVaultOnlyMode(codes.length > 0);
      setMfaMsg("Two-factor authentication is now enabled! Ensure you have stored your recovery codes safely.");
      await loadAll();
      return;
    }

    const code = errCode(r);
    if (r.networkError) {
      setMfaErr(errMsg(r));
      return;
    }
    if (r.status === 401 && code === "UNAUTHORIZED") {
      redirectExpiredSession(setMfaErr);
      return;
    }
    if (r.status === 429 || code === "ACCOUNT_TEMPORARILY_LOCKED") {
      setMfaErr("Too many failed verification attempts. Wait a few minutes before trying again.");
      return;
    }
    if (code === "INVALID_CODE" || r.status === 401) {
      const nextStreak = failStreak + 1;
      setFailStreak(nextStreak);
      setOtpCode("");
      setMfaErr(
        nextStreak >= 2
          ? "Code rejected again. Wait for the next 30-second code in your authenticator app, confirm you scanned the latest QR code above, and check device clock sync."
          : "Invalid 6-digit authenticator code. Codes rotate every 30 seconds — enter the current 6-digit code from your app.",
      );
      return;
    }
    setMfaErr(errMsg(r));
  }

  function openManagePanel(action: ManageAction) {
    setManageAction(action);
    setManagePassword("");
    setManageOtp("");
    setManageBackupCode("");
    setManageUseBackup(false);
    setManageErr("");
    setMfaMsg("");
    setMfaErr("");
  }

  async function submitManageAction(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!manageAction) return;
    setManageErr("");
    setMfaMsg("");
    setMfaErr("");

    const cleanOtp = manageOtp.replace(/\D/g, "");
    const cleanBackup = manageBackupCode.trim();
    if (!managePassword) {
      setManageErr("Enter your current account password.");
      return;
    }
    if (!manageUseBackup && cleanOtp.length !== 6) {
      setManageErr("Enter the current 6-digit code from your authenticator app.");
      return;
    }
    if (manageUseBackup && cleanBackup.length < 5) {
      setManageErr("Enter a valid unused single-use recovery code.");
      return;
    }

    setManageBusy(true);
    // 1. Verify second factor (TOTP or recovery code) and record session step-up
    const stepUp = await api(
      "POST",
      "/api/v1/account/step-up",
      manageUseBackup
        ? { method: "backup_code", code: cleanBackup }
        : { method: "totp", code: cleanOtp },
    );
    if (stepUp.status === 401) {
      setManageBusy(false);
      redirectExpiredSession(setManageErr);
      return;
    }
    if (!stepUp.ok) {
      setManageBusy(false);
      setManageErr(errMsg(stepUp));
      return;
    }

    if (manageAction === "regenerate") {
      const gen = await api("POST", "/api/auth/two-factor/generate-backup-codes", { password: managePassword });
      setManageBusy(false);
      if (gen.status === 401) {
        redirectExpiredSession(setManageErr);
        return;
      }
      if (!gen.ok) {
        setManageErr(errCode(gen) === "INVALID_PASSWORD" ? "Incorrect account password." : errMsg(gen));
        return;
      }
      setCodes(Array.isArray(gen.data?.backupCodes) ? gen.data.backupCodes : []);
      setVaultOnlyMode(true);
      setManageAction(null);
      setMfaMsg("Generated 10 new single-use recovery codes. Previous recovery codes have been invalidated.");
      await loadAll();
      return;
    }

    if (manageAction === "disable") {
      const dis = await api("POST", "/api/auth/two-factor/disable", { password: managePassword });
      setManageBusy(false);
      if (dis.status === 401) {
        redirectExpiredSession(setManageErr);
        return;
      }
      if (!dis.ok) {
        setManageErr(errCode(dis) === "INVALID_PASSWORD" ? "Incorrect account password." : errMsg(dis));
        return;
      }
      setCodes([]);
      setVaultOnlyMode(false);
      setUri("");
      setManageAction(null);
      setMfaMsg("Two-factor authentication has been disabled on your account.");
      await loadAll();
      return;
    }

    if (manageAction === "reconfigure") {
      const dis = await api("POST", "/api/auth/two-factor/disable", { password: managePassword });
      if (dis.status === 401) {
        setManageBusy(false);
        redirectExpiredSession(setManageErr);
        return;
      }
      if (!dis.ok) {
        setManageBusy(false);
        setManageErr(errCode(dis) === "INVALID_PASSWORD" ? "Incorrect account password." : errMsg(dis));
        return;
      }
      const en = await api("POST", "/api/auth/two-factor/enable", { password: managePassword });
      setManageBusy(false);
      if (!en.ok) {
        setManageAction(null);
        setMfaErr(errMsg(en));
        await loadAll();
        return;
      }
      setManageAction(null);
      setUri(String(en.data?.totpURI ?? ""));
      setCodes(Array.isArray(en.data?.backupCodes) ? en.data.backupCodes : []);
      setVaultOnlyMode(false);
      setOtpCode("");
      setFailStreak(0);
      setMfaMsg("Previous authenticator removed. Scan the new QR code and verify a 6-digit code below to finish reconfiguring.");
      await loadAll();
    }
  }

  async function savePreferences(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setPrefsErr("");
    setPrefsMsg("");
    setPrefsSaving(true);
    const r = await api("PUT", "/api/v1/account/notification-preferences", {
      email_enabled: emailEnabled,
      in_app_enabled: inAppEnabled,
    });
    setPrefsSaving(false);
    if (r.status === 401) {
      redirectExpiredSession(setPrefsErr);
      return;
    }
    if (r.ok) setPrefsMsg("Notification delivery preferences saved.");
    else setPrefsErr(errMsg(r));
  }

  async function revokeSession(id: string) {
    setSessErr("");
    setSessMsg("");
    setSessBusyId(id);
    const r = await api("DELETE", `/api/v1/account/sessions/${id}`);
    setSessBusyId(null);
    if (r.status === 401) {
      redirectExpiredSession(setSessErr);
      return;
    }
    if (r.ok) {
      setSessMsg("Session revoked.");
      await loadAll();
    } else setSessErr(errMsg(r));
  }

  async function revokeOthers() {
    setSessErr("");
    setSessMsg("");
    setSessBusyId("all");
    const r = await api("POST", "/api/v1/account/sessions/revoke-others", {});
    setSessBusyId(null);
    if (r.status === 401) {
      redirectExpiredSession(setSessErr);
      return;
    }
    if (r.ok) {
      setSessMsg(`Signed out ${r.data?.revoked ?? 0} other active session(s).`);
      await loadAll();
    } else setSessErr(errMsg(r));
  }

  const parsedUri = uri ? parseAndNormalizeTotpUri(uri) : null;
  const showClockWarning = clockDriftSec >= 25 || failStreak >= 2;
  const isEnabled = Boolean(mfaStatus?.enabled);

  return (
    <div style={{ minHeight: "100vh", display: "flex", flexDirection: "column" }}>
      <header className="standalone-topbar">
        <Link href="/app" className="brand-mark">
          <span className="brand-icon" aria-hidden="true">
            <Shield size={16} />
          </span>
          <span className="brand-text">Sentinel AI</span>
        </Link>
        <div className="btn-group">
          {mfaStatus?.email && <span className="badge badge-neutral">{mfaStatus.email}</span>}
          <ThemeToggle compact />
          <Link href="/app" className="btn btn-sec btn-sm">
            <ArrowLeft size={14} aria-hidden="true" />
            <span>Back to Workspaces</span>
          </Link>
        </div>
      </header>
      <main style={{ width: "100%", maxWidth: 960 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 16, flexWrap: "wrap", marginBottom: 16 }}>
        <div>
          <h1 style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <Shield size={26} style={{ color: "var(--acc)" }} />
            Account security
          </h1>
          <p className="mut" style={{ margin: "4px 0 0", fontSize: 14.5 }}>
            Manage time-based one-time password (TOTP) two-factor authentication, recovery codes, alert channels, and active sessions.
          </p>
        </div>

        {!loadingPage && (
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            {isEnabled ? (
              <span
                data-testid="mfa-status-badge"
                className="badge"
                style={{
                  padding: "6px 12px",
                  fontSize: 13,
                  borderColor: "var(--ok)",
                  color: "var(--ok)",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 6,
                }}
              >
                <ShieldCheck size={15} />
                2FA Enabled (TOTP)
              </span>
            ) : mfaStatus?.pending_enrolment || uri ? (
              <span
                data-testid="mfa-status-badge"
                className="badge"
                style={{
                  padding: "6px 12px",
                  fontSize: 13,
                  borderColor: "var(--med)",
                  color: "var(--med)",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 6,
                }}
              >
                <Clock size={15} />
                2FA Pending Verification
              </span>
            ) : (
              <span
                data-testid="mfa-status-badge"
                className="badge"
                style={{
                  padding: "6px 12px",
                  fontSize: 13,
                  borderColor: "var(--high)",
                  color: "var(--high)",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 6,
                }}
              >
                <ShieldAlert size={15} />
                2FA Disabled
              </span>
            )}
          </div>
        )}
      </div>

      {/* SECTION 1: Authenticator App (TOTP) */}
      <h2 style={{ display: "flex", alignItems: "center", gap: 8 }}>
        <Smartphone size={19} style={{ color: "var(--acc)" }} />
        Authenticator app (TOTP)
      </h2>

      <div className="card" style={{ padding: 20 }}>
        {mfaMsg && (
          <div
            role="status"
            className="okm"
            style={{
              padding: "10px 14px",
              marginBottom: 14,
              borderRadius: 8,
              background: "var(--elev)",
              border: "1px solid var(--ok)",
              display: "flex",
              alignItems: "center",
              gap: 8,
              fontSize: 14,
              fontWeight: 600,
            }}
          >
            <CheckCircle2 size={17} style={{ flexShrink: 0 }} />
            <span>{mfaMsg}</span>
          </div>
        )}

        {showClockWarning && (
          <div
            role="note"
            style={{
              padding: "10px 14px",
              marginBottom: 14,
              borderRadius: 8,
              background: "var(--elev)",
              border: "1px solid var(--med)",
              color: "var(--fg)",
              fontSize: 13.5,
            }}
          >
            <strong style={{ color: "var(--med)", display: "flex", alignItems: "center", gap: 6 }}>
              <Clock size={15} />
              Time synchronisation tip {clockDriftSec >= 25 ? `(detected ~${clockDriftSec}s clock offset)` : ""}
            </strong>
            <span className="mut">
              TOTP codes rotate every 30 seconds. Ensure automatic network date &amp; time is enabled on both your phone and computer so generated 6-digit codes stay aligned.
            </span>
          </div>
        )}

        {/* Active Enrolment Wizard (Step 1 -> Step 2 -> Step 3) */}
        {uri && parsedUri ? (
          <div>
            <div style={{ marginBottom: 16 }}>
              <span className="badge" style={{ color: "var(--acc)", borderColor: "var(--acc)" }}>
                Step 1 of 3 · Scan QR Code or Enter Setup Key
              </span>
              <p style={{ margin: "8px 0 12px", fontSize: 14 }}>
                Open <strong>Google Authenticator</strong>, <strong>Microsoft Authenticator</strong>, <strong>Apple Passwords</strong>, <strong>1Password</strong>, or <strong>Authy</strong>, tap <strong>+</strong> (Scan QR code), and scan the code below. The QR code is generated locally in your browser.
              </p>

              <div style={{ display: "flex", gap: 18, alignItems: "flex-start", flexWrap: "wrap" }}>
                <TotpQrCode uri={uri} />
                <ManualSetupKeyBox
                  secret={parsedUri.secret}
                  issuer={parsedUri.issuer}
                  account={parsedUri.account || mfaStatus?.email}
                />
              </div>
            </div>

            <div style={{ margin: "20px 0" }}>
              <span className="badge" style={{ color: "var(--acc)", borderColor: "var(--acc)" }}>
                Step 2 of 3 · Store Recovery Codes
              </span>
              <RecoveryCodesVault codes={codes} email={mfaStatus?.email} />
            </div>

            <form onSubmit={verifyEnrolment} style={{ borderTop: "1px solid var(--line)", paddingTop: 18 }}>
              <span className="badge" style={{ color: "var(--acc)", borderColor: "var(--acc)" }}>
                Step 3 of 3 · Confirm 6-Digit Authenticator Code
              </span>
              <p style={{ margin: "8px 0 6px", fontSize: 14 }}>
                Enter or paste the 6-digit code currently displayed in your authenticator app to verify and activate two-factor authentication:
              </p>

              <OtpSixDigitInput
                value={otpCode}
                onChange={(v) => {
                  setOtpCode(v);
                  if (mfaErr) setMfaErr("");
                }}
                disabled={verifyBusy}
                autoFocus
                idPrefix="enrol-otp"
              />

              {mfaErr && (
                <p
                  role="alert"
                  className="err"
                  style={{
                    margin: "12px 0 4px",
                    padding: "9px 12px",
                    borderRadius: 8,
                    background: "var(--elev)",
                    border: "1px solid var(--bad)",
                    fontSize: 13.5,
                    fontWeight: 600,
                  }}
                >
                  {mfaErr}
                </p>
              )}

              <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap", marginTop: 14 }}>
                <button
                  type="submit"
                  disabled={verifyBusy}
                  style={{ marginTop: 0, display: "inline-flex", alignItems: "center", gap: 8 }}
                >
                  {verifyBusy && <Loader2 size={16} />}
                  {verifyBusy ? "Verifying 6-digit code…" : "Verify and enable 2FA"}
                </button>
                <button
                  type="button"
                  className="sec"
                  disabled={verifyBusy}
                  onClick={cancelEnrolment}
                  style={{ marginTop: 0 }}
                >
                  Cancel setup
                </button>
              </div>
            </form>
          </div>
        ) : isEnabled ? (
          /* MFA Enabled Management View */
          <div>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
              <div>
                <strong style={{ fontSize: 15.5, display: "flex", alignItems: "center", gap: 8 }}>
                  <ShieldCheck size={18} style={{ color: "var(--ok)" }} />
                  Authenticator app protection is active
                </strong>
                <p className="mut" style={{ margin: "4px 0 0", fontSize: 13.5 }}>
                  Sign-ins and privileged workspace actions (policy updates, response approvals, credential rotation, ownership transfers) are protected by TOTP verification.
                </p>
              </div>
              {typeof mfaStatus?.remaining_recovery_codes === "number" && (
                <span
                  className="badge"
                  style={{
                    padding: "5px 11px",
                    borderColor: mfaStatus.remaining_recovery_codes <= 2 ? "var(--high)" : "var(--line)",
                    color: mfaStatus.remaining_recovery_codes <= 2 ? "var(--high)" : "var(--fg)",
                  }}
                >
                  <KeyRound size={13} style={{ verticalAlign: "-2px", marginRight: 5 }} />
                  {mfaStatus.remaining_recovery_codes} unused recovery code{mfaStatus.remaining_recovery_codes === 1 ? "" : "s"} remaining
                </span>
              )}
            </div>

            {vaultOnlyMode && codes.length > 0 && (
              <RecoveryCodesVault
                codes={codes}
                email={mfaStatus?.email}
                title="Your active recovery codes"
                onDismiss={() => {
                  setVaultOnlyMode(false);
                  setCodes([]);
                }}
              />
            )}

            {mfaErr && (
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
                {mfaErr}
              </p>
            )}

            <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginTop: 16 }}>
              <button
                type="button"
                className="sec"
                onClick={() => openManagePanel(manageAction === "regenerate" ? null : "regenerate")}
                style={{ marginTop: 0, display: "inline-flex", alignItems: "center", gap: 6 }}
              >
                <KeyRound size={15} />
                Regenerate recovery codes
              </button>
              <button
                type="button"
                className="sec"
                onClick={() => openManagePanel(manageAction === "reconfigure" ? null : "reconfigure")}
                style={{ marginTop: 0, display: "inline-flex", alignItems: "center", gap: 6 }}
              >
                <RefreshCw size={15} />
                Reconfigure authenticator
              </button>
              <button
                type="button"
                className="sec"
                onClick={() => openManagePanel(manageAction === "disable" ? null : "disable")}
                style={{ marginTop: 0, display: "inline-flex", alignItems: "center", gap: 6, color: "var(--bad)", borderColor: "var(--line)" }}
              >
                <ShieldOff size={15} />
                Disable 2FA
              </button>
            </div>

            {manageAction && (
              <form
                onSubmit={submitManageAction}
                style={{
                  marginTop: 16,
                  padding: 16,
                  borderRadius: 10,
                  background: "var(--elev)",
                  border: "1px solid var(--line)",
                }}
              >
                <h3 style={{ margin: "0 0 6px", fontSize: 15.5 }}>
                  {manageAction === "regenerate" && "Regenerate single-use recovery codes"}
                  {manageAction === "reconfigure" && "Reconfigure authenticator app"}
                  {manageAction === "disable" && "Disable two-factor authentication"}
                </h3>
                <p className="mut" style={{ margin: "0 0 12px", fontSize: 13.5 }}>
                  {manageAction === "regenerate" &&
                    "Confirm your password and current second factor to issue 10 fresh recovery codes. Any previously saved recovery codes will stop working immediately."}
                  {manageAction === "reconfigure" &&
                    "Confirm your password and current second factor to replace your existing authenticator device with a new QR code and recovery codes."}
                  {manageAction === "disable" &&
                    "Warning: Privileged workspace roles (Owner, Admin, Security Manager) require 2FA for sensitive operations. Confirm both your password and second factor to disable 2FA."}
                </p>

                <label htmlFor="manage-password">Current account password</label>
                <input
                  id="manage-password"
                  type="password"
                  required
                  autoComplete="current-password"
                  disabled={manageBusy}
                  value={managePassword}
                  onChange={(e) => setManagePassword(e.target.value)}
                  style={{ maxWidth: 380 }}
                />

                {!manageUseBackup ? (
                  <div style={{ marginTop: 10 }}>
                    <label htmlFor="manage-otp-0">Current 6-digit authenticator code</label>
                    <OtpSixDigitInput
                      value={manageOtp}
                      onChange={(v) => {
                        setManageOtp(v);
                        if (manageErr) setManageErr("");
                      }}
                      disabled={manageBusy}
                      idPrefix="manage-otp"
                    />
                  </div>
                ) : (
                  <div style={{ marginTop: 10, maxWidth: 380 }}>
                    <label htmlFor="manage-backup">Single-use recovery code</label>
                    <input
                      id="manage-backup"
                      type="text"
                      required
                      placeholder="e.g. CND4h-kK7wO"
                      autoComplete="off"
                      disabled={manageBusy}
                      value={manageBackupCode}
                      onChange={(e) => setManageBackupCode(e.target.value)}
                    />
                  </div>
                )}

                <div style={{ marginTop: 8 }}>
                  <button
                    type="button"
                    className="sec"
                    disabled={manageBusy}
                    onClick={() => {
                      setManageUseBackup((v) => !v);
                      setManageErr("");
                    }}
                    style={{ marginTop: 0, minHeight: 30, padding: "4px 10px", fontSize: 12.5 }}
                  >
                    {manageUseBackup ? "Use 6-digit authenticator code instead" : "Lost authenticator app? Use a recovery code"}
                  </button>
                </div>

                {manageErr && (
                  <p
                    role="alert"
                    className="err"
                    style={{
                      margin: "12px 0 0",
                      padding: "9px 12px",
                      borderRadius: 8,
                      background: "var(--bg)",
                      border: "1px solid var(--bad)",
                      fontSize: 13.5,
                      fontWeight: 600,
                    }}
                  >
                    {manageErr}
                  </p>
                )}

                <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginTop: 14 }}>
                  <button
                    type="submit"
                    disabled={manageBusy}
                    style={{
                      marginTop: 0,
                      display: "inline-flex",
                      alignItems: "center",
                      gap: 8,
                      ...(manageAction === "disable" ? { background: "var(--bad)", color: "#ffffff" } : {}),
                    }}
                  >
                    {manageBusy && <Loader2 size={16} />}
                    {manageAction === "regenerate" && (manageBusy ? "Regenerating codes…" : "Confirm & generate new codes")}
                    {manageAction === "reconfigure" && (manageBusy ? "Preparing new QR code…" : "Confirm & generate new QR code")}
                    {manageAction === "disable" && (manageBusy ? "Disabling 2FA…" : "Confirm & disable 2FA")}
                  </button>
                  <button
                    type="button"
                    className="sec"
                    disabled={manageBusy}
                    onClick={() => setManageAction(null)}
                    style={{ marginTop: 0 }}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}
          </div>
        ) : (
          /* MFA Disabled / Pending Start Form */
          <form onSubmit={startEnrolment}>
            {mfaStatus?.pending_enrolment && (
              <div
                style={{
                  padding: "10px 14px",
                  marginBottom: 14,
                  borderRadius: 8,
                  background: "var(--elev)",
                  border: "1px solid var(--med)",
                  fontSize: 13.5,
                }}
              >
                <strong style={{ color: "var(--med)" }}>Unfinished setup detected:</strong>{" "}
                <span className="mut">
                  An earlier authenticator setup was not verified yet. Confirm your password below to generate a fresh scannable QR code and complete verification.
                </span>
              </div>
            )}

            <p style={{ margin: "0 0 12px", fontSize: 14 }}>
              Protect your account with an RFC 6238 authenticator app (Google Authenticator, Microsoft Authenticator, Apple Passwords, 1Password, or Authy). Confirm your password to generate a QR code and recovery codes:
            </p>

            <div style={{ maxWidth: 400 }}>
              <label htmlFor="password">Confirm your account password</label>
              <input
                id="password"
                name="password"
                type="password"
                required
                disabled={startBusy}
                autoComplete="current-password"
              />
            </div>

            {mfaErr && (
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
                {mfaErr}
              </p>
            )}

            <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap", marginTop: 12 }}>
              <button
                type="submit"
                disabled={startBusy}
                style={{ marginTop: 0, display: "inline-flex", alignItems: "center", gap: 8 }}
              >
                {startBusy && <Loader2 size={16} />}
                {startBusy
                  ? "Generating QR code…"
                  : mfaStatus?.pending_enrolment
                    ? "Generate fresh QR code"
                    : "Start 2FA setup"}
              </button>
              {mfaStatus?.pending_enrolment && (
                <button
                  type="button"
                  className="sec"
                  disabled={startBusy}
                  onClick={cancelEnrolment}
                  style={{ marginTop: 0 }}
                >
                  Clear pending setup
                </button>
              )}
            </div>
          </form>
        )}
      </div>

      {/* SECTION 2: Notification Channels */}
      <h2>Security &amp; incident notification channels</h2>
      <form className="card" onSubmit={savePreferences}>
        <label style={{ display: "flex", alignItems: "center", gap: 10, cursor: "pointer", color: "var(--fg)" }}>
          <input
            type="checkbox"
            checked={emailEnabled}
            onChange={(e) => setEmailEnabled(e.target.checked)}
            style={{ width: "auto", minHeight: "auto" }}
          />
          <span>Email alerts (critical incidents, response approval requests, integration health &amp; account security notices)</span>
        </label>
        <label style={{ display: "flex", alignItems: "center", gap: 10, cursor: "pointer", marginTop: 10, color: "var(--fg)" }}>
          <input
            type="checkbox"
            checked={inAppEnabled}
            onChange={(e) => setInAppEnabled(e.target.checked)}
            style={{ width: "auto", minHeight: "auto" }}
          />
          <span>In-app workspace notifications</span>
        </label>

        {prefsErr && <p role="alert" className="err" style={{ margin: "10px 0 0", fontWeight: 600 }}>{prefsErr}</p>}
        {prefsMsg && <p role="status" className="okm" style={{ margin: "10px 0 0", fontWeight: 600 }}>{prefsMsg}</p>}

        <button disabled={prefsSaving} style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
          {prefsSaving && <Loader2 size={15} />}
          {prefsSaving ? "Saving…" : "Save notification preferences"}
        </button>
      </form>

      {/* SECTION 3: Active Sessions */}
      <h2 style={{ display: "flex", alignItems: "center", gap: 8 }}>
        <Laptop size={19} style={{ color: "var(--acc)" }} />
        Active sessions
      </h2>
      <div className="card">
        {sessErr && <p role="alert" className="err" style={{ margin: "0 0 10px", fontWeight: 600 }}>{sessErr}</p>}
        {sessMsg && <p role="status" className="okm" style={{ margin: "0 0 10px", fontWeight: 600 }}>{sessMsg}</p>}

        <table>
          <thead>
            <tr>
              <th>Created</th>
              <th>IP</th>
              <th>User Agent</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {sessions.map((s) => (
              <tr key={s.id}>
                <td>
                  {new Date(s.created_at).toLocaleString()} {s.current && <span className="badge" style={{ marginLeft: 6, color: "var(--acc)", borderColor: "var(--acc)" }}>Current</span>}
                </td>
                <td>{s.ip ?? "—"}</td>
                <td style={{ maxWidth: 340, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{s.user_agent ?? "—"}</td>
                <td>
                  {!s.current && (
                    <button
                      className="sec"
                      disabled={sessBusyId === s.id}
                      onClick={() => revokeSession(s.id)}
                      style={{ marginTop: 0, minHeight: 32, padding: "4px 10px", fontSize: 13 }}
                    >
                      {sessBusyId === s.id ? "Revoking…" : "Revoke"}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {sessions.length > 1 && (
          <button
            className="sec"
            disabled={sessBusyId === "all"}
            onClick={revokeOthers}
            style={{ display: "inline-flex", alignItems: "center", gap: 8 }}
          >
            {sessBusyId === "all" && <Loader2 size={15} />}
            {sessBusyId === "all" ? "Signing out other sessions…" : "Sign out all other sessions"}
          </button>
        )}
      </div>
      </main>
    </div>
  );
}
