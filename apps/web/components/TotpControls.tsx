"use client";
import { useEffect, useRef, useState } from "react";
import QRCode from "qrcode";
import { Check, Copy, Download, KeyRound, ShieldAlert } from "lucide-react";

export interface ParsedTotpUri {
  normalizedUri: string;
  secret: string;
  issuer: string;
  account: string;
  digits: number;
  period: number;
}

/**
 * Parses and normalizes an otpauth://totp/ URI using strict RFC 3986 percent-encoding (%20 rather than +)
 * for broad compatibility across Google Authenticator, Microsoft Authenticator, Apple Passwords, 1Password, and Authy.
 */
export function parseAndNormalizeTotpUri(rawUri: string): ParsedTotpUri {
  try {
    const u = new URL(rawUri);
    const rawSecret = (u.searchParams.get("secret") ?? "").replace(/\s+/g, "").toUpperCase();
    const issuer = u.searchParams.get("issuer") ?? "Sentinel AI";
    const digits = Number(u.searchParams.get("digits") ?? "6") || 6;
    const period = Number(u.searchParams.get("period") ?? "30") || 30;
    const pathLabel = decodeURIComponent(u.pathname.replace(/^\/\/?totp\//i, "").replace(/^\//, ""));
    const colonIdx = pathLabel.indexOf(":");
    const account = colonIdx >= 0 ? pathLabel.slice(colonIdx + 1).trim() : pathLabel.trim();

    const label = account
      ? `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`
      : encodeURIComponent(issuer);
    const query = [
      `secret=${encodeURIComponent(rawSecret)}`,
      `issuer=${encodeURIComponent(issuer)}`,
      "algorithm=SHA1",
      `digits=${digits}`,
      `period=${period}`,
    ].join("&");

    return {
      normalizedUri: `otpauth://totp/${label}?${query}`,
      secret: rawSecret,
      issuer,
      account,
      digits,
      period,
    };
  } catch {
    return {
      normalizedUri: rawUri,
      secret: "",
      issuer: "Sentinel AI",
      account: "",
      digits: 6,
      period: 30,
    };
  }
}

export function formatBase32Secret(secret: string): string {
  return secret.replace(/\s+/g, "").replace(/(.{4})/g, "$1 ").trim();
}

/** Locally renders an ISO/IEC 18004 SVG QR code inside a high-contrast quiet-zone frame. Zero external network calls. */
export function TotpQrCode({ uri }: { uri: string }) {
  const [svg, setSvg] = useState<string>("");
  const [renderErr, setRenderErr] = useState<string>("");

  useEffect(() => {
    let active = true;
    const { normalizedUri } = parseAndNormalizeTotpUri(uri);
    QRCode.toString(normalizedUri, {
      type: "svg",
      errorCorrectionLevel: "M",
      margin: 2,
      width: 204,
      color: { dark: "#0f172a", light: "#ffffff" },
    })
      .then((out) => {
        if (active) {
          setSvg(out);
          setRenderErr("");
        }
      })
      .catch(() => {
        if (active) setRenderErr("QR image could not be rendered; use the manual setup key beside this panel.");
      });
    return () => {
      active = false;
    };
  }, [uri]);

  if (renderErr) {
    return (
      <div className="card" style={{ maxWidth: 232, fontSize: 13 }} role="alert">
        {renderErr}
      </div>
    );
  }

  return (
    <div
      aria-label="Authenticator setup QR code"
      role="img"
      style={{
        display: "inline-flex",
        alignItems: "center",
        justifyContent: "center",
        width: 224,
        height: 224,
        padding: 10,
        borderRadius: 12,
        backgroundColor: "#ffffff",
        border: "2px solid var(--line)",
        boxShadow: "0 6px 20px rgba(0, 0, 0, 0.18)",
        flexShrink: 0,
      }}
    >
      {svg ? (
        <div
          style={{ width: 204, height: 204, lineHeight: 0 }}
          dangerouslySetInnerHTML={{ __html: svg }}
        />
      ) : (
        <span style={{ color: "#475569", fontSize: 13 }}>Generating QR…</span>
      )}
    </div>
  );
}

/**
 * Polished 6-digit segmented OTP input with full paste support ("123456", "123 456", "123-456"),
 * keyboard arrow/backspace navigation, and mobile one-time-code autofill distribution.
 */
export function OtpSixDigitInput({
  value,
  onChange,
  disabled = false,
  autoFocus = false,
  idPrefix = "otp",
}: {
  value: string;
  onChange: (next: string) => void;
  disabled?: boolean;
  autoFocus?: boolean;
  idPrefix?: string;
}) {
  const refs = useRef<Array<HTMLInputElement | null>>([]);
  const digits = Array.from({ length: 6 }, (_, idx) => value[idx] ?? "");

  useEffect(() => {
    if (autoFocus && !disabled) {
      refs.current[0]?.focus();
    }
  }, [autoFocus, disabled]);

  function focusAt(index: number) {
    const clamped = Math.max(0, Math.min(5, index));
    refs.current[clamped]?.focus();
    refs.current[clamped]?.select();
  }

  function applyPastedDigits(raw: string, startIdx = 0) {
    const clean = raw.replace(/\D/g, "");
    if (!clean) return;
    const next = [...digits];
    let cursor = startIdx;
    for (const ch of clean) {
      if (cursor > 5) break;
      next[cursor] = ch;
      cursor++;
    }
    onChange(next.join(""));
    focusAt(Math.min(5, cursor));
  }

  function handleChange(index: number, raw: string) {
    const clean = raw.replace(/\D/g, "");
    if (!clean) {
      const next = [...digits];
      next[index] = "";
      onChange(next.join(""));
      return;
    }
    if (clean.length > 1) {
      applyPastedDigits(clean, clean.length === 6 ? 0 : index);
      return;
    }
    const next = [...digits];
    next[index] = clean;
    onChange(next.join(""));
    if (index < 5) focusAt(index + 1);
  }

  function handleKeyDown(index: number, e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === "Backspace") {
      if (digits[index]) {
        e.preventDefault();
        const next = [...digits];
        next[index] = "";
        onChange(next.join(""));
      } else if (index > 0) {
        e.preventDefault();
        const next = [...digits];
        next[index - 1] = "";
        onChange(next.join(""));
        focusAt(index - 1);
      }
    } else if (e.key === "ArrowLeft" && index > 0) {
      e.preventDefault();
      focusAt(index - 1);
    } else if (e.key === "ArrowRight" && index < 5) {
      e.preventDefault();
      focusAt(index + 1);
    }
  }

  return (
    <div
      role="group"
      aria-label="6-digit authenticator verification code"
      style={{ display: "flex", gap: 8, flexWrap: "nowrap", maxWidth: 320, marginTop: 6 }}
    >
      {Array.from({ length: 6 }, (_, idx) => (
        <input
          key={idx}
          id={`${idPrefix}-${idx}`}
          ref={(el) => {
            refs.current[idx] = el;
          }}
          type="text"
          inputMode="numeric"
          autoComplete={idx === 0 ? "one-time-code" : "off"}
          aria-label={`Digit ${idx + 1} of 6`}
          disabled={disabled}
          value={digits[idx]}
          onFocus={(e) => e.currentTarget.select()}
          onPaste={(e) => {
            e.preventDefault();
            applyPastedDigits(e.clipboardData.getData("text"), 0);
          }}
          onChange={(e) => handleChange(idx, e.target.value)}
          onKeyDown={(e) => handleKeyDown(idx, e)}
          style={{
            width: 46,
            height: 52,
            padding: 0,
            textAlign: "center",
            fontSize: 20,
            fontWeight: 700,
            fontFamily: '"JetBrains Mono", ui-monospace, monospace',
            borderRadius: 9,
            border: digits[idx] ? "1.5px solid var(--acc)" : "1px solid var(--line)",
            background: "var(--elev)",
            color: "var(--fg)",
          }}
        />
      ))}
    </div>
  );
}

/** Manual setup key box with 4-char Base32 formatting and one-click Copy button. */
export function ManualSetupKeyBox({ secret, issuer, account }: { secret: string; issuer: string; account?: string }) {
  const [copied, setCopied] = useState(false);

  async function copyKey() {
    try {
      await navigator.clipboard.writeText(secret);
      setCopied(true);
      setTimeout(() => setCopied(false), 2200);
    } catch {
      /* fallback selection still works */
    }
  }

  return (
    <div
      style={{
        background: "var(--elev)",
        border: "1px solid var(--line)",
        borderRadius: 10,
        padding: "12px 14px",
        flex: 1,
        minWidth: 240,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
        <span style={{ fontSize: 12, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.04em", color: "var(--mut)" }}>
          <KeyRound size={13} style={{ verticalAlign: "-2px", marginRight: 5 }} />
          Manual Setup Key (Base32)
        </span>
        <button
          type="button"
          className="sec"
          onClick={copyKey}
          style={{ marginTop: 0, minHeight: 30, padding: "4px 10px", fontSize: 12.5, display: "inline-flex", alignItems: "center", gap: 5 }}
        >
          {copied ? <Check size={13} /> : <Copy size={13} />}
          {copied ? "Copied key" : "Copy key"}
        </button>
      </div>
      <code
        data-testid="totp-manual-secret"
        style={{
          display: "block",
          marginTop: 8,
          padding: "8px 10px",
          borderRadius: 7,
          background: "var(--bg)",
          border: "1px solid var(--line)",
          fontSize: 13.5,
          letterSpacing: "0.05em",
          lineHeight: 1.55,
          userSelect: "all",
        }}
      >
        {formatBase32Secret(secret)}
      </code>
      <div style={{ marginTop: 8, fontSize: 12, color: "var(--mut)", display: "flex", gap: 12, flexWrap: "wrap" }}>
        <span>Issuer: <strong style={{ color: "var(--fg)" }}>{issuer}</strong></span>
        {account && <span>Account: <strong style={{ color: "var(--fg)" }}>{account}</strong></span>}
        <span>Type: <strong style={{ color: "var(--fg)" }}>Time-based (30s · 6 digits)</strong></span>
      </div>
    </div>
  );
}

/** Secure client-side recovery-code vault with Copy All and local .txt download. */
export function RecoveryCodesVault({
  codes,
  email,
  title = "Single-use recovery codes",
  onDismiss,
}: {
  codes: string[];
  email?: string;
  title?: string;
  onDismiss?: () => void;
}) {
  const [copied, setCopied] = useState(false);

  if (!codes.length) return null;

  const formattedPayload = [
    "Sentinel AI — Two-Factor Authentication Recovery Codes",
    email ? `Account: ${email}` : "",
    `Generated (UTC): ${new Date().toISOString()}`,
    "Each recovery code can only be used once. Store these codes in a password manager or offline vault.",
    "",
    ...codes.map((c, idx) => `${String(idx + 1).padStart(2, " ")}. ${c}`),
  ]
    .filter(Boolean)
    .join("\n");

  async function copyAll() {
    try {
      await navigator.clipboard.writeText(codes.join("\n"));
      setCopied(true);
      setTimeout(() => setCopied(false), 2200);
    } catch {
      /* ignore */
    }
  }

  function downloadTxt() {
    const blob = new Blob([formattedPayload], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "sentinel-ai-recovery-codes.txt";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <div
      style={{
        marginTop: 14,
        padding: 16,
        borderRadius: 10,
        background: "var(--elev)",
        border: "1px solid var(--acc)",
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 12, flexWrap: "wrap" }}>
        <div>
          <strong style={{ fontSize: 14.5, display: "flex", alignItems: "center", gap: 6 }}>
            <ShieldAlert size={16} style={{ color: "var(--med)" }} />
            {title} (save these now — shown only once)
          </strong>
          <p className="mut" style={{ margin: "4px 0 0", fontSize: 13 }}>
            Store these {codes.length} single-use backup codes in your password manager. Each code lets you sign in or reconfigure 2FA if you lose access to your authenticator device.
          </p>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button
            type="button"
            className="sec"
            onClick={copyAll}
            style={{ marginTop: 0, minHeight: 34, padding: "6px 11px", fontSize: 12.5, display: "inline-flex", alignItems: "center", gap: 5 }}
          >
            {copied ? <Check size={13} /> : <Copy size={13} />}
            {copied ? "Copied all" : "Copy all"}
          </button>
          <button
            type="button"
            className="sec"
            onClick={downloadTxt}
            style={{ marginTop: 0, minHeight: 34, padding: "6px 11px", fontSize: 12.5, display: "inline-flex", alignItems: "center", gap: 5 }}
          >
            <Download size={13} />
            Download .txt
          </button>
        </div>
      </div>

      <div
        data-testid="recovery-codes-grid"
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fill, minmax(145px, 1fr))",
          gap: 8,
          marginTop: 12,
        }}
      >
        {codes.map((c) => (
          <code
            key={c}
            style={{
              padding: "7px 10px",
              borderRadius: 7,
              background: "var(--bg)",
              border: "1px solid var(--line)",
              fontSize: 13.5,
              textAlign: "center",
              fontWeight: 600,
              letterSpacing: "0.04em",
            }}
          >
            {c}
          </code>
        ))}
      </div>

      {onDismiss && (
        <div style={{ marginTop: 12 }}>
          <button
            type="button"
            className="sec"
            onClick={onDismiss}
            style={{ marginTop: 0, minHeight: 34, padding: "6px 12px", fontSize: 12.5 }}
          >
            I have stored these recovery codes safely
          </button>
        </div>
      )}
    </div>
  );
}
