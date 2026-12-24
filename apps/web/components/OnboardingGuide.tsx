"use client";
import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  ArrowRight,
  CheckCircle2,
  Circle,
  GitBranch,
  Globe,
  Laptop,
  Lock,
  Plug,
  RefreshCw,
  ShieldAlert,
  X,
} from "lucide-react";
import { api } from "../lib/api";
import { LoadingSkeleton, StatusBadge, StatusBanner } from "./ui/Primitives";

export interface OnboardingGuideProps {
  orgId: string;
  appsCount: number;
  integrations: Array<{
    id: string;
    name: string;
    health_status?: string;
    last_event_at?: string | null;
    events_accepted?: number;
  }>;
  eventsCount: number;
  onClose?: () => void;
}

type PathKey = "computer" | "application" | "website" | "repository";
type PathStatus = "verified" | "stale" | "in_progress" | "not_started";

interface LiveState {
  devicesEnrolled: number;
  devicesWithTelemetry: number;
  devicesStale: number;
  webRegistered: number;
  webVerified: number;
  webAudited: number;
  reposRegistered: number;
  reposScanned: number;
}

const EMPTY_LIVE: LiveState = {
  devicesEnrolled: 0,
  devicesWithTelemetry: 0,
  devicesStale: 0,
  webRegistered: 0,
  webVerified: 0,
  webAudited: 0,
  reposRegistered: 0,
  reposScanned: 0,
};

function statusLabel(s: PathStatus): string {
  if (s === "verified") return "Verified";
  if (s === "stale") return "Stale";
  if (s === "in_progress") return "In progress";
  return "Not started";
}

function statusBadgeKey(s: PathStatus): string {
  if (s === "verified") return "verified";
  if (s === "stale") return "stale";
  if (s === "in_progress") return "info";
  return "unknown";
}

function CheckRow({ done, label, detail }: { done: boolean; label: string; detail?: string }) {
  return (
    <li className={`onboarding-check-item${done ? " done" : ""}`}>
      {done ? (
        <CheckCircle2 size={15} className="onboarding-check-icon" aria-hidden="true" />
      ) : (
        <Circle size={15} className="onboarding-check-icon" aria-hidden="true" />
      )}
      <div style={{ minWidth: 0 }}>
        <div className="onboarding-check-label">{label}</div>
        {detail && <div className="onboarding-check-detail">{detail}</div>}
      </div>
    </li>
  );
}

export function OnboardingGuide({
  orgId,
  appsCount,
  integrations,
  eventsCount,
  onClose,
}: OnboardingGuideProps) {
  const [active, setActive] = useState<PathKey>("computer");
  const [live, setLive] = useState<LiveState>(EMPTY_LIVE);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [partialNote, setPartialNote] = useState("");

  const fetchStatus = useCallback(async () => {
    setLoading(true);
    setError("");
    setPartialNote("");
    const base = `/api/v1/organisations/${orgId}`;
    const [epRes, webRes, repoRes] = await Promise.allSettled([
      api("GET", `${base}/endpoint/overview`),
      api("GET", `${base}/web-assets`),
      api("GET", `${base}/repositories`),
    ]);

    const next: LiveState = { ...EMPTY_LIVE };
    let failures = 0;

    if (epRes.status === "fulfilled" && epRes.value.ok) {
      const devices: Array<{ last_heartbeat_at?: string | null; last_seen_at?: string | null; status?: string }> =
        epRes.value.data?.devices ?? [];
      next.devicesEnrolled = devices.length;
      next.devicesWithTelemetry = devices.filter((d) => Boolean(d.last_heartbeat_at || d.last_seen_at)).length;
      next.devicesStale = devices.filter(
        (d) => d.status === "offline" || d.status === "stale",
      ).length;
    } else {
      failures += 1;
    }

    if (webRes.status === "fulfilled" && webRes.value.ok) {
      const assets: Array<{ verified_at?: string | null; last_audited_at?: string | null }> =
        webRes.value.data?.web_assets ?? [];
      next.webRegistered = assets.length;
      next.webVerified = assets.filter((a) => Boolean(a.verified_at)).length;
      next.webAudited = assets.filter((a) => Boolean(a.last_audited_at)).length;
    } else {
      failures += 1;
    }

    if (repoRes.status === "fulfilled" && repoRes.value.ok) {
      const repos: Array<{ last_scan_at?: string | null }> =
        repoRes.value.data?.repositories ?? [];
      next.reposRegistered = repos.length;
      next.reposScanned = repos.filter((r) => Boolean(r.last_scan_at)).length;
    } else {
      failures += 1;
    }

    setLive(next);
    if (failures === 3) {
      setError("Could not load live setup checklist status. Retry once the API is reachable.");
    } else if (failures > 0) {
      setPartialNote("Some checklist sources could not be reached; shown states reflect available responses only.");
    }
    setLoading(false);
  }, [orgId]);

  useEffect(() => {
    void fetchStatus();
  }, [fetchStatus]);

  const appHasTelemetry =
    integrations.some((i) => Boolean(i.last_event_at) || (i.events_accepted ?? 0) > 0) ||
    eventsCount > 0;
  const appHasStale = integrations.some((i) => i.health_status === "stale");

  const paths: Array<{
    key: PathKey;
    title: string;
    short: string;
    icon: React.ReactNode;
    status: PathStatus;
    href: string;
    cta: string;
    checks: Array<{ done: boolean; label: string; detail?: string }>;
    steps: string[];
    permissions: string;
    privacy: string;
    coverage: string;
  }> = [
    {
      key: "computer",
      title: "Secure my computer",
      short: "Endpoint Agent",
      icon: <Laptop size={15} aria-hidden="true" />,
      status:
        live.devicesEnrolled === 0
          ? "not_started"
          : live.devicesStale > 0 && live.devicesWithTelemetry === live.devicesStale
            ? "stale"
            : live.devicesWithTelemetry > 0
              ? "verified"
              : "in_progress",
      href: `/app/${orgId}/endpoints`,
      cta: "Open Endpoints & Devices",
      checks: [
        {
          done: live.devicesEnrolled > 0,
          label: "Authorized device enrolled",
          detail: live.devicesEnrolled > 0 ? `${live.devicesEnrolled} device(s) registered` : "No devices enrolled yet",
        },
        {
          done: live.devicesWithTelemetry > 0,
          label: "First real heartbeat / telemetry received",
          detail:
            live.devicesStale > 0
              ? `${live.devicesStale} device(s) currently offline or stale`
              : live.devicesWithTelemetry > 0
                ? `${live.devicesWithTelemetry} device(s) reported telemetry`
                : "Awaiting first agent check-in",
        },
      ],
      steps: [
        "Open Endpoints & Devices and attest ownership of your machine.",
        "Mint a scoped snt_dev_* device token (restricted to that single device).",
        "Run python3 agents/sentinel-agent/sentinel_agent.py enroll ... and once (or run).",
      ],
      permissions:
        "Runs non-root in user space by default (Python 3). Root/admin is not required for user listening ports, processes, Homebrew inventory, or authorized-path FIM. Sockets owned by other users/root and macOS global firewall state require optional elevated visibility.",
      privacy:
        "Local-first by default: telemetry stays on loopback unless you explicitly enroll against a hosted URL. Never collects passwords, tokens, cookies, keystrokes, browser history, raw command lines, or private file contents.",
      coverage:
        "Monitors listening ports, active TCP connections, periodic process snapshots, installed packages (OSV lookup), OS config checks, and authorized-path SHA-256 FIM. Does not replace kernel-level antivirus/EDR or catch short-lived processes between snapshots.",
    },
    {
      key: "application",
      title: "Monitor my application",
      short: "App Telemetry",
      icon: <Plug size={15} aria-hidden="true" />,
      status:
        appsCount === 0
          ? "not_started"
          : appHasStale && !appHasTelemetry
            ? "stale"
            : appHasTelemetry
              ? appHasStale
                ? "stale"
                : "verified"
              : "in_progress",
      href: `/app/${orgId}/integrations`,
      cta: "Open Integrations Wizard",
      checks: [
        {
          done: appsCount > 0,
          label: "Application registered",
          detail: appsCount > 0 ? `${appsCount} application(s)` : "Register an app and environment",
        },
        {
          done: integrations.length > 0,
          label: "Telemetry integration created",
          detail: integrations.length > 0 ? `${integrations.length} integration(s)` : "Choose a framework template",
        },
        {
          done: appHasTelemetry,
          label: "First real telemetry event ingested",
          detail: appHasStale
            ? "One or more integrations are marked stale"
            : appHasTelemetry
              ? `${eventsCount} event(s) visible in workspace`
              : "Awaiting first ingested event",
        },
      ],
      steps: [
        "Register your application and environment (TEST or STAGING).",
        "Open the Integrations Wizard and select Express, Next.js, Spring Boot, FastAPI, Django, or REST.",
        "Configure SENTINEL_INGEST_URL, SENTINEL_INGEST_KEY, and local SENTINEL_ACTOR_HMAC_KEY, then send a connectivity test event.",
      ],
      permissions:
        "Requires application.manage role. TOTP step-up MFA is required to issue a scoped snt_live_* ingestion-only credential.",
      privacy:
        "Uses local keyed HMAC pseudonymisation (usr_<hash>) so raw emails, passwords, JWTs, cookies, and private request bodies are never transmitted. PRODUCTION monitoring remains disabled in the hosted beta until reviewed.",
      coverage:
        "Middleware automatically captures 401/403/429/5xx spikes and restricted route probing. Successful logins, MFA failures, file exports, and admin changes require app-specific event hooks.",
    },
    {
      key: "website",
      title: "Audit my website",
      short: "Web Security",
      icon: <Globe size={15} aria-hidden="true" />,
      status:
        live.webRegistered === 0
          ? "not_started"
          : live.webAudited > 0
            ? "verified"
            : "in_progress",
      href: `/app/${orgId}/web-security`,
      cta: "Open Web Security",
      checks: [
        {
          done: live.webRegistered > 0,
          label: "Website or API URL registered",
          detail: live.webRegistered > 0 ? `${live.webRegistered} domain(s)` : "Add an HTTPS origin",
        },
        {
          done: live.webVerified > 0,
          label: "Domain ownership verified",
          detail:
            live.webVerified > 0
              ? `${live.webVerified} verified`
              : "Publish /.well-known/sentinel-verify.txt or DNS TXT",
        },
        {
          done: live.webAudited > 0,
          label: "First passive security audit completed",
          detail: live.webAudited > 0 ? `${live.webAudited} audited` : "Run an audit after verification",
        },
      ],
      steps: [
        "Register your HTTPS origin under Web Security & Assets.",
        "Publish the generated sentinel-verify=<token> value at /.well-known/sentinel-verify.txt or DNS TXT.",
        "Verify ownership, then run a bounded non-intrusive passive audit.",
      ],
      permissions:
        "Requires application.manage role plus mandatory domain ownership verification before any outbound HTTP check is allowed.",
      privacy:
        "Strictly non-intrusive passive checks (HTTPS, TLS expiry, HSTS, CSP, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, clickjacking, cookie flags, CORS). Strict SSRF guard blocks loopback, RFC1918, link-local, and cloud metadata IPs.",
      coverage:
        "Evaluates publicly observable transport and response header posture only. Never performs exploitation, brute-force testing, or intrusive crawling.",
    },
    {
      key: "repository",
      title: "Scan my repository",
      short: "Supply Chain",
      icon: <GitBranch size={15} aria-hidden="true" />,
      status:
        live.reposRegistered === 0
          ? "not_started"
          : live.reposScanned > 0
            ? "verified"
            : "in_progress",
      href: `/app/${orgId}/vulnerabilities`,
      cta: "Open Vulnerabilities",
      checks: [
        {
          done: live.reposRegistered > 0,
          label: "Authorized repository registered",
          detail: live.reposRegistered > 0 ? `${live.reposRegistered} repo(s)` : "Attest ownership & register",
        },
        {
          done: live.reposScanned > 0,
          label: "First SBOM or vulnerability scan ingested",
          detail: live.reposScanned > 0 ? `${live.reposScanned} scanned` : "Run local script or CI workflow",
        },
      ],
      steps: [
        "Register your repository under Vulnerabilities and attest authorization.",
        "Run node scripts/scan-repo.mjs --dir . locally or add the free .github/workflows/sentinel-scan.yml workflow.",
        "Ingest the sanitised JSON payload and run a free OSV advisory check.",
      ],
      permissions:
        "Explicit ownership/authorization attestation required. Scanning runs locally or inside your own free GitHub Actions runner — hosted Sentinel never clones private repositories.",
      privacy:
        "Raw detected secrets are redacted before ingestion. Only safe finding metadata, locations, and redacted fingerprints are stored.",
      coverage:
        "Supports lockfile SBOMs, OSV vulnerability advisories, and optional Gitleaks/Semgrep imports. Accuracy depends on lockfile coverage and OSV feed freshness.",
    },
  ];

  const current = paths.find((p) => p.key === active) ?? paths[0]!;
  const verifiedCount = paths.filter((p) => p.status === "verified").length;

  return (
    <section className="card onboarding-panel" aria-label="Guided onboarding and setup checklist">
      <div className="card-title-row">
        <div>
          <h2>Guided Setup &amp; Integration Checklist</h2>
          <p className="sub" style={{ fontSize: 12.5, marginTop: 2 }}>
            Choose a path below to review permissions, privacy boundaries, and live setup status ({verifiedCount}/4 paths verified).
          </p>
        </div>
        <div className="btn-group">
          <button
            type="button"
            className="sec btn-sm"
            onClick={() => void fetchStatus()}
            disabled={loading}
          >
            <RefreshCw size={13} aria-hidden="true" />
            <span>Refresh status</span>
          </button>
          {onClose && (
            <button
              type="button"
              className="ghost btn-icon"
              onClick={onClose}
              aria-label="Collapse setup guide"
              title="Collapse setup guide"
            >
              <X size={15} />
            </button>
          )}
        </div>
      </div>

      {error && (
        <StatusBanner
          tone="error"
          role="alert"
          action={
            <button type="button" className="sec btn-sm" onClick={() => void fetchStatus()}>
              Retry
            </button>
          }
        >
          {error}
        </StatusBanner>
      )}
      {partialNote && <StatusBanner tone="warn" role="note">{partialNote}</StatusBanner>}

      <div className="onboarding-tabs" role="tablist" aria-label="Onboarding paths">
        {paths.map((p) => {
          const isSelected = p.key === active;
          return (
            <button
              key={p.key}
              type="button"
              role="tab"
              aria-selected={isSelected}
              className={`onboarding-tab${isSelected ? " onboarding-tab-active" : ""}`}
              onClick={() => setActive(p.key)}
            >
              <div className="onboarding-tab-head">
                <span className="onboarding-tab-icon">{p.icon}</span>
                <span className="onboarding-tab-title">{p.title}</span>
              </div>
              <div className="onboarding-tab-foot">
                <span className="onboarding-tab-short">{p.short}</span>
                <StatusBadge status={statusBadgeKey(p.status)} label={statusLabel(p.status)} />
              </div>
            </button>
          );
        })}
      </div>

      {loading ? (
        <div style={{ marginTop: 14 }}>
          <LoadingSkeleton variant="table" />
        </div>
      ) : (
        <div className="onboarding-body" role="tabpanel" aria-label={current.title}>
          <div className="onboarding-grid">
            <div className="onboarding-col">
              <div className="onboarding-section-title">Live checklist</div>
              <ul className="onboarding-checklist">
                {current.checks.map((ck) => (
                  <CheckRow key={ck.label} done={ck.done} label={ck.label} detail={ck.detail} />
                ))}
              </ul>

              <div className="onboarding-section-title" style={{ marginTop: 14 }}>Setup steps</div>
              <ol className="onboarding-steps">
                {current.steps.map((st, idx) => (
                  <li key={idx}>{st}</li>
                ))}
              </ol>

              <div style={{ marginTop: 14 }}>
                <Link href={current.href} className="btn">
                  <span>{current.cta}</span>
                  <ArrowRight size={14} aria-hidden="true" />
                </Link>
              </div>
            </div>

            <div className="onboarding-col">
              <div className="onboarding-meta-card">
                <div className="onboarding-meta-head">
                  <Lock size={13} aria-hidden="true" />
                  <span>Required permissions</span>
                </div>
                <p>{current.permissions}</p>
              </div>
              <div className="onboarding-meta-card">
                <div className="onboarding-meta-head">
                  <ShieldAlert size={13} aria-hidden="true" />
                  <span>Privacy implications</span>
                </div>
                <p>{current.privacy}</p>
              </div>
              <div className="onboarding-meta-card">
                <div className="onboarding-meta-head">
                  <CheckCircle2 size={13} aria-hidden="true" />
                  <span>What Sentinel can actually monitor</span>
                </div>
                <p>{current.coverage}</p>
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
