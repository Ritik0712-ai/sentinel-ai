"use client";
import { useState } from "react";
import Link from "next/link";
import { Check, Code2, Copy, Eye, Layers, Terminal, Users } from "lucide-react";

const WALKTHROUGH_TABS = [
  {
    id: "overview",
    label: "Workspace Overview",
    route: "/app/[orgId]",
    caption: "Unified posture strip showing total events, triggered alerts, open incidents, pending response approvals, team memberships, and hash-chained audit records.",
    rows: [
      ["Events Ingested (24h)", "1,284", "healthy"],
      ["Triggered Alerts", "5 correlated", "RULE-01 · 02 · 03 · 10 · 13"],
      ["Open Incidents", "1 critical", "Account Takeover + Export"],
      ["Pending Approvals", "1 awaiting step-up", "session.revoke"],
    ],
  },
  {
    id: "apps",
    label: "Apps & Integrations",
    route: "/app/[orgId]",
    caption: "Onboard applications by criticality, define environments, issue one-time SHA-256-hashed ingest keys (after TOTP step-up), and monitor heartbeat state.",
    rows: [
      ["Acme Customer API", "critical", "production · staging"],
      ["Acme Node SDK", "typescript_sdk", "healthy (1,284 accepted)"],
      ["Webhook Collector", "express", "awaiting_events (0 accepted)"],
    ],
  },
  {
    id: "events",
    label: "Event Explorer",
    route: "/app/[orgId]/events",
    caption: "Filter normalised OCSF-informed security events by type or actor, inspect processing state, and verify that sensitive attributes were redacted at ingress.",
    rows: [
      ["ev_903", "resource.bulk_export", "actor=alice.chen · state=processed"],
      ["ev_902", "authentication.success", "actor=alice.chen · ip=203.0.113.42"],
      ["ev_901", "authentication.failure", "password=[REDACTED] · state=processed"],
    ],
  },
  {
    id: "rules",
    label: "Detection Rules",
    route: "/app/[orgId]/rules",
    caption: "Tune per-environment thresholds, windows, and severities across RULE-01..15, or add time-bounded, audited suppressions without deleting underlying evidence.",
    rows: [
      ["RULE-01", "Repeated auth failures", "medium · threshold >= 5 / 10m"],
      ["RULE-03", "Auth from unapproved context", "medium · compares approved_ips"],
      ["RULE-13", "Correlated auth + sensitive change", "critical · 30m actor window"],
    ],
  },
  {
    id: "incident",
    label: "Incident Investigation",
    route: "/app/[orgId]/incidents/[id]",
    caption: "Inspect correlated alerts, run bounded Qwen 2.5 AI investigations, add analyst comments, split/merge incidents, and resolve with mandatory rationale.",
    rows: [
      ["Incident Status", "detected (v3)", "Severity escalated medium -> critical"],
      ["AI Investigation", "completed (valid)", "4 verified citations · 1 unknown"],
      ["Closure Policy", "Rationale required", "Supports reopen on new evidence"],
    ],
  },
  {
    id: "copilot",
    label: "AI Copilot",
    route: "/app/[orgId]/copilot",
    caption: "Persistent multi-turn workspace assistant with SSE streaming, scope selector (Workspace / App / Env / Incident), and slide-over Evidence Inspector drawer.",
    rows: [
      ["Active Scope", "Entire Workspace", "Enforces RBAC & per-app grants"],
      ["Streaming Engine", "ollama · qwen2.5:1.5b", "Zero DB locks during inference"],
      ["Citation Drawer", "Live DB revalidation", "Opens exact authorised record"],
    ],
  },
  {
    id: "rag",
    label: "Knowledge RAG",
    route: "/app/[orgId]/knowledge",
    caption: "Upload playbooks, runbooks, and policies into pending_review; once approved by an Owner or Security Manager, chunks are indexed in pgvector (384-d) + FTS.",
    rows: [
      ["Account Takeover Playbook", "playbook · tenant", "approved (indexed 384-d + GIN)"],
      ["API Rate-Limit Runbook", "runbook · tenant", "pending_review (excluded from RAG)"],
    ],
  },
  {
    id: "responses",
    label: "Responses & Policies",
    route: "/app/[orgId]/responses",
    caption: "Configure default-deny response policies, toggle emergency Automation Freeze, and approve or reject session.revoke proposals with fresh TOTP step-up.",
    rows: [
      ["Default Response Policy", "active (v1)", "Allowed: session.revoke · TTL 900s"],
      ["Proposal #prop_81a", "pending_approval", "Target: demo-sess-770f (proposer: analyst)"],
      ["Automation Freeze", "inactive", "Step-up required to freeze/unfreeze"],
    ],
  },
  {
    id: "reports",
    label: "Reports & Retention",
    route: "/app/[orgId]/reports",
    caption: "Track daily event quotas and AI model call usage, configure telemetry/report retention windows (1–365d), and download permission-scoped JSON reports.",
    rows: [
      ["Daily Event Quota", "1,284 / 10,000", "Atomic reservation before commit"],
      ["Retention Policy", "30d telemetry · 90d reports", "Audited updates"],
      ["Incident Summary Export", "ready (7d expiry)", "Scoped report.export check"],
    ],
  },
  {
    id: "platform",
    label: "Platform Ops",
    route: "/platform",
    caption: "Separated operator console for outbox queue health, feature flags, and dead-letter job reconciliation—with zero implicit access to customer evidence.",
    rows: [
      ["ai_auto_investigate", "enabled: true", "Feature flag"],
      ["global_response_freeze", "enabled: false", "Emergency platform halt"],
      ["Outbox Queue", "0 dead_letter", "FOR UPDATE SKIP LOCKED + fencing"],
    ],
  },
];

const USE_CASES = [
  {
    title: "Account Takeover Detection",
    rule: "RULE-01 + RULE-02 + RULE-13",
    event: "5 failed logins followed by success from an unapproved IP and data export.",
    evidence: "Correlated actor timeline + context_snapshots IP mismatch.",
    ai: "Links sequence to ATO Playbook, notes missing upstream MFA telemetry, highlights risk.",
    response: "Supported R1: Propose & approve session.revoke.",
  },
  {
    title: "Suspicious Authentication",
    rule: "RULE-01 · RULE-03",
    event: "Credential stuffing bursts or successful sign-in outside approved IP baseline.",
    evidence: "Windowed failure counts and source IP attributes.",
    ai: "Distinguishes likely brute-force from remote employee VPN travel.",
    response: "Supported R1: session.revoke or benign baseline update.",
  },
  {
    title: "Privilege Escalation",
    rule: "RULE-04 · RULE-14",
    event: "authorization.role_changed assigns owner/admin outside known_actors.",
    evidence: "Role transition event + subsequent sensitive access/denial.",
    ai: "Summarises actor history and flags unapproved elevation.",
    response: "Session revocation supported R1; external IAM role rollback is manual/future.",
  },
  {
    title: "Unusual Administrative Actions",
    rule: "RULE-11 · RULE-12",
    event: "administration.configuration_changed or policy weakening by unexpected actor.",
    evidence: "Configuration change event + context baseline comparison.",
    ai: "Checks approved maintenance runbooks and highlights weakened controls.",
    response: "Human triage, incident escalation, and session containment.",
  },
  {
    title: "Sensitive Data Access",
    rule: "RULE-09",
    event: "resource.accessed on a dataset declared in sensitive_resources by unapproved actor.",
    evidence: "Resource classification match + actor identity.",
    ai: "Explains business criticality of the accessed resource.",
    response: "Contain active session via approval workflow.",
  },
  {
    title: "Bulk Data Export",
    rule: "RULE-10",
    event: "resource.bulk_export triggered on customer or billing records.",
    evidence: "Export event + preceding 30-minute actor activity.",
    ai: "Evaluates whether export followed anomalous login or scheduled batch.",
    response: "Immediate human-approved session.revoke + incident report export.",
  },
  {
    title: "Abnormal API Activity",
    rule: "RULE-07 · RULE-08",
    event: "Per-actor request burst (>=50 in 5m) or repeated api.rate_limit_exceeded.",
    evidence: "Windowed event aggregation per actor and endpoint.",
    ai: "Separates runaway client retry loops from scraping abuse.",
    response: "Time-limited audited rule suppression (if benign bug) or session revoke.",
  },
  {
    title: "Permission Violations",
    rule: "RULE-05 · RULE-06",
    event: ">=10 authorization.denied events in 10m or sensitive permission modification.",
    evidence: "Denied endpoint targets and actor role context.",
    ai: "Identifies horizontal privilege probing across tenant routes.",
    response: "Analyst triage and session revocation if probing is hostile.",
  },
  {
    title: "Integration Health & Coverage Gaps",
    rule: "RULE-15",
    event: "integration.heartbeat absent past configured grace or awaiting first event.",
    evidence: "core.integration_health last_receipt_at & last_heartbeat_at.",
    ai: "Clarifies that missing telemetry is a visibility gap—not proof of safety or attack.",
    response: "Inspect SDK key rotation/network health (no false security claims).",
  },
  {
    title: "Conversational Incident Triage",
    rule: "AI Copilot + Hybrid RAG",
    event: "On-call engineer opens workspace and asks 'What threats occurred today?'",
    evidence: "10-domain RBAC-scoped retrieval across events, alerts, playbooks, and policies.",
    ai: "Streams structured Markdown with clickable citations and explicit unknowns.",
    response: "One-click jump to incident or policy-governed proposal form.",
  },
];

const AUDIENCES = [
  { role: "Software Developers", benefit: "Drop in @sentinel/sdk or 1-line Express/Next.js middleware to emit typed security events without building a custom detection pipeline." },
  { role: "Startups", benefit: "Gain structured incident detection, AI triage, and auditable containment at ₹0 local software cost without hiring a full-time SOC." },
  { role: "Security Analysts", benefit: "Work from correlated incidents, versioned timelines, rationale-backed closures, and clickable Copilot citations instead of raw log grep." },
  { role: "Security Engineering Teams", benefit: "Enforce deterministic SQL/TS rules, immutable policy versions, TOTP step-up gates, and PostgreSQL RLS boundaries you can inspect in code." },
  { role: "SaaS Companies", benefit: "Map each customer-facing application and environment with per-application RBAC grants and tamper-evident SHA-256 audit chains." },
  { role: "Application Administrators", benefit: "Manage workspace roles, invitations, active device sessions, retention policies, and emergency automation freezes from one console." },
  { role: "Small & Medium Businesses", benefit: "Run the entire stack—including Qwen 2.5 AI and pgvector—on local hardware so sensitive telemetry stays inside your boundary." },
];

const SDK_SNIPPETS = [
  {
    title: "1. Install & Initialise",
    code: `// Server-side Node.js / TypeScript (never expose snt_live_* keys in browser code)
import { SentinelClient } from "@sentinel/sdk";

export const sentinel = new SentinelClient({
  endpoint: process.env.SENTINEL_API_URL ?? "http://127.0.0.1:4000",
  apiKey: process.env.SENTINEL_INGEST_KEY!, // one-way SHA-256 verified at API
  maxBuffer: 200,
  maxRetries: 3, // retries transient 429/503 with exponential backoff + jitter
});`,
  },
  {
    title: "2. Submit Security Event",
    code: `// Submit a single typed event (or batch up to 100 via sendBatch)
const res = await sentinel.send({
  type: "authentication.failure",
  outcome: "failure",
  actor: { id: "user_482", type: "user" },
  resource: { id: "/api/auth/login", type: "authentication_endpoint" },
  attributes: { ip: "203.0.113.42", reason: "invalid_totp" },
});

// Durable 202 acceptance: event + receipt + outbox job committed atomically
console.log(res.accepted, res.receipts[0]?.id);`,
  },
  {
    title: "3. Express & Next.js Adapters",
    code: `import { expressSecurityMiddleware, withSentinelNext } from "@sentinel/sdk";

// Express: automatically emits auth/access/rate-limit failures (401/403/429)
// Never reads or transmits raw request bodies or credentials.
app.use(expressSecurityMiddleware(sentinel));

// Next.js App Router: wrap any Route Handler
export const POST = withSentinelNext(sentinel, async (req: Request) => {
  return new Response(JSON.stringify({ ok: true }), { status: 200 });
});`,
  },
  {
    title: "4. Verify Durable Receipt",
    code: `// Query processing provenance using the receipt ID returned at ingest
const receipt = await sentinel.getReceipt(res.receipts[0]!.id);

// {
//   id: "d4f8c9...",
//   external_event_id: "7a10...",
//   status: "processed",          // accepted -> processed (after worker evaluation)
//   processing_state: "processed" // RULE-01..15 evaluated & correlated
// }`,
  },
];

export function WalkthroughUseCasesSdk() {
  const [wTab, setWTab] = useState(0);
  const [ucIdx, setUcIdx] = useState(0);
  const [codeTab, setCodeTab] = useState(0);
  const [copied, setCopied] = useState(false);

  const w = WALKTHROUGH_TABS[wTab]!;
  const uc = USE_CASES[ucIdx]!;
  const cs = SDK_SNIPPETS[codeTab]!;

  async function copySdk() {
    try {
      await navigator.clipboard.writeText(cs.code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {}
  }

  return (
    <>
      {/* 11. PRODUCT WALKTHROUGH */}
      <section className="lp-section" id="walkthrough">
        <div className="lp-container">
          <div className="lp-eyebrow"><Eye size={13} /> Actual Product Experience</div>
          <h2 className="lp-h2">Explore every screen before you sign in.</h2>
          <p className="lp-sub">
            Switch across all 10 implemented views of Sentinel AI. All previews below reflect actual routes and data models using sanitised synthetic demonstration records.
          </p>

          <div className="lp-tabs" role="tablist" aria-label="Product screens">
            {WALKTHROUGH_TABS.map((t, idx) => (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={wTab === idx}
                className={`lp-tab${wTab === idx ? " active" : ""}`}
                onClick={() => setWTab(idx)}
              >
                {t.label}
              </button>
            ))}
          </div>

          <div className="lp-window">
            <div className="lp-window-bar">
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <div className="lp-dots" aria-hidden="true"><span className="lp-dot" /><span className="lp-dot" /><span className="lp-dot" /></div>
                <code>{w.route}</code>
              </div>
              <span className="lp-demo-tag">Sanitised Synthetic Preview</span>
            </div>
            <div style={{ padding: 22 }}>
              <h3 style={{ margin: "0 0 6px", fontSize: 19 }}>{w.label}</h3>
              <p style={{ margin: "0 0 16px", color: "var(--mut)", fontSize: 14.5 }}>{w.caption}</p>
              <div style={{ background: "var(--bg)", border: "1px solid var(--line)", borderRadius: 10, overflowX: "auto" }}>
                <table>
                  <thead>
                    <tr><th>Item / Resource</th><th>State / Classification</th><th>Details &amp; Provenance</th></tr>
                  </thead>
                  <tbody>
                    {w.rows.map((r) => (
                      <tr key={r[0]}>
                        <td><strong>{r[0]}</strong></td>
                        <td><span className="badge">{r[1]}</span></td>
                        <td style={{ color: "var(--mut)" }}><code>{r[2]}</code></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 12. USE CASES */}
      <section className="lp-section lp-section-alt" id="use-cases">
        <div className="lp-container">
          <div className="lp-eyebrow"><Layers size={13} /> Applied Security Scenarios</div>
          <h2 className="lp-h2">10 security scenarios—from signal to controlled response.</h2>
          <p className="lp-sub">
            Select any scenario to trace the ingested event, deterministic rule match, retrieved evidence, AI interpretation, and supported R1 containment path.
          </p>

          <div className="lp-grid-2" style={{ gridTemplateColumns: "0.9fr 1.1fr" }}>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 8 }}>
              {USE_CASES.map((u, idx) => (
                <button
                  key={u.title}
                  type="button"
                  className={`lp-panel lp-panel-interactive${ucIdx === idx ? " active" : ""}`}
                  style={{ padding: 12 }}
                  onClick={() => setUcIdx(idx)}
                >
                  <strong style={{ fontSize: 13.5 }}>{u.title}</strong>
                  <code style={{ fontSize: 11.5, color: "var(--acc)" }}>{u.rule}</code>
                </button>
              ))}
            </div>

            <div className="lp-panel" style={{ padding: 24, justifyContent: "space-between" }}>
              <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                  <h3 style={{ margin: 0, fontSize: 20 }}>{uc.title}</h3>
                  <span className="badge" style={{ color: "var(--acc)" }}>{uc.rule}</span>
                </div>
                <div><strong style={{ fontSize: 13, color: "var(--mut)" }}>1. TELEMETRY SIGNAL:</strong><div style={{ fontSize: 14.5 }}>{uc.event}</div></div>
                <div><strong style={{ fontSize: 13, color: "var(--mut)" }}>2. CORRELATED EVIDENCE:</strong><div style={{ fontSize: 14.5 }}>{uc.evidence}</div></div>
                <div><strong style={{ fontSize: 13, color: "var(--mut)" }}>3. AI INTERPRETATION:</strong><div style={{ fontSize: 14.5 }}>{uc.ai}</div></div>
                <div><strong style={{ fontSize: 13, color: "var(--ok)" }}>4. CONTROLLED RESPONSE (R1 SCOPE):</strong><div style={{ fontSize: 14.5 }}>{uc.response}</div></div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 13. WHO SENTINEL AI IS FOR */}
      <section className="lp-section" id="audiences">
        <div className="lp-container">
          <div className="lp-eyebrow"><Users size={13} /> Built for Builders &amp; Defenders</div>
          <h2 className="lp-h2">Designed for product engineers and security teams alike.</h2>
          <p className="lp-sub">
            Sentinel AI bridges application developers who own the code and security practitioners who govern detection, triage, and response.
          </p>

          <div className="lp-grid-3">
            {AUDIENCES.map((a) => (
              <div key={a.role} className="lp-panel">
                <strong style={{ fontSize: 16, color: "var(--acc)" }}>{a.role}</strong>
                <p style={{ margin: 0, fontSize: 14, color: "var(--mut)", lineHeight: 1.6 }}>{a.benefit}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* 14. DEVELOPER EXPERIENCE & REAL SDK */}
      <section className="lp-section lp-section-alt" id="developers">
        <div className="lp-container">
          <div className="lp-grid-2" style={{ alignItems: "center" }}>
            <div>
              <div className="lp-eyebrow"><Code2 size={13} /> Developer Experience</div>
              <h2 className="lp-h2">Instrument your app in minutes with `@sentinel/sdk`.</h2>
              <p className="lp-sub" style={{ marginBottom: 20 }}>
                Actual TypeScript interfaces from <code>packages/sdk/src/index.ts</code>—strictly typed events, automatic retries on transient errors, bounded memory buffers, and drop-in Express and Next.js server wrappers.
              </p>
              <ul style={{ margin: "0 0 24px", paddingLeft: 18, color: "var(--mut)", fontSize: 14.5, lineHeight: 1.75 }}>
                <li>One-way SHA-256 verified machine credentials scoped to a single integration &amp; environment</li>
                <li>Server-side secret redaction ensures accidental password/token fields never persist</li>
                <li>Idempotent event IDs return existing receipts (200) on retry without double-charging quotas</li>
              </ul>
              <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                <Link href="/docs" className="lp-btn-primary">Read SDK Documentation</Link>
                <a href="https://github.com/Ritik0712-ai/sentinel-ai" target="_blank" rel="noopener noreferrer" className="lp-btn-secondary">
                  Inspect Source on GitHub
                </a>
              </div>
            </div>

            <div className="lp-window">
              <div className="lp-window-bar">
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {SDK_SNIPPETS.map((s, idx) => (
                    <button
                      key={s.title}
                      type="button"
                      className={`lp-tab${codeTab === idx ? " active" : ""}`}
                      style={{ padding: "4px 10px", minHeight: 28, fontSize: 12 }}
                      onClick={() => setCodeTab(idx)}
                    >
                      {s.title}
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  className="lp-btn-secondary"
                  style={{ padding: "4px 10px", minHeight: 28, fontSize: 12 }}
                  onClick={copySdk}
                >
                  {copied ? <><Check size={13} /> Copied</> : <><Copy size={13} /> Copy</>}
                </button>
              </div>
              <div style={{ padding: 18, background: "var(--bg)", overflowX: "auto" }}>
                <pre style={{ margin: 0, fontSize: 12.8, lineHeight: 1.6, whiteSpace: "pre" }}><code>{cs.code}</code></pre>
              </div>
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
