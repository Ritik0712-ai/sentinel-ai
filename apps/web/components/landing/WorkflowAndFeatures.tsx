"use client";
import { useEffect, useState } from "react";
import {
  Activity, Archive, BarChart3, Bell, BookOpen, Bot, CheckCheck, ChevronLeft, ChevronRight,
  Code2, Cpu, Database, FileText, Filter, FolderKanban, GitPullRequest, KeyRound,
  Layers, Lock, Play, Pause, Radar, Scale, ServerCog, ShieldAlert, Users, Wrench,
} from "lucide-react";

interface WorkflowStage {
  num: string;
  short: string;
  title: string;
  happens: string;
  processed: string;
  why: string;
  connects: string;
  atoStep: string;
  snippet: string;
}

const STAGES: WorkflowStage[] = [
  {
    num: "01",
    short: "Application",
    title: "Customer Web Application / API",
    happens: "Your Node.js, Express, or Next.js service handles authentication, role changes, and sensitive resource endpoints.",
    processed: "Auth outcomes, actor ID, endpoint/resource identifier, IP context, and safe business metadata.",
    why: "Only the application itself knows domain semantics—such as which route exports customer billing records.",
    connects: "Emits structured security events to the server-side @sentinel/sdk client.",
    atoStep: "Steps 1–3: Attacker submits 5 bad passwords for alice.chen, succeeds from unapproved IP 203.0.113.42, and triggers /api/billing/export.",
    snippet: `// Express / Next.js route emits structured security fact
await sentinel.send({
  type: "resource.bulk_export",
  outcome: "success",
  actor: { id: "alice.chen", type: "user" },
  resource: { id: "billing-export", type: "dataset" },
  attributes: { ip: "203.0.113.42", rows: 18400 }
});`,
  },
  {
    num: "02",
    short: "Sentinel SDK",
    title: "TypeScript SDK (@sentinel/sdk)",
    happens: "Normalises schema v1.0, assigns stable UUID event_id, buffers safely in memory, and retries transient 429/503 errors with jitter.",
    processed: "Bearer credential snt_live_*** (server-only) + batch of up to 100 typed events.",
    why: "Prevents duplicate event IDs during network blips and never exposes ingest keys or raw request bodies to browsers.",
    connects: "POSTs batch over HTTPS to Fastify /api/v1/ingest/events.",
    atoStep: "SDK batches the 5 failures, unapproved-IP login, and bulk export with stable IDs so retries cannot double-count.",
    snippet: `{
  "schema_version": "1.0",
  "event_id": "ev_ato_07",
  "occurred_at": "2026-12-06T10:41:44.000Z",
  "type": "resource.bulk_export",
  "outcome": "success"
}`,
  },
  {
    num: "03",
    short: "Ingestion",
    title: "Durable Atomic Event Ingestion",
    happens: "Verifies SHA-256 credential digest, strips secret keys ([REDACTED]), checks daily quota, deduplicates receipts, and enqueues outbox job in one DB commit.",
    processed: "telemetry.security_events + telemetry.event_receipts + operations.usage_quotas + operations.job_outbox.",
    why: "Guarantees zero silent drops: a 202 receipt is returned only after event and worker obligation commit together under tenant RLS.",
    connects: "Writes job_type='event.process' to operations.job_outbox for asynchronous worker pickup.",
    atoStep: "Any accidental password field in attributes is redacted to [REDACTED]; 7 receipts commit atomically -> HTTP 202.",
    snippet: `HTTP/1.1 202 Accepted
{
  "accepted": 7,
  "duplicates": 0,
  "receipts": [{ "id": "rcpt_8f31...", "status": "accepted" }]
}`,
  },
  {
    num: "04",
    short: "Detection",
    title: "Deterministic Rule Engine (RULE-01..15)",
    happens: "General worker claims outbox job with FOR UPDATE SKIP LOCKED + fencing token, loads versioned context baseline, and runs SQL/TS rules.",
    processed: "Windowed event aggregations + core.context_snapshots (approved_ips, known_actors, sensitive_resources) + active suppressions.",
    why: "Fast, repeatable, zero-hallucination detection that continues operating even if the AI model is offline.",
    connects: "Persists unique detection_matches (keyed by rule_version + match_key) and creates scoped alerts.",
    atoStep: "Step 4: RULE-01 (>=5 failures), RULE-02 (success after failures), RULE-03 (unapproved IP), RULE-10 (bulk export), and RULE-13 fire.",
    snippet: `MATCHED RULES (Environment: production)
- RULE-01 [medium]  5 auth failures in 10m (actor: alice.chen)
- RULE-02 [high]    Success after repeated failures
- RULE-03 [medium]  IP 203.0.113.42 outside approved_ips [10.0.0.1]
- RULE-13 [critical] Suspicious auth + bulk_export in 30m`,
  },
  {
    num: "05",
    short: "Correlation",
    title: "Alert Deduplication & Correlation",
    happens: "Groups related alerts within the same tenant, environment, and correlation_key (actor:alice.chen) and escalates severity.",
    processed: "incidents.alerts + partial unique open-incident index on (organisation_id, environment_id, correlation_key).",
    why: "Eliminates alert fatigue: 5 triggered rules become 1 coherent incident instead of 5 separate pages.",
    connects: "Links alerts via incidents.incident_alerts and transitions incident severity medium -> high -> critical.",
    atoStep: "Step 5: All 5 alerts attach to single correlation key actor:alice.chen; severity escalates to CRITICAL.",
    snippet: `correlation_key = "actor:alice.chen"
linked_alerts   = 5 (0 suppressed)
severity_path   = medium -> high -> critical`,
  },
  {
    num: "06",
    short: "Incident",
    title: "Versioned Security Incident",
    happens: "Maintains full lifecycle (detected -> triaged -> investigating -> resolved / false_positive / benign), assignee, comments, merge & split.",
    processed: "incidents.incidents + incident_status_history + optimistic concurrency version.",
    why: "Gives analysts and developers one authoritative record with tamper-evident state transitions and required closure rationale.",
    connects: "Queues bounded AI investigation (investigation.run) or opens in Dedicated AI Copilot.",
    atoStep: "Incident #inc_ffe7 opens in status 'detected' (version 3) with complete 7-event evidence timeline.",
    snippet: `{
  "incident_id": "inc_ffe7...",
  "severity": "critical",
  "status": "detected",
  "alerts_count": 5,
  "version": 3
}`,
  },
  {
    num: "07",
    short: "AI Investigation",
    title: "Bounded Agentic AI + Hybrid RAG",
    happens: "Executes read-only tools (get_incident, search_security_events, search_security_knowledge via pgvector + FTS), then runs local Qwen 2.5.",
    processed: "Scoped untrusted evidence bundle + approved Account Takeover playbook chunks -> Citation & Grounding Validator.",
    why: "Explains observed facts, plausible benign alternatives, and unknowns—rejecting fabricated or out-of-scope citations.",
    connects: "Publishes intelligence.investigation_reports and proposes session.revoke if policy allows.",
    atoStep: "Steps 6–7: AI cites exact event/alert IDs + ATO Playbook, notes external IdP logs are unknown, and recommends session.revoke.",
    snippet: `validation_status: "valid" (citations: [ev_901, ev_902, ev_903, doc_ato])
observed_facts:    5 failed logins -> IP 203.0.113.42 -> 18.4k row export
unknowns:          Upstream SSO device-trust posture not ingested
recommended:       session.revoke (target: demo-sess-770f)`,
  },
  {
    num: "08",
    short: "Policy Check",
    title: "Independent Default-Deny Policy Engine",
    happens: "Evaluates proposed action against governance.security_policies, policy_versions, approval TTL, and automation_freezes.",
    processed: "Canonical SHA-256 proposal digest (action + target_type + target_id + parameters) + active policy version.",
    why: "AI cannot grant itself authority: without an active policy explicitly allowing session.revoke, proposals are denied (403).",
    connects: "Creates pending_approval proposal bound to exact policy_version and 15-minute expiry.",
    atoStep: "Policy v1 permits session.revoke, verifies automation freeze is inactive, and binds SHA-256 digest.",
    snippet: `policy_check     = ALLOW (action IN ['session.revoke'])
automation_freeze = false
proposer_kind    = "ai" (server-derived; human spoofing blocked)
status           = "pending_approval"`,
  },
  {
    num: "09",
    short: "Approval",
    title: "Human Review & TOTP Step-Up",
    happens: "Owner or Security Manager reviews impact, completes fresh 5-minute TOTP step-up re-authentication, and approves digest.",
    processed: "core.step_ups + governance.response_approvals + separation-of-duties check (human proposers cannot self-approve).",
    why: "Keeps a qualified human in control of every consequential action and prevents stolen-cookie or self-approved changes.",
    connects: "Atomically writes approval, audit record, and response.execute job in one transaction.",
    atoStep: "Step 8: Owner enters fresh 6-digit TOTP code and approves digest; proposal transitions to 'queued'.",
    snippet: `step_up_verified = true (TOTP < 5 min)
self_approval    = prevented (human proposer != approver)
digest_matched   = sha256:9c41...e802 -> QUEUED`,
  },
  {
    num: "10",
    short: "Response",
    title: "Isolated Response Executor (@sentinel/response-worker)",
    happens: "Separate worker running under restricted DB role sentinel_response revalidates org, freeze, policy version, expiry, and approver role before calling target adapter.",
    processed: "Idempotency-keyed POST /sentinel/sessions/:id/revoke + read-only GET verification.",
    why: "Never marks success on HTTP 200 alone: proves the revoked session actually receives 401 on protected resources; marks outcome_unknown on timeout.",
    connects: "Records verified execution reference in governance.response_executions.",
    atoStep: "Steps 9–10: Executor revokes demo-sess-770f and confirms /demo/protected returns 401 session_revoked.",
    snippet: `role             = sentinel_response (NOBYPASSRLS, minimal grants)
dispatch         = POST /sentinel/sessions/demo-sess-770f/revoke
verification     = GET  /sentinel/sessions/demo-sess-770f -> active: false
proposal_status  = "verified"`,
  },
  {
    num: "11",
    short: "Audit & Report",
    title: "Tamper-Evident Audit & Security Reporting",
    happens: "Chains every approval, denial, role change, and execution into append-only SHA-256 audit_records and exports structured JSON reports.",
    processed: "core.audit_records (prev_hash -> hash, UPDATE/DELETE blocked by DB trigger) + operations.reports.",
    why: "Provides post-incident accountability, compliance evidence, and verifiable recovery across refreshes and backups.",
    connects: "Feeds organisation-wide posture metrics and AI Copilot governance queries.",
    atoStep: "Step 10 complete: Audit #42 chains sha256(prev_hash|seq|response.approve...) and incident summary report is exported.",
    snippet: `seq: 42 | action: "response.approve" | result: "success"
prev_hash: "4f09c2...81a0"
hash:      "e83b17...99d4" (append-only trigger enforced)`,
  },
];

const BENTO_FEATURES = [
  { title: "Application Onboarding & Environments", tag: "Core", span: "lp-span-4", icon: FolderKanban, desc: "Register applications by business criticality (low to critical) with isolated production, staging, development, and test environments." },
  { title: "TypeScript SDK & Server Adapters", tag: "Ingest", span: "lp-span-4", icon: Code2, desc: "Typed SentinelClient with bounded memory buffer, exponential backoff/jitter, Express middleware, and Next.js Route Handler wrapper." },
  { title: "Event Explorer & Redaction", tag: "Telemetry", span: "lp-span-4", icon: Filter, desc: "Inspect normalised OCSF-informed events with automatic credential/token redaction ([REDACTED]) and processing-state provenance." },
  { title: "Agentic AI Investigations", tag: "AI · Local", span: "lp-span-6", icon: Cpu, desc: "Bounded multi-step investigator invokes typed read-only tools, enforces call budgets, validates citations against returned records, and never holds DB locks during LLM inference.", preview: "runInvestigation() -> get_incident -> search_events -> hybridSearch -> validateReportCitations()" },
  { title: "Organisation-Aware AI Copilot", tag: "Conversational", span: "lp-span-6", icon: Bot, desc: "Dedicated multi-turn security assistant with persistent threads, SSE token streaming, scope selector (Workspace/App/Env/Incident), and live Evidence Inspector drawer.", preview: "Scopes: Entire Workspace · Application · Environment · Incident | RBAC revalidated on reopen" },
  { title: "Security Context & Baselines", tag: "Context", span: "lp-span-4", icon: Layers, desc: "Versioned snapshots of known actors, sensitive resources, and approved IPs—treating missing context as unknown rather than hostile." },
  { title: "15 Deterministic Detection Rules", tag: "Detection", span: "lp-span-4", icon: Radar, desc: "Built-in catalogue (RULE-01..15) covering credential stuffing, unapproved context, privilege changes, rate-limit abuse, bulk exports, and missing heartbeats." },
  { title: "Alert Deduplication & Incident Lifecycle", tag: "SecOps", span: "lp-span-4", icon: ShieldAlert, desc: "Transactional correlation, severity escalation, ownership assignment, analyst notes, rationale-backed closure, reopen, merge, and split." },
  { title: "Hybrid Knowledge RAG", tag: "pgvector + FTS", span: "lp-span-4", icon: BookOpen, desc: "Upload playbooks and policies through pending_review -> approved workflow; retrieves via 384-d cosine + GIN tsvector Reciprocal Rank Fusion." },
  { title: "Independent Default-Deny Policies", tag: "Governance", span: "lp-span-4", icon: Scale, desc: "Immutable versioned security policies control allowed actions and approval TTLs; any policy change invalidates stale pending approvals." },
  { title: "Step-Up Approval & Isolated Execution", tag: "Response", span: "lp-span-4", icon: KeyRound, desc: "Blocks human self-approval, requires fresh 5-minute TOTP step-up, honours emergency automation freezes, and verifies session revocation." },
  { title: "Dashboards & Coverage Health", tag: "Analytics", span: "lp-span-4", icon: BarChart3, desc: "Real-time counts of ingested events, alerts, open incidents, pending approvals, and integration heartbeat states (healthy / awaiting / stale)." },
  { title: "Notifications & User Preferences", tag: "Alerts", span: "lp-span-4", icon: Bell, desc: "Authenticated TLS 465 SMTP email delivery (verification, critical incidents, response approvals, integration health), scoped in-app notifications, and user channel preferences." },
  { title: "Structured Reports & Data Exports", tag: "Reporting", span: "lp-span-4", icon: FileText, desc: "Generate expiring, permission-checked incident summary reports and step-up-gated organisation exports with full citation provenance." },
  { title: "Hash-Chained Append-Only Audit", tag: "Integrity", span: "lp-span-4", icon: CheckCheck, desc: "Every sensitive mutation and capability denial is chained with SHA-256 (prev_hash -> hash) and protected against UPDATE/DELETE by PostgreSQL triggers." },
  { title: "7-Role RBAC & Per-App Grants", tag: "Access", span: "lp-span-4", icon: Users, desc: "Owner, Admin, Security Manager, Analyst, Developer, Auditor, and Viewer roles with immediate revocation and per-application grant scoping." },
  { title: "Platform Operator Console", tag: "Ops", span: "lp-span-4", icon: ServerCog, desc: "Strictly separated operator principal (no implicit customer telemetry access) for outbox health, feature flags, and dead-letter job reconciliation." },
  { title: "Retention & Encrypted Recovery", tag: "Resilience", span: "lp-span-12", icon: Archive, desc: "Configurable telemetry/report retention windows plus AES-256-CBC (PBKDF2) encrypted logical backups and automated isolated restore drills that cancel in-flight response actions.", preview: "./scripts/backup.sh -> AES-256-CBC + SHA-256 | ./scripts/restore-drill.sh -> verifies RLS & role isolation" },
];

export function WorkflowAndFeatures() {
  const [stageIdx, setStageIdx] = useState(0);
  const [autoPlay, setAutoPlay] = useState(false);

  useEffect(() => {
    if (!autoPlay) return;
    const t = setInterval(() => {
      setStageIdx((i) => (i + 1) % STAGES.length);
    }, 3600);
    return () => clearInterval(t);
  }, [autoPlay]);

  const s = STAGES[stageIdx]!;

  return (
    <>
      {/* 6. INTERACTIVE END-TO-END WORKFLOW */}
      <section className="lp-section lp-section-alt" id="how-it-works">
        <div className="lp-container">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", flexWrap: "wrap", gap: 16, marginBottom: 24 }}>
            <div>
              <div className="lp-eyebrow"><Activity size={13} /> Interactive End-to-End Architecture</div>
              <h2 className="lp-h2">From raw application event to verified containment.</h2>
              <p className="lp-sub" style={{ marginBottom: 0 }}>
                Click any of the 11 pipeline stages—or play the synthetic <strong>Account Takeover</strong> scenario—to inspect the exact data contract, security boundary, and state transition at every hop.
              </p>
            </div>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <button
                type="button"
                className="lp-btn-secondary"
                onClick={() => { setAutoPlay(false); setStageIdx((i) => (i - 1 + STAGES.length) % STAGES.length); }}
                aria-label="Previous stage"
              >
                <ChevronLeft size={16} />
              </button>
              <button
                type="button"
                className="lp-btn-primary"
                onClick={() => setAutoPlay((v) => !v)}
              >
                {autoPlay ? <><Pause size={15} /> Pause Scenario</> : <><Play size={15} /> Play ATO Scenario</>}
              </button>
              <button
                type="button"
                className="lp-btn-secondary"
                onClick={() => { setAutoPlay(false); setStageIdx((i) => (i + 1) % STAGES.length); }}
                aria-label="Next stage"
              >
                <ChevronRight size={16} />
              </button>
            </div>
          </div>

          {/* 11-Stage Interactive Selector */}
          <div className="lp-stage-rail" role="tablist" aria-label="Sentinel AI 11-stage workflow">
            {STAGES.map((st, idx) => (
              <button
                key={st.num}
                type="button"
                role="tab"
                aria-selected={stageIdx === idx}
                className={`lp-stage-btn${stageIdx === idx ? " active" : ""}`}
                onClick={() => { setAutoPlay(false); setStageIdx(idx); }}
              >
                <span className="lp-stage-num">STAGE {st.num}</span>
                <strong style={{ fontSize: 12.5, lineHeight: 1.25 }}>{st.short}</strong>
              </button>
            ))}
          </div>

          {/* Stage Inspector Detail Window */}
          <div className="lp-window" style={{ marginTop: 16 }}>
            <div className="lp-window-bar">
              <div>
                <span className="badge" style={{ color: "var(--acc)", marginRight: 8 }}>Stage {s.num} of 11</span>
                <strong style={{ fontSize: 14 }}>{s.title}</strong>
              </div>
              <span className="lp-demo-tag">Synthetic Scenario: Account Takeover</span>
            </div>

            <div className="lp-grid-2" style={{ padding: 20 }}>
              <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <div>
                  <div style={{ fontSize: 12, fontWeight: 700, color: "var(--acc)", textTransform: "uppercase" }}>What Happens</div>
                  <p style={{ margin: "4px 0 0", fontSize: 14.5, lineHeight: 1.6 }}>{s.happens}</p>
                </div>
                <div>
                  <div style={{ fontSize: 12, fontWeight: 700, color: "var(--mut)", textTransform: "uppercase" }}>Information Processed</div>
                  <p style={{ margin: "4px 0 0", fontSize: 14, color: "var(--mut)", lineHeight: 1.55 }}>{s.processed}</p>
                </div>
                <div>
                  <div style={{ fontSize: 12, fontWeight: 700, color: "var(--mut)", textTransform: "uppercase" }}>Why This Stage Matters</div>
                  <p style={{ margin: "4px 0 0", fontSize: 14, color: "var(--mut)", lineHeight: 1.55 }}>{s.why}</p>
                </div>
                <div>
                  <div style={{ fontSize: 12, fontWeight: 700, color: "var(--mut)", textTransform: "uppercase" }}>Handoff to Next Stage</div>
                  <p style={{ margin: "4px 0 0", fontSize: 14, color: "var(--fg)", lineHeight: 1.55 }}>{s.connects}</p>
                </div>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <div style={{ padding: 14, borderRadius: 10, background: "var(--elev)", border: "1px solid var(--line)" }}>
                  <div style={{ fontSize: 11.5, fontWeight: 700, color: "var(--acc)", textTransform: "uppercase", marginBottom: 4 }}>
                    Account Takeover Walkthrough Trace
                  </div>
                  <div style={{ fontSize: 13.5, lineHeight: 1.55 }}>{s.atoStep}</div>
                </div>
                <div className="md-code" style={{ margin: 0, flex: 1 }}>
                  <div style={{ fontSize: 11, color: "var(--mut)", marginBottom: 6 }}>STAGE PAYLOAD / STATE CONTRACT</div>
                  <pre style={{ margin: 0, whiteSpace: "pre-wrap", fontSize: 12.5, lineHeight: 1.55 }}>{s.snippet}</pre>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 7. PRODUCT FEATURES BENTO GRID */}
      <section className="lp-section" id="features">
        <div className="lp-container">
          <div className="lp-eyebrow"><Wrench size={13} /> Complete Platform Capabilities</div>
          <h2 className="lp-h2">18 integrated modules. Zero mock backends.</h2>
          <p className="lp-sub">
            Every module below is implemented end-to-end across PostgreSQL schemas with forced Row-Level Security, Fastify Zod contracts, background workers, and the Next.js interface.
          </p>

          <div className="lp-bento">
            {BENTO_FEATURES.map((f) => {
              const Icon = f.icon;
              return (
                <article key={f.title} className={`lp-panel ${f.span === "lp-span-12" ? "" : f.span}`} style={f.span === "lp-span-12" ? { gridColumn: "1 / -1" } : undefined}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
                    <span className="lp-icon-box"><Icon size={17} /></span>
                    <span className="badge">{f.tag}</span>
                  </div>
                  <h3 style={{ fontSize: 16.5, margin: "4px 0 0" }}>{f.title}</h3>
                  <p style={{ fontSize: 13.8, color: "var(--mut)", lineHeight: 1.6, margin: 0 }}>{f.desc}</p>
                  {f.preview && (
                    <div className="md-code" style={{ margin: "6px 0 0", padding: "8px 10px", fontSize: 12 }}>
                      <code>{f.preview}</code>
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        </div>
      </section>
    </>
  );
}
