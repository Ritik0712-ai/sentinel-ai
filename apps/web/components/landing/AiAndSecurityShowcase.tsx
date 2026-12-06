"use client";
import { useState } from "react";
import Link from "next/link";
import {
  Bot, BrainCircuit, CheckCircle2, Cpu, Database, Eye, FileSearch,
  KeyRound, Layers, Lock, Shield, ShieldAlert, ShieldCheck, Sparkles,
} from "lucide-react";

interface DemoCitation {
  ref: string;
  label: string;
  kind: string;
  snippet: string;
}

interface CopilotExample {
  question: string;
  scopeLabel: string;
  facts: string[];
  explanation: string;
  alternatives: string[];
  unknowns: string[];
  recommendations: string[];
  citations: DemoCitation[];
}

const COPILOT_EXAMPLES: CopilotExample[] = [
  {
    question: "What security threats have been detected today?",
    scopeLabel: "Entire Authorised Workspace",
    facts: [
      "1 critical incident [INC-1] is open in Acme Payments API (production), correlating 5 alerts across 7 security events.",
      "RULE-01 (5 auth failures), RULE-02 (login after failures), RULE-03 (unapproved IP 203.0.113.42), and RULE-13 (auth anomaly + bulk export) triggered within a 42-second window [AL-1] [EV-1].",
    ],
    explanation: "Pattern strongly aligns with credential stuffing or password compromise followed by immediate automated billing dataset extraction.",
    alternatives: [
      "Developer or finance operator travelling on an unlisted VPN while running a scheduled export after mistyping credentials.",
    ],
    unknowns: [
      "External identity-provider MFA push telemetry and browser device fingerprint are not ingested in current context.",
    ],
    recommendations: [
      "Review [INC-1] timeline and propose session.revoke on active session demo-sess-770f under Policy v1 (requires Owner TOTP step-up).",
    ],
    citations: [
      { ref: "INC-1", kind: "incident", label: "Incident: Account Takeover + Export (critical)", snippet: "Status: detected · Alerts: 5 · Env: production · Actor: alice.chen" },
      { ref: "AL-1", kind: "alert", label: "Alert: RULE-13 Correlated Auth + Sensitive Change", snippet: "Severity: critical · Window: 30m · Evidence events: 7" },
      { ref: "EV-1", kind: "event", label: "Event: resource.bulk_export (alice.chen)", snippet: "Resource: billing-export · Outcome: success · IP: 203.0.113.42" },
    ],
  },
  {
    question: "Which accounts appear compromised?",
    scopeLabel: "Application: Acme Payments API",
    facts: [
      "Actor `alice.chen` accounts for all 5 failed logins, 1 unapproved-IP login (`203.0.113.42` vs baseline `10.0.0.1`), and 1 sensitive export [EV-1] [AL-1].",
      "Service actor `deploy-bot` appears in declared `known_actors` baseline with 0 anomalous alerts.",
    ],
    explanation: "`alice.chen` exhibits multi-stage account takeover indicators; no other identities in authorised applications have open high/critical alerts.",
    alternatives: ["Shared team test account used from an unrecorded home network."],
    unknowns: ["Whether `alice.chen` reused credentials across other external services."],
    recommendations: ["Confirm out-of-band with `alice.chen`, propose `session.revoke`, and trigger password reset (revokes all active sessions)."],
    citations: [
      { ref: "EV-1", kind: "event", label: "Event: authentication.success (203.0.113.42)", snippet: "Actor: alice.chen · IP outside approved_ips [10.0.0.1]" },
      { ref: "AL-1", kind: "alert", label: "Alert: RULE-02 Success After Repeated Failures", snippet: "5 prior failures within 15m window" },
    ],
  },
  {
    question: "Explain the evidence behind this incident.",
    scopeLabel: "Incident: Account Takeover + Export",
    facts: [
      "10:41:02Z–10:41:14Z: 5 `authentication.failure` events on `/login` (`reason: invalid_credentials`, password field redacted) [AL-2].",
      "10:41:19Z: `authentication.success` from `203.0.113.42` (absent from `context_snapshots` v2) [EV-1].",
      "10:41:44Z: `resource.bulk_export` on sensitive resource `billing-export` [EV-2].",
    ],
    explanation: "Deterministic rules independently matched each stage and correlated them under `actor:alice.chen`.",
    alternatives: ["Password manager sync lag followed by legitimate end-of-month billing export."],
    unknowns: ["Exact HTTP user-agent of the export client (not supplied by SDK caller)."],
    recommendations: ["Compare against approved playbook [DOC-1] before approving session revocation."],
    citations: [
      { ref: "AL-2", kind: "alert", label: "Alert: RULE-01 Repeated Auth Failures", snippet: "Threshold: >=5 in 10m · Matched: 5 events" },
      { ref: "EV-2", kind: "event", label: "Event: resource.bulk_export (billing-export)", snippet: "Resource listed in sensitive_resources baseline" },
      { ref: "DOC-1", kind: "knowledge", label: "Playbook: Account Takeover & Bulk Export", snippet: "Approved v1 · Hybrid RAG match (pgvector + FTS)" },
    ],
  },
  {
    question: "Could this incident be a false positive?",
    scopeLabel: "Incident: Account Takeover + Export",
    facts: [
      "Context snapshot v2 lists only `10.0.0.1` in `approved_ips` and only `deploy-bot` in `known_actors` [INC-1].",
      "No active `rule_suppressions` exist for `alice.chen`.",
    ],
    explanation: "While the sequence is high-risk, an incomplete context baseline (e.g., remote employees' VPN egress IPs omitted) can elevate legitimate work into RULE-03/RULE-13 alerts.",
    alternatives: [
      "Legitimate remote analyst who forgot their passphrase 5 times before exporting monthly billing CSV.",
    ],
    unknowns: ["HR/travel status of `alice.chen` and whether finance scheduled an ad-hoc export."],
    recommendations: [
      "Verify with `alice.chen`; if benign, close incident as `benign` or `false_positive` with mandatory rationale and update `context_snapshots`.",
    ],
    citations: [
      { ref: "INC-1", kind: "incident", label: "Incident: Account Takeover + Export", snippet: "Closure as benign/false_positive requires audited rationale" },
    ],
  },
  {
    question: "What containment actions should I consider?",
    scopeLabel: "Entire Authorised Workspace",
    facts: [
      "Active Security Policy `Demo Response Policy` (v1) permits `session.revoke` with a 900-second approval window [POL-1].",
      "Automation Freeze is currently `inactive`.",
    ],
    explanation: "Playbook [DOC-1] recommends immediate session invalidation for suspected account takeover followed by credential rotation.",
    alternatives: ["If active export jobs are still in flight, enable Emergency Automation Freeze only if false containment would disrupt production."],
    unknowns: ["Whether secondary API tokens exist outside the demo session store."],
    recommendations: [
      "Submit or review `session.revoke` proposal in Responses & Policy; an Owner or Security Manager (distinct from a human proposer) must complete TOTP step-up to queue isolated execution.",
    ],
    citations: [
      { ref: "POL-1", kind: "policy", label: "Policy: Demo Response Policy (active, v1)", snippet: "Allowed: session.revoke · Default-deny for unlisted actions" },
      { ref: "DOC-1", kind: "knowledge", label: "Playbook: Account Takeover & Bulk Export", snippet: "Contain active session via policy-governed revocation" },
    ],
  },
  {
    question: "Summarise my organisation's security posture.",
    scopeLabel: "Entire Authorised Workspace",
    facts: [
      "1 critical application (`Acme Payments API`) monitored with healthy SDK integration (`healthy`, 7 accepted events) [INT-1].",
      "1 open critical incident [INC-1], 1 active default-deny response policy [POL-1], and SHA-256 hash-chained audit logging active.",
    ],
    explanation: "Ingestion, deterministic detection, RAG playbooks, and response governance are operational, with one active incident awaiting human containment decision.",
    alternatives: ["Staging environment has no registered SDK integration yet (coverage gap, not an attack)."],
    unknowns: ["Uninstrumented internal microservices have 0 telemetry visibility until onboarded."],
    recommendations: ["Resolve or contain [INC-1], onboard staging environment SDK, and schedule periodic encrypted backup drills."],
    citations: [
      { ref: "INT-1", kind: "integration", label: "Integration: Acme Node SDK (healthy)", snippet: "Source: typescript_sdk · Accepted events: 7" },
      { ref: "INC-1", kind: "incident", label: "Incident: Account Takeover + Export (critical)", snippet: "Open · Awaiting human review" },
      { ref: "POL-1", kind: "policy", label: "Policy: Demo Response Policy (v1)", snippet: "Active · Step-up approval enforced" },
    ],
  },
];

const AI_PIPELINE_STEPS = [
  {
    title: "1. Permission-Scoped Inputs",
    role: "PostgreSQL RLS + RBAC Grants",
    desc: "Before any prompt is built, short read-only queries filter telemetry, alerts, context baselines, policies, and audit logs strictly to the caller's tenant and granted applications.",
  },
  {
    title: "2. Hybrid RAG (pgvector + FTS)",
    role: "all-minilm (384-d) + GIN tsvector",
    desc: "Approved playbooks are searched via both semantic cosine distance (<=>) and English full-text rank, fused with Reciprocal Rank Fusion (RRF). Revoked docs are excluded immediately.",
  },
  {
    title: "3. Bounded Read-Only Tools",
    role: "Typed Tool Registry + Call Caps",
    desc: "Investigations execute closed-schema read-only tools (max 12 tool calls, max 5 model calls) with zero raw SQL, shell, or arbitrary network access. Logs are wrapped as <untrusted_workspace_data>.",
  },
  {
    title: "4. Local LLM Synthesis",
    role: "Ollama · Qwen 2.5 (1.5B)",
    desc: "Runs locally on Apple Silicon / loopback without sending customer telemetry to paid third-party APIs, and without holding PostgreSQL transactions open during inference.",
  },
  {
    title: "5. Citation & Grounding Validator",
    role: "Deterministic Post-Verification",
    desc: "Verifies every cited ID exists in the returned evidence set, checks RULE-XX claims match actual triggered alerts, strips script/injection payloads, and enforces uncertainty disclosure.",
  },
  {
    title: "6. Policy-Governed Handoff",
    role: "Human Approval Required",
    desc: "AI recommendations never execute directly. Any proposed session.revoke must pass the independent default-deny policy engine, separation of duties, and fresh TOTP step-up.",
  },
];

const ZERO_TRUST_LAYERS = [
  { group: "Identity & Session", name: "Better Auth + Verified Email", detail: "15+ character passphrases, local common-password blocklist, Mailpit/SMTP verification, single-use 30-min reset tokens revoking old sessions, SameSite HttpOnly cookies, and CSRF origin checks." },
  { group: "Identity & Session", name: "Mandatory TOTP MFA & Step-Up", detail: "Owners, Admins, and Security Managers must enrol TOTP before privileged capabilities unlock. Sensitive mutations (key issue/rotate, owner transfer, freeze, response approval, export/delete) require a fresh 5-minute step-up." },
  { group: "Access & Isolation", name: "7-Role RBAC + Default-Deny Routes", detail: "Table-driven capability matrix across Owner, Admin, Security Manager, Analyst, Developer, Auditor, and Viewer. Contract test fails if any Fastify route lacks explicit access classification." },
  { group: "Access & Isolation", name: "Per-Application Grants", detail: "Developers, Analysts, and Auditors only see applications, environments, events, incidents, and Copilot citations explicitly granted in core.application_grants—revalidated on every request." },
  { group: "Access & Isolation", name: "PostgreSQL FORCE RLS & Restricted Roles", detail: "45 tenant tables enforce FORCE ROW LEVEL SECURITY via transaction-local set_config('app.organisation_id', ...). Runtime uses sentinel_app (NOBYPASSRLS, NOSUPERUSER), never the migration owner." },
  { group: "Ingress & AI Safety", name: "One-Way Hashed Scoped Credentials", detail: "Ingest API keys (snt_live_...) are returned once; only SHA-256 digests and prefixes are stored. Rotation or revocation invalidates ingress immediately." },
  { group: "Ingress & AI Safety", name: "Strict Zod Validation & Secret Redaction", detail: "Rejects unknown ownership fields, caps batch/event byte size and JSON depth <= 5, and recursively redacts password, token, secret, cookie, and api_key attributes." },
  { group: "Ingress & AI Safety", name: "AI Retrieval & Prompt-Injection Guards", detail: "Treats logs, documents, and questions as untrusted data; validates citations against permitted retrieval registries; strips fabricated IDs and unsafe HTML/SQL." },
  { group: "Response & Integrity", name: "Default-Deny Policies & Freeze", detail: "Without an active policy explicitly permitting an action, proposals fail closed (403). Policy edits invalidate prior approvals; emergency Automation Freeze halts dispatch." },
  { group: "Response & Integrity", name: "Separation of Duties", detail: "Human-facing endpoints enforce server-derived proposer_kind='human' and block self-approval. Privileged sessions enforce 30-minute idle and 12-hour max lifetimes." },
  { group: "Response & Integrity", name: "Isolated Response Worker", detail: "Executes in a separate process under sentinel_response DB role, revalidating org, freeze, policy version, digest, expiry, and approver role—marking outcome_unknown on timeout rather than blind-retrying." },
  { group: "Response & Integrity", name: "Append-Only Hash-Chained Audit", detail: "Every consequential action and capability denial is linked via SHA-256 (prev_hash -> hash) and guarded by a PostgreSQL trigger blocking UPDATE and DELETE." },
  { group: "Response & Integrity", name: "AES-256 Encrypted Backups & Restore Drills", detail: "Logical dumps encrypted with AES-256-CBC (PBKDF2), chmod 600, SHA-256 verified, and tested in an isolated restore DB that cancels stale queued responses." },
];

export function AiAndSecurityShowcase() {
  const [exIdx, setExIdx] = useState(0);
  const [activeCite, setActiveCite] = useState<DemoCitation | null>(COPILOT_EXAMPLES[0]!.citations[0]!);
  const [aiStep, setAiStep] = useState(0);
  const [ztIdx, setZtIdx] = useState(4);

  const ex = COPILOT_EXAMPLES[exIdx]!;

  return (
    <>
      {/* 8. DEDICATED AI COPILOT SHOWCASE */}
      <section className="lp-section lp-section-alt" id="ai-copilot">
        <div className="lp-container">
          <div className="lp-eyebrow"><Bot size={13} /> Flagship Conversational Intelligence</div>
          <h2 className="lp-h2">Meet Sentinel AI Copilot: organisation-aware, citation-grounded.</h2>
          <p className="lp-sub">
            Not an isolated chat widget buried inside a ticket—Sentinel AI Copilot is a dedicated workspace assistant that queries authorised applications, telemetry, rules, incidents, playbooks, and policies while enforcing PostgreSQL RLS and RBAC on every turn.
          </p>

          <div className="lp-window">
            <div className="lp-window-bar">
              <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                <div className="lp-dots" aria-hidden="true"><span className="lp-dot" /><span className="lp-dot" /><span className="lp-dot" /></div>
                <strong style={{ fontSize: 13 }}>✦ Sentinel AI Copilot</strong>
                <span className="badge" style={{ color: "var(--acc)" }}>Scope: {ex.scopeLabel}</span>
                <span className="badge">ollama · qwen2.5:1.5b</span>
              </div>
              <span className="lp-demo-tag">Synthetic Representative Example (Not Live Inference)</span>
            </div>

            <div className="lp-grid-2" style={{ padding: 20, gridTemplateColumns: "0.85fr 1.15fr" }}>
              {/* Example Questions Selector */}
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <div style={{ fontSize: 12, fontWeight: 700, color: "var(--mut)", textTransform: "uppercase" }}>
                  Select a Security Question
                </div>
                {COPILOT_EXAMPLES.map((item, idx) => (
                  <button
                    key={item.question}
                    type="button"
                    className={`lp-panel lp-panel-interactive${exIdx === idx ? " active" : ""}`}
                    style={{ padding: "11px 13px" }}
                    onClick={() => {
                      setExIdx(idx);
                      setActiveCite(item.citations[0] ?? null);
                    }}
                  >
                    <span style={{ fontSize: 13.5, fontWeight: 600 }}>{item.question}</span>
                    <span style={{ fontSize: 11.5, color: "var(--mut)" }}>Scope: {item.scopeLabel}</span>
                  </button>
                ))}
              </div>

              {/* Structured Grounded Response + Citation Inspector */}
              <div style={{ background: "var(--bg)", border: "1px solid var(--line)", borderRadius: 12, padding: 18, display: "flex", flexDirection: "column", gap: 12 }}>
                <div style={{ alignSelf: "flex-end", background: "var(--elev)", border: "1px solid var(--line)", borderRadius: "10px 10px 2px 10px", padding: "8px 12px", fontSize: 13.5, fontWeight: 600 }}>
                  {ex.question}
                </div>

                <div style={{ fontSize: 13.8, lineHeight: 1.6 }}>
                  <div style={{ fontWeight: 700, color: "var(--acc)", fontSize: 12.5, textTransform: "uppercase", marginBottom: 4 }}>Observed Facts</div>
                  <ul style={{ margin: "0 0 10px", paddingLeft: 18 }}>
                    {ex.facts.map((f) => <li key={f}>{f}</li>)}
                  </ul>

                  <div style={{ fontWeight: 700, fontSize: 12.5, textTransform: "uppercase", marginBottom: 4 }}>Suspected Explanation &amp; Alternatives</div>
                  <p style={{ margin: "0 0 6px", color: "var(--fg)" }}>{ex.explanation}</p>
                  <p style={{ margin: "0 0 10px", color: "var(--mut)", fontSize: 13 }}>
                    <strong>Benign alternative:</strong> {ex.alternatives[0]}
                  </p>

                  <div style={{ fontWeight: 700, color: "var(--med)", fontSize: 12.5, textTransform: "uppercase", marginBottom: 4 }}>Unknowns &amp; Evidence Gaps</div>
                  <p style={{ margin: "0 0 10px", color: "var(--mut)", fontSize: 13 }}>{ex.unknowns[0]}</p>

                  <div style={{ fontWeight: 700, color: "var(--ok)", fontSize: 12.5, textTransform: "uppercase", marginBottom: 4 }}>Policy-Controlled Recommendation</div>
                  <p style={{ margin: 0, fontSize: 13.5 }}>{ex.recommendations[0]}</p>
                </div>

                {/* Clickable Citations */}
                <div style={{ paddingTop: 10, borderTop: "1px solid var(--line)" }}>
                  <div style={{ fontSize: 11.5, color: "var(--mut)", marginBottom: 6 }}>
                    Readable Evidence Citations (click any pill to inspect):
                  </div>
                  <div>
                    {ex.citations.map((c) => (
                      <button
                        key={c.ref}
                        type="button"
                        className="cite-pill"
                        style={activeCite?.ref === c.ref ? { borderColor: "var(--acc)" } : undefined}
                        onClick={() => setActiveCite(c)}
                      >
                        [{c.ref}] {c.label}
                      </button>
                    ))}
                  </div>
                  {activeCite && (
                    <div style={{ marginTop: 8, padding: "9px 12px", borderRadius: 8, background: "var(--card)", border: "1px solid var(--line)", fontSize: 12.5 }}>
                      <strong style={{ color: "var(--acc)" }}>[{activeCite.ref}] {activeCite.kind.toUpperCase()}:</strong> {activeCite.snippet}
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>

          <div className="lp-grid-4" style={{ marginTop: 18 }}>
            {[
              { t: "4 Authorised Scopes", d: "Switch seamlessly between Entire Workspace, Application, Environment, or Incident." },
              { t: "Persistent Multi-Turn", d: "PostgreSQL-backed conversation history with rename, reopen, regenerate, and bounded memory." },
              { t: "Revalidated Citations", d: "Historical citations are re-filtered on reopen if an application grant or role changes." },
              { t: "Zero Direct Execution", d: "Copilot can never revoke sessions directly—actions route through Policy + TOTP approval." },
            ].map((c) => (
              <div key={c.t} className="lp-panel" style={{ padding: 15 }}>
                <strong style={{ fontSize: 14 }}>{c.t}</strong>
                <span style={{ fontSize: 13, color: "var(--mut)" }}>{c.d}</span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* 9. HOW THE AI WORKS */}
      <section className="lp-section" id="ai-intelligence">
        <div className="lp-container">
          <div className="lp-eyebrow"><BrainCircuit size={13} /> AI Engineering &amp; Guardrails</div>
          <h2 className="lp-h2">Deterministic rules detect. Bounded AI explains. Humans decide.</h2>
          <p className="lp-sub">
            Sentinel AI separates fast, deterministic threat detection from assistive AI investigation—so detection never depends on LLM uptime, and AI output is verified against real records before you act.
          </p>

          <div className="lp-grid-3" style={{ marginBottom: 20 }}>
            {AI_PIPELINE_STEPS.map((st, idx) => (
              <button
                key={st.title}
                type="button"
                className={`lp-panel lp-panel-interactive${aiStep === idx ? " active" : ""}`}
                onClick={() => setAiStep(idx)}
              >
                <span className="badge" style={{ color: "var(--acc)" }}>{st.role}</span>
                <strong style={{ fontSize: 15.5 }}>{st.title}</strong>
                <span style={{ fontSize: 13.5, color: "var(--mut)", lineHeight: 1.55 }}>{st.desc}</span>
              </button>
            ))}
          </div>

          <div className="lp-panel" style={{ background: "var(--elev)" }}>
            <div className="lp-grid-2">
              <div>
                <strong style={{ fontSize: 15 }}>Why Rules + AI Beat Either Alone</strong>
                <p style={{ fontSize: 13.8, color: "var(--mut)", lineHeight: 1.6, margin: "6px 0 0" }}>
                  <strong>Rule-based detection (`RULE-01..15`)</strong> runs in milliseconds using SQL window queries and exact thresholds—predictable, auditable, and immune to prompt injection. <strong>Agentic AI (`Qwen 2.5` + `all-minilm` pgvector RAG)</strong> then connects the dots across alerts, context snapshots, and playbooks to explain <em>why</em> it matters and what remains unknown.
                </p>
              </div>
              <div>
                <strong style={{ fontSize: 15 }}>Honest AI Limitations &amp; Fail-Closed Design</strong>
                <p style={{ fontSize: 13.8, color: "var(--mut)", lineHeight: 1.6, margin: "6px 0 0" }}>
                  No LLM—local or cloud—is infallible. If Ollama is unreachable, Sentinel AI marks the investigation <code>incomplete</code> (never fabricating a fake report) while deterministic monitoring continues uninterrupted. Unverified citations or unsafe payloads are stripped automatically.
                </p>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 10. SECURITY & ZERO TRUST SECTION */}
      <section className="lp-section lp-section-alt" id="security">
        <div className="lp-container">
          <div className="lp-eyebrow"><Shield size={13} /> Defense-in-Depth Architecture</div>
          <h2 className="lp-h2">Zero-trust boundaries from browser cookie to database row.</h2>
          <p className="lp-sub">
            Security controls are enforced in PostgreSQL roles, row-level policies, cryptographic digests, and isolated processes—not merely hidden buttons in React. Inspect all 13 implemented layers below.
          </p>

          <div className="lp-grid-2" style={{ gridTemplateColumns: "0.95fr 1.05fr", alignItems: "start" }}>
            <div style={{ display: "flex", flexDirection: "column", gap: 6, maxHeight: 460, overflowY: "auto", paddingRight: 4 }}>
              {ZERO_TRUST_LAYERS.map((l, idx) => (
                <button
                  key={l.name}
                  type="button"
                  className={`lp-panel lp-panel-interactive${ztIdx === idx ? " active" : ""}`}
                  style={{ padding: "10px 14px", flexDirection: "row", justifyContent: "space-between", alignItems: "center" }}
                  onClick={() => setZtIdx(idx)}
                >
                  <span style={{ fontWeight: 600, fontSize: 13.5 }}>{idx + 1}. {l.name}</span>
                  <span className="badge" style={{ fontSize: 11 }}>{l.group}</span>
                </button>
              ))}
            </div>

            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <div className="lp-panel" style={{ padding: 24 }}>
                <span className="badge" style={{ color: "var(--acc)", alignSelf: "flex-start" }}>
                  Layer {ztIdx + 1} of {ZERO_TRUST_LAYERS.length} · {ZERO_TRUST_LAYERS[ztIdx]!.group}
                </span>
                <h3 style={{ fontSize: 21, margin: "6px 0 4px" }}>{ZERO_TRUST_LAYERS[ztIdx]!.name}</h3>
                <p style={{ fontSize: 14.8, color: "var(--mut)", lineHeight: 1.65, margin: 0 }}>
                  {ZERO_TRUST_LAYERS[ztIdx]!.detail}
                </p>
              </div>

              <div className="lp-panel" style={{ borderColor: "rgba(251, 191, 36, 0.35)" }}>
                <strong style={{ fontSize: 14, color: "var(--med)" }}>Transparency: Implemented Controls vs Pending Commercial Validation</strong>
                <p style={{ fontSize: 13.2, color: "var(--mut)", lineHeight: 1.6, margin: 0 }}>
                  All 13 technical controls above are implemented in this repository and verified via automated integration tests against real PostgreSQL and Better Auth. Sentinel AI is currently an <strong>R1 local flagship engineering release</strong>—it has <strong>not</strong> undergone third-party penetration testing and does <strong>not</strong> claim SOC 2, ISO 27001, HIPAA, or GDPR certification. Do not ingest real regulated customer PII until independent review and managed KMS controls are established.
                </p>
              </div>
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
