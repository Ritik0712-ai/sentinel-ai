"use client";
import { useState } from "react";
import Link from "next/link";
import {
  ArrowRight, CheckCircle2, ChevronDown, Cpu, Database, ExternalLink,
  GitBranch, HelpCircle, Network, Scale, ShieldCheck,
} from "lucide-react";
import { SentinelLogoMark } from "./LandingNavbar";

const ARCH_COMPONENTS = [
  {
    zone: "Client & Web Boundary",
    name: "Next.js 15 & React 19 (apps/web)",
    role: "Same-origin UI & /api/* reverse proxy",
    detail: "Renders all 16 public and authenticated routes. Holds zero database secrets; proxies /api/* to Fastify so session cookies remain host-scoped (HttpOnly, SameSite=Lax) with X-Frame-Options: DENY and X-Content-Type-Options: nosniff.",
  },
  {
    zone: "Ingress & Identity Boundary",
    name: "Fastify 5 + Better Auth (apps/api)",
    role: "Schema validation, RBAC, MFA & CSRF enforcement",
    detail: "Enforces default-deny route classification, Zod .strict() validation, Better Auth email/password (15+ chars) + TOTP + recovery codes, privileged idle/max session limits, and sets transaction-local PostgreSQL RLS context.",
  },
  {
    zone: "Client Instrumentation",
    name: "Sentinel TypeScript SDK (packages/sdk)",
    role: "Server-side telemetry client & Express/Next wrappers",
    detail: "Authenticates with one-way SHA-256 verified snt_live_* bearer credentials scoped to one integration and environment. Supports bounded buffering, retry with exponential backoff/jitter, and durable receipt lookup.",
  },
  {
    zone: "Storage & Isolation Boundary",
    name: "PostgreSQL 17 + pgvector (packages/database)",
    role: "7 schemas · 13 SQL migrations · 45 FORCE RLS tables",
    detail: "Stores identity, core tenancy, telemetry receipts/events, incidents, intelligence embeddings (vector(384) + GIN tsvector), governance policies, and operations outbox. Normal runtime connects as sentinel_app (NOBYPASSRLS).",
  },
  {
    zone: "Async Processing Boundary",
    name: "General Worker (apps/worker)",
    role: "Transactional outbox consumer & deterministic rule engine",
    detail: "Claims event.process and investigation.run jobs via FOR UPDATE SKIP LOCKED with fencing tokens and expired-lease recovery. Evaluates RULE-01..14 deterministically and correlates alerts into incidents.",
  },
  {
    zone: "Local AI Boundary",
    name: "Ollama · Qwen 2.5 + All-MiniLM (packages/ai)",
    role: "Loopback LLM inference (1.5B) & 384-d embeddings",
    detail: "Runs strictly on local loopback (127.0.0.1:11434) with bounded context and zero paid cloud fallback. DB transactions are never held open during inference; outputs pass deterministic citation & grounding checks.",
  },
  {
    zone: "Governance & Isolated Execution",
    name: "Policy Engine + Response Worker (apps/response-worker)",
    role: "Default-deny policy + restricted sentinel_response role",
    detail: "Separate worker process using sentinel_response DB role (granted access only to governance/outbox/audit). Revalidates org, freeze, policy version, digest, expiry, and approver role before revoking & verifying target demo sessions.",
  },
  {
    zone: "Integrity & Resilience",
    name: "Hash-Chained Audit & Encrypted Backups",
    role: "Tamper-evident SHA-256 chain + AES-256-CBC pg_dump",
    detail: "PostgreSQL triggers forbid UPDATE/DELETE on core.audit_records. Backup scripts encrypt dumps with PBKDF2 AES-256-CBC and rehearse isolated restores that cancel stale in-flight response proposals.",
  },
];

const FAQS = [
  {
    q: "What is Sentinel AI?",
    a: "Sentinel AI is an AI-native application security operations platform for software developers and SaaS teams. It ingests structured application security events via a TypeScript SDK, detects suspicious patterns with deterministic rules, investigates correlated incidents using local RAG + LLM intelligence, and governs containment through human-approved policies.",
  },
  {
    q: "How does Sentinel AI detect security threats?",
    a: "Detection on the hot path is 100% deterministic—never delegated to an LLM. Fifteen built-in SQL and TypeScript rules (RULE-01 through RULE-15) evaluate authentication failure bursts, logins after failures, unapproved context IPs, privilege changes, rate-limit spikes, sensitive resource access, bulk exports, and missing integration heartbeats.",
  },
  {
    q: "Is Sentinel AI an antivirus or endpoint protection agent?",
    a: "No. Sentinel AI operates at the application layer (authentication, permissions, API usage, data access, and application sessions). It complements—and does not replace—endpoint antivirus/EDR, host firewalls, or network intrusion prevention.",
  },
  {
    q: "How does the AI investigate incidents without hallucinating?",
    a: "Both the bounded Investigator and the Dedicated AI Copilot retrieve evidence only through read-only, tenant- and RBAC-scoped queries plus approved pgvector/full-text playbooks. Retrieved logs are isolated as untrusted data, and a post-generation validator verifies every cited ID and rule claim against actual retrieved records—stripping unverified references and requiring explicit disclosure of unknowns.",
  },
  {
    q: "Can Sentinel AI automatically block users or execute destructive actions?",
    a: "No. Consequential actions are never executed autonomously by AI. In R1, the sole supported containment action is allowlisted session revocation (session.revoke) on an authorised target adapter, which requires an active default-deny security policy, separation of duties (human proposers cannot self-approve), and fresh 5-minute TOTP step-up approval.",
  },
  {
    q: "How are AI recommendations and response executions verified?",
    a: "Approved proposals are claimed by a separate @sentinel/response-worker running under a restricted PostgreSQL role (sentinel_response). It revalidates organisation status, automation freeze, policy version, SHA-256 digest, expiry, and approver role, sends an idempotency-keyed revoke request, and performs a read-only verification check proving the session is inactive—never trusting HTTP 200 alone.",
  },
  {
    q: "Does Sentinel AI support local AI models at zero API cost?",
    a: "Yes. Sentinel AI runs natively with local Ollama using Qwen 2.5 (qwen2.5:1.5b) for structured analysis and streaming Copilot chat, and All-MiniLM (all-minilm) for 384-dimensional vector embeddings—verified on an 8 GB RAM Apple Silicon Mac with ₹0 paid inference spend.",
  },
  {
    q: "How is organisation data isolated between tenants?",
    a: "Every tenant-owned table across core, telemetry, incidents, intelligence, governance, and operations enforces PostgreSQL FORCE ROW LEVEL SECURITY keyed to transaction-local set_config('app.organisation_id', ...). The runtime database role (sentinel_app) has NOSUPERUSER and NOBYPASSRLS, and cross-tenant requests return uniform 404 responses.",
  },
  {
    q: "What applications can integrate with Sentinel AI?",
    a: "Any Node.js or TypeScript backend (including Express and Next.js App Router via built-in wrappers) can use @sentinel/sdk, and any language or service can POST JSON batches directly to /api/v1/ingest/events using a scoped bearer key.",
  },
  {
    q: "Does Sentinel AI replace an enterprise SIEM?",
    a: "Not for organisation-wide infrastructure, cloud-provider audit trails, or regulatory log archival across hundreds of third-party appliances. Sentinel AI is purpose-built for deep application-aware security monitoring, rapid developer onboarding, and grounded incident triage.",
  },
  {
    q: "Is Sentinel AI currently commercially available for regulated customer data?",
    a: "Sentinel AI is currently an R1 local flagship engineering release. Commercial multi-tenant SaaS launch for sensitive third-party production data remains intentionally gated behind external email domain verification, managed KMS key custody, legal/trademark clearance, and independent security review.",
  },
  {
    q: "How can developers try the demonstration locally?",
    a: "Clone the GitHub repository, run ./scripts/local-up.sh to start PostgreSQL (pgvector) and Mailpit via Docker Compose, run local Ollama with qwen2.5:1.5b and all-minilm, and sign in or create a workspace at http://localhost:3000.",
  },
];

export function ArchitectureMetricsFaqFooter() {
  const [archIdx, setArchIdx] = useState(0);
  const [openFaq, setOpenFaq] = useState<number | null>(0);

  return (
    <>
      {/* 15. TECHNICAL ARCHITECTURE */}
      <section className="lp-section" id="architecture">
        <div className="lp-container">
          <div className="lp-eyebrow"><Network size={13} /> Verified System Architecture</div>
          <h2 className="lp-h2">Modular monolith with strict process &amp; database isolation.</h2>
          <p className="lp-sub">
            Every box below corresponds to real packages in this repository—no aspirational microservices, message brokers, or unimplemented diagrams. Click any component to inspect its runtime boundary.
          </p>

          {/* Trust-Boundary SVG Topology */}
          <div className="lp-window" style={{ padding: 20, marginBottom: 20 }}>
            <svg viewBox="0 0 980 210" width="100%" height="210" role="img" aria-label="Sentinel AI runtime architecture and trust boundaries">
              {/* Zone backdrops */}
              <rect x="10" y="12" width="195" height="186" rx="10" fill="var(--bg)" stroke="var(--line)" strokeDasharray="4 4" />
              <text x="22" y="32" fill="var(--mut)" fontSize="11" fontWeight="700">UNTRUSTED / EDGE</text>

              <rect x="225" y="12" width="215" height="186" rx="10" fill="var(--bg)" stroke="var(--line)" strokeDasharray="4 4" />
              <text x="237" y="32" fill="var(--mut)" fontSize="11" fontWeight="700">API &amp; AUTH ZONE</text>

              <rect x="460" y="12" width="230" height="186" rx="10" fill="var(--bg)" stroke="var(--line)" strokeDasharray="4 4" />
              <text x="472" y="32" fill="var(--mut)" fontSize="11" fontWeight="700">RLS DATA &amp; OUTBOX</text>

              <rect x="710" y="12" width="260" height="186" rx="10" fill="var(--bg)" stroke="var(--line)" strokeDasharray="4 4" />
              <text x="722" y="32" fill="var(--mut)" fontSize="11" fontWeight="700">ISOLATED WORKERS &amp; LOCAL AI</text>

              {/* Flow lines */}
              <line x1="190" y1="78" x2="240" y2="78" stroke="var(--acc)" strokeWidth="2" className="lp-flow-line" />
              <line x1="190" y1="148" x2="240" y2="148" stroke="var(--acc)" strokeWidth="2" className="lp-flow-line" />
              <line x1="425" y1="112" x2="475" y2="112" stroke="var(--acc)" strokeWidth="2" className="lp-flow-line" />
              <line x1="675" y1="78" x2="725" y2="78" stroke="var(--acc)" strokeWidth="2" className="lp-flow-line" />
              <line x1="675" y1="152" x2="725" y2="152" stroke="var(--acc)" strokeWidth="2" className="lp-flow-line" />

              {/* Nodes */}
              <rect x="24" y="52" width="166" height="50" rx="8" fill="var(--card)" stroke="var(--line)" />
              <text x="107" y="74" textAnchor="middle" fill="var(--fg)" fontSize="12" fontWeight="700">Next.js 15 Web</text>
              <text x="107" y="90" textAnchor="middle" fill="var(--mut)" fontSize="10.5">Same-Origin /api Proxy</text>

              <rect x="24" y="124" width="166" height="50" rx="8" fill="var(--card)" stroke="var(--line)" />
              <text x="107" y="146" textAnchor="middle" fill="var(--fg)" fontSize="12" fontWeight="700">@sentinel/sdk</text>
              <text x="107" y="162" textAnchor="middle" fill="var(--mut)" fontSize="10.5">Bearer snt_live_* Key</text>

              <rect x="240" y="64" width="185" height="96" rx="8" fill="var(--card)" stroke="var(--acc)" />
              <text x="332" y="96" textAnchor="middle" fill="var(--fg)" fontSize="12.5" fontWeight="700">Fastify 5 API</text>
              <text x="332" y="114" textAnchor="middle" fill="var(--mut)" fontSize="10.5">Better Auth + TOTP + RBAC</text>
              <text x="332" y="130" textAnchor="middle" fill="var(--mut)" fontSize="10.5">Zod Strict + Redaction</text>
              <text x="332" y="146" textAnchor="middle" fill="var(--acc)" fontSize="10.5">sentinel_app role</text>

              <rect x="475" y="58" width="200" height="108" rx="8" fill="var(--card)" stroke="var(--acc)" />
              <text x="575" y="88" textAnchor="middle" fill="var(--fg)" fontSize="12.5" fontWeight="700">PostgreSQL 17</text>
              <text x="575" y="106" textAnchor="middle" fill="var(--mut)" fontSize="10.5">45 FORCE RLS Tables</text>
              <text x="575" y="122" textAnchor="middle" fill="var(--mut)" fontSize="10.5">pgvector (384-d) + FTS</text>
              <text x="575" y="138" textAnchor="middle" fill="var(--mut)" fontSize="10.5">Transactional job_outbox</text>
              <text x="575" y="154" textAnchor="middle" fill="var(--acc)" fontSize="10.5">SHA-256 Audit Chain</text>

              <rect x="725" y="48" width="230" height="58" rx="8" fill="var(--card)" stroke="var(--line)" />
              <text x="840" y="72" textAnchor="middle" fill="var(--fg)" fontSize="12" fontWeight="700">General Worker + Ollama</text>
              <text x="840" y="90" textAnchor="middle" fill="var(--mut)" fontSize="10.5">RULE-01..15 · Qwen 2.5 · MiniLM</text>

              <rect x="725" y="122" width="230" height="58" rx="8" fill="var(--card)" stroke="var(--line)" />
              <text x="840" y="146" textAnchor="middle" fill="var(--fg)" fontSize="12" fontWeight="700">Isolated Response Worker</text>
              <text x="840" y="164" textAnchor="middle" fill="var(--acc)" fontSize="10.5">sentinel_response · Verify Revoke</text>
            </svg>
          </div>

          <div className="lp-grid-2" style={{ gridTemplateColumns: "0.95fr 1.05fr" }}>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 8 }}>
              {ARCH_COMPONENTS.map((c, idx) => (
                <button
                  key={c.name}
                  type="button"
                  className={`lp-panel lp-panel-interactive${archIdx === idx ? " active" : ""}`}
                  style={{ padding: 12 }}
                  onClick={() => setArchIdx(idx)}
                >
                  <span style={{ fontSize: 11, color: "var(--acc)", fontWeight: 700 }}>{c.zone}</span>
                  <strong style={{ fontSize: 13.2 }}>{c.name}</strong>
                </button>
              ))}
            </div>

            <div className="lp-panel" style={{ padding: 24, justifyContent: "center" }}>
              <span className="badge" style={{ color: "var(--acc)", alignSelf: "flex-start" }}>{ARCH_COMPONENTS[archIdx]!.zone}</span>
              <h3 style={{ fontSize: 20, margin: "6px 0 4px" }}>{ARCH_COMPONENTS[archIdx]!.name}</h3>
              <div style={{ fontSize: 13.5, fontWeight: 600, color: "var(--fg)", marginBottom: 6 }}>{ARCH_COMPONENTS[archIdx]!.role}</div>
              <p style={{ fontSize: 14.5, color: "var(--mut)", lineHeight: 1.65, margin: 0 }}>{ARCH_COMPONENTS[archIdx]!.detail}</p>
            </div>
          </div>
        </div>
      </section>

      {/* 16. WHAT MAKES SENTINEL AI DIFFERENT */}
      <section className="lp-section lp-section-alt" id="comparison">
        <div className="lp-container">
          <div className="lp-eyebrow"><Scale size={13} /> Architectural Comparison</div>
          <h2 className="lp-h2">Why combine deterministic rules, RAG, and policy governance?</h2>
          <p className="lp-sub">
            An educational look at how Sentinel AI bridges the gaps between raw log aggregators, rigid alert engines, and ungrounded AI wrappers.
          </p>

          <div className="lp-window" style={{ marginBottom: 24, overflowX: "auto" }}>
            <table>
              <thead>
                <tr>
                  <th>Capability</th>
                  <th>Raw Log Monitoring</th>
                  <th>Standalone Rule Engine</th>
                  <th>Generic AI Wrapper</th>
                  <th style={{ color: "var(--acc)" }}>Sentinel AI Approach</th>
                </tr>
              </thead>
              <tbody>
                {[
                  ["App Context Baselines", "Manual query writing", "Static IP/role lists", "Prompt-stuffed text", "Versioned per-env context snapshots"],
                  ["Threat Detection", "Manual search", "Deterministic (high noise)", "Non-deterministic / slow", "15 deterministic rules + actor correlation"],
                  ["Incident Triage", "Manual log correlation", "Alert list only", "Ungrounded prose", "Hybrid pgvector RAG + verified citations"],
                  ["Tenant & App Permissions", "Coarse index access", "Workspace-level", "Often shared context", "PostgreSQL FORCE RLS + per-app RBAC grants"],
                  ["Containment Execution", "None / manual", "Brittle webhooks", "Unsafe tool calling", "Default-deny policy + TOTP step-up + verifier"],
                  ["Inference Privacy & Cost", "N/A", "N/A", "Paid cloud token spend", "Local Ollama (Qwen 2.5 + MiniLM) at ₹0"],
                ].map((r) => (
                  <tr key={r[0]}>
                    <td><strong>{r[0]}</strong></td>
                    <td style={{ color: "var(--mut)" }}>{r[1]}</td>
                    <td style={{ color: "var(--mut)" }}>{r[2]}</td>
                    <td style={{ color: "var(--mut)" }}>{r[3]}</td>
                    <td><strong>{r[4]}</strong></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="lp-grid-3">
            {[
              ["Application-Aware Context", "Understands your environments, declared actors, sensitive resources, and approved IP baselines."],
              ["Evidence-Backed Intelligence", "Every factual claim links to a real event, alert, incident, or approved playbook—or states unknowns."],
              ["Permission-Aware Copilot", "Re-checks RBAC and per-application grants on every query and when reopening saved threads."],
              ["Human-Controlled Responses", "Separation of duties and fresh TOTP re-authentication keep humans in charge of containment."],
              ["Local AI First", "Runs on developer laptops and local servers via Ollama with zero external API data leakage."],
              ["Auditable Decisions", "SHA-256 hash-chained append-only audit records capture both permitted actions and denials."],
            ].map(([title, desc]) => (
              <div key={title} className="lp-panel" style={{ padding: 16 }}>
                <strong style={{ fontSize: 14.5 }}>{title}</strong>
                <span style={{ fontSize: 13.5, color: "var(--mut)", lineHeight: 1.55 }}>{desc}</span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* 17. VERIFIED PROJECT METRICS */}
      <section className="lp-section" id="metrics">
        <div className="lp-container">
          <div className="lp-eyebrow"><CheckCircle2 size={13} /> Factual Repository Evidence · R1 Local Flagship (Dec 2026)</div>
          <h2 className="lp-h2">Measured by automated tests—not invented marketing numbers.</h2>
          <p className="lp-sub">
            Every metric below comes directly from this repository&apos;s executable codebase, SQL migrations, and recorded local &amp; GitHub Actions verification runs.
          </p>

          <div className="lp-grid-4">
            {[
              { val: "15", label: "Deterministic Rules", sub: "RULE-01..15 evaluated in SQL & TypeScript" },
              { val: "196", label: "Verified Automated Tests", sub: "190 API/DB integration & unit + 4 SDK + 2 Config" },
              { val: "13", label: "Reviewed SQL Migrations", sub: "7 schemas · 45 FORCE RLS PostgreSQL tables" },
              { val: "9", label: "Workspace Packages", sub: "5 apps (web, api, 2 workers, demo) + 4 packages" },
              { val: "2", label: "Live Local AI Models", sub: "Qwen 2.5 (1.5B) + All-MiniLM (384-d) on 8 GB RAM" },
              { val: "16+", label: "Next.js App Routes", sub: "Verified in Chromium at 375px & 1280px" },
              { val: "AES-256", label: "Backup & Restore Drill", sub: "PBKDF2 encrypted dump + isolated RLS drill" },
              { val: "₹0", label: "Additional Spend", sub: "Zero paid cloud APIs, zero billing lock-in" },
            ].map((m) => (
              <div key={m.label} className="lp-panel" style={{ padding: 18 }}>
                <div style={{ fontSize: 28, fontWeight: 800, color: "var(--acc)", letterSpacing: "-0.02em", fontVariantNumeric: "tabular-nums" }}>
                  {m.val}
                </div>
                <strong style={{ fontSize: 14.5 }}>{m.label}</strong>
                <span style={{ fontSize: 12.8, color: "var(--mut)" }}>{m.sub}</span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* 18. FAQ SECTION */}
      <section className="lp-section lp-section-alt" id="faq">
        <div className="lp-container">
          <div className="lp-eyebrow"><HelpCircle size={13} /> Frequently Asked Questions</div>
          <h2 className="lp-h2">Clear answers on capabilities, AI safety, and scope.</h2>
          <p className="lp-sub">
            Straightforward technical answers about how Sentinel AI works today and where its boundaries lie.
          </p>

          <div style={{ display: "flex", flexDirection: "column", gap: 10, maxWidth: 920 }}>
            {FAQS.map((f, idx) => {
              const open = openFaq === idx;
              return (
                <div key={f.q} className="lp-faq-item">
                  <button
                    type="button"
                    className="lp-faq-q"
                    aria-expanded={open}
                    onClick={() => setOpenFaq(open ? null : idx)}
                  >
                    <span>{f.q}</span>
                    <ChevronDown size={18} style={{ transform: open ? "rotate(180deg)" : "none", transition: "transform 150ms", flexShrink: 0 }} />
                  </button>
                  {open && <div className="lp-faq-a">{f.a}</div>}
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* 19. FINAL CALL TO ACTION */}
      <section className="lp-section">
        <div className="lp-container">
          <div
            className="lp-window"
            style={{
              padding: "48px 32px",
              textAlign: "center",
              background: "radial-gradient(ellipse 80% 90% at 50% 0%, rgba(45, 212, 191, 0.14), var(--card) 70%)",
            }}
          >
            <div className="lp-eyebrow" style={{ margin: "0 auto 14px" }}>Sentinel AI · R1 Local Flagship</div>
            <h2 className="lp-h2" style={{ maxWidth: 760, margin: "0 auto 12px" }}>
              See the threat. Understand the evidence. Respond with confidence.
            </h2>
            <p style={{ color: "var(--mut)", maxWidth: 640, margin: "0 auto 28px", fontSize: 16, lineHeight: 1.6 }}>
              Explore the interactive architecture above, sign in to the local synthetic workspace, or connect your own local development application with <code>@sentinel/sdk</code>.
            </p>
            <div style={{ display: "flex", justifyContent: "center", gap: 12, flexWrap: "wrap" }}>
              <a href="#how-it-works" className="lp-btn-primary">
                Explore the Demonstration <ArrowRight size={16} />
              </a>
              <Link href="/signup" className="lp-btn-secondary">Create an Account</Link>
              <Link href="/signin" className="lp-btn-secondary">Sign In</Link>
              <Link href="/docs" className="lp-btn-ghost">Read Documentation</Link>
              <a
                href="https://github.com/Ritik0712-ai/sentinel-ai"
                target="_blank"
                rel="noopener noreferrer"
                className="lp-btn-ghost"
              >
                GitHub Repository <ExternalLink size={14} />
              </a>
            </div>
          </div>
        </div>
      </section>

      {/* 20. FOOTER */}
      <footer className="lp-footer">
        <div className="lp-container">
          <div className="lp-footer-grid">
            <div>
              <Link href="/" className="lp-brand">
                <SentinelLogoMark size={26} />
                <span>Sentinel AI</span>
              </Link>
              <p style={{ color: "var(--mut)", fontSize: 13.5, lineHeight: 1.6, margin: "10px 0 12px", maxWidth: 300 }}>
                Detect. Understand. Respond. Application-aware security telemetry, deterministic detection, local RAG intelligence, and human-governed containment.
              </p>
              <span className="badge" style={{ color: "var(--acc)" }}>
                Release Status: R1 Local Flagship (Verified)
              </span>
            </div>

            <div className="lp-footer-col">
              <h3>Product</h3>
              <a href="#product">Platform Overview</a>
              <a href="#how-it-works">Interactive Workflow</a>
              <a href="#ai-copilot">AI Copilot</a>
              <a href="#features">18 Modules</a>
              <a href="#walkthrough">Product Walkthrough</a>
            </div>

            <div className="lp-footer-col">
              <h3>Developers</h3>
              <Link href="/docs">Documentation Overview</Link>
              <Link href="/docs#sdk">TypeScript SDK Guide</Link>
              <Link href="/docs#rules">Detection Rule Catalogue</Link>
              <a href="#architecture">System Architecture</a>
              <a href="https://github.com/Ritik0712-ai/sentinel-ai" target="_blank" rel="noopener noreferrer">
                GitHub Source
              </a>
            </div>

            <div className="lp-footer-col">
              <h3>Security &amp; Governance</h3>
              <a href="#security">Zero-Trust Layers</a>
              <Link href="/docs#security">Security Posture &amp; Scope</Link>
              <Link href="/docs#privacy">Privacy &amp; Data Boundary</Link>
              <Link href="/docs#acceptable-use">Acceptable Use &amp; Terms</Link>
            </div>

            <div className="lp-footer-col">
              <h3>Access &amp; Support</h3>
              <Link href="/signin">Sign In</Link>
              <Link href="/signup">Create Account</Link>
              <a href="#faq">FAQ</a>
              <a href="https://github.com/Ritik0712-ai/sentinel-ai/issues" target="_blank" rel="noopener noreferrer">
                Report an Issue (GitHub)
              </a>
            </div>
          </div>

          <div style={{ marginTop: 36, paddingTop: 20, borderTop: "1px solid var(--line)", display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 12, fontSize: 12.5, color: "var(--mut)" }}>
            <span>Sentinel AI (working project name; commercial trademark clearance pending). Built with zero paid cloud dependencies.</span>
            <span>Commercial production customer launch remains gated per documented security &amp; operational blockers.</span>
          </div>
        </div>
      </footer>
    </>
  );
}
