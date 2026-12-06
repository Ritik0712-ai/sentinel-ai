"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity, AlertTriangle, ArrowRight, Bot, CheckCircle2, Cpu, Database,
  Eye, FileCheck2, GitMerge, Lock, Pause, Play, Radar, ShieldAlert, ShieldCheck, Sparkles, Terminal, XCircle,
} from "lucide-react";

const HERO_EVENTS = [
  { id: "ev_901", time: "10:41:02Z", type: "authentication.failure", actor: "alice.chen", detail: "5th failed login in 90s", sev: "medium", rule: "RULE-01" },
  { id: "ev_902", time: "10:41:19Z", type: "authentication.success", actor: "alice.chen", detail: "IP 203.0.113.42 not in baseline", sev: "high", rule: "RULE-02 · RULE-03" },
  { id: "ev_903", time: "10:41:44Z", type: "resource.bulk_export", actor: "alice.chen", detail: "billing-customers (18,400 rows)", sev: "critical", rule: "RULE-10 · RULE-13" },
];

const ECOSYSTEM_NODES = [
  {
    id: "telemetry",
    title: "Security Telemetry",
    icon: Terminal,
    summary: "Structured OCSF-informed application events via @sentinel/sdk with automatic secret redaction and durable 202 receipts.",
  },
  {
    id: "detection",
    title: "Deterministic Detection",
    icon: Radar,
    summary: "15 stateful SQL & TypeScript rules (RULE-01..15) evaluate bursts, context baselines, and multi-signal sequences with zero LLM latency.",
  },
  {
    id: "incidents",
    title: "Incident Management",
    icon: GitMerge,
    summary: "Deduplicates noisy alerts into actor- and environment-scoped incidents with optimistic versioning, merge/split, and timeline history.",
  },
  {
    id: "ai-inv",
    title: "Agentic AI Investigation",
    icon: Cpu,
    summary: "Bounded multi-step investigator gathers scoped telemetry and playbooks, producing structured findings with verified citations.",
  },
  {
    id: "rag",
    title: "Hybrid Knowledge RAG",
    icon: Database,
    summary: "Combines pgvector 384-d semantic search (all-minilm) with PostgreSQL full-text search via Reciprocal Rank Fusion over approved playbooks.",
  },
  {
    id: "copilot",
    title: "Conversational Copilot",
    icon: Bot,
    summary: "Organisation-aware security assistant across workspace, app, environment, and incident scopes—enforcing RBAC on every query.",
  },
  {
    id: "response",
    title: "Policy-Governed Response",
    icon: ShieldCheck,
    summary: "Default-deny policies, separation of duties, TOTP step-up approval, and an isolated executor for verified containment.",
  },
  {
    id: "governance",
    title: "Security Governance",
    icon: FileCheck2,
    summary: "SHA-256 hash-chained append-only audit trail, automation freeze controls, retention policies, and AES-256 encrypted backups.",
  },
];

export function HeroAndProblem() {
  const [activeStep, setActiveStep] = useState(2);
  const [playing, setPlaying] = useState(true);
  const [selectedPillar, setSelectedPillar] = useState(ECOSYSTEM_NODES[0]!);

  useEffect(() => {
    if (!playing) return;
    const id = setInterval(() => {
      setActiveStep((s) => (s + 1) % 4);
    }, 3200);
    return () => clearInterval(id);
  }, [playing]);

  return (
    <>
      {/* 3. HERO SECTION */}
      <section className="lp-container" aria-label="Sentinel AI Hero">
        <div className="lp-hero-grid">
          <div>
            <div className="lp-eyebrow">
              <span className="lp-pulse" aria-hidden="true" />
              <span>Application-Aware Security Operations · Local AI Ready</span>
            </div>
            <h1 className="lp-h1">Detect. Understand. Respond.</h1>
            <p className="lp-h1-sub">AI-native security intelligence for modern applications.</p>
            <p className="lp-lead">
              Sentinel AI collects structured application security telemetry, detects suspicious behaviour with deterministic rules, investigates correlated incidents using evidence-grounded local AI, and executes containment only through human-approved, policy-governed workflows.
            </p>

            <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center" }}>
              <a href="#how-it-works" className="lp-btn-primary">
                Explore Interactive Demo <ArrowRight size={16} />
              </a>
              <Link href="/signup" className="lp-btn-secondary">
                Get Started
              </Link>
              <a href="#ai-intelligence" className="lp-btn-ghost">
                View How It Works
              </a>
            </div>

            <div style={{ display: "flex", gap: 20, flexWrap: "wrap", marginTop: 28, paddingTop: 20, borderTop: "1px solid var(--line)", fontSize: 13, color: "var(--mut)" }}>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <ShieldCheck size={15} color="var(--acc)" /> PostgreSQL RLS Tenant Isolation
              </span>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <Cpu size={15} color="var(--acc)" /> Local Ollama (Qwen 2.5 + MiniLM)
              </span>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <Lock size={15} color="var(--acc)" /> Mandatory Human Approval Gate
              </span>
            </div>
          </div>

          {/* Animated Security Operations Command Preview */}
          <div className="lp-window" aria-label="Illustrative Security Operations Preview">
            <div className="lp-window-bar">
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <div className="lp-dots" aria-hidden="true">
                  <span className="lp-dot" /><span className="lp-dot" /><span className="lp-dot" />
                </div>
                <span style={{ fontSize: 12.5, fontWeight: 600 }}>Sentinel Operations Console</span>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span className="lp-demo-tag">Synthetic Illustrative Data</span>
                <button
                  type="button"
                  className="lp-btn-secondary"
                  style={{ padding: "3px 8px", minHeight: 26, fontSize: 11.5 }}
                  onClick={() => setPlaying((p) => !p)}
                  aria-label={playing ? "Pause animation" : "Resume animation"}
                >
                  {playing ? <><Pause size={12} /> Live</> : <><Play size={12} /> Paused</>}
                </button>
              </div>
            </div>

            <div style={{ padding: 16, display: "flex", flexDirection: "column", gap: 12 }}>
              {/* Animated SVG Data Flow Strip */}
              <svg viewBox="0 0 560 54" width="100%" height="54" role="img" aria-label="Telemetry to approved response pipeline">
                <line x1="72" y1="27" x2="205" y2="27" stroke="var(--acc)" strokeWidth="2" className="lp-flow-line" />
                <line x1="205" y1="27" x2="355" y2="27" stroke="var(--acc)" strokeWidth="2" className="lp-flow-line" />
                <line x1="355" y1="27" x2="492" y2="27" stroke="var(--acc)" strokeWidth="2" className="lp-flow-line" />
                {[
                  { x: 10, w: 115, label: "1. SDK Telemetry", active: activeStep >= 0 },
                  { x: 150, w: 118, label: "2. Rule Engine", active: activeStep >= 1 },
                  { x: 294, w: 122, label: "3. AI Grounding", active: activeStep >= 2 },
                  { x: 442, w: 108, label: "4. Approval", active: activeStep >= 3 },
                ].map((n, idx) => (
                  <g key={n.label} onClick={() => { setPlaying(false); setActiveStep(idx); }} style={{ cursor: "pointer" }}>
                    <rect
                      x={n.x}
                      y={7}
                      width={n.w}
                      height={40}
                      rx={8}
                      fill={activeStep === idx ? "var(--elev)" : "var(--bg)"}
                      stroke={n.active ? "var(--acc)" : "var(--line)"}
                      strokeWidth={activeStep === idx ? "1.8" : "1"}
                    />
                    <text x={n.x + n.w / 2} y={31} textAnchor="middle" fill="var(--fg)" fontSize="11.5" fontWeight="600">
                      {n.label}
                    </text>
                  </g>
                ))}
              </svg>

              {/* Synthetic Telemetry Stream */}
              <div style={{ background: "var(--bg)", border: "1px solid var(--line)", borderRadius: 10, padding: 12 }}>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11.5, color: "var(--mut)", marginBottom: 8 }}>
                  <span>INGESTED APPLICATION TELEMETRY (`acme-payments / prod`)</span>
                  <code>202 Accepted · Redacted</code>
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  {HERO_EVENTS.map((ev, idx) => (
                    <div
                      key={ev.id}
                      style={{
                        display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap",
                        padding: "6px 8px", borderRadius: 7,
                        background: idx <= activeStep ? "var(--card)" : "transparent",
                        border: `1px solid ${idx === activeStep ? "var(--acc)" : "var(--line)"}`,
                        fontSize: 12,
                      }}
                    >
                      <span><code>{ev.time}</code> · <strong>{ev.type}</strong> <span style={{ color: "var(--mut)" }}>({ev.actor})</span></span>
                      <span className={`badge sev-${ev.sev}`}>{ev.rule}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Correlated Incident + AI Investigation + Response Gate */}
              <div className="lp-grid-2" style={{ gap: 10 }}>
                <div style={{ background: "var(--bg)", border: "1px solid var(--line)", borderRadius: 10, padding: 12 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                    <span style={{ fontSize: 12, fontWeight: 700 }}>Correlated Incident</span>
                    <span className="badge sev-critical">CRITICAL</span>
                  </div>
                  <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 4 }}>
                    Account Takeover + Sensitive Export
                  </div>
                  <div style={{ fontSize: 12, color: "var(--mut)" }}>
                    AI Investigator (`qwen2.5:1.5b`): <strong>Completed</strong> · 3 citations verified against RLS scope; 1 unknown noted (external IdP MFA log).
                  </div>
                </div>

                <div style={{ background: "var(--bg)", border: "1px solid var(--line)", borderRadius: 10, padding: 12 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                    <span style={{ fontSize: 12, fontWeight: 700 }}>Response Governance</span>
                    <span className="badge sev-medium">PENDING STEP-UP</span>
                  </div>
                  <div style={{ fontSize: 12.5, marginBottom: 6 }}>
                    Proposal: <code>session.revoke</code> on <code>demo-sess-48f1</code>
                  </div>
                  <div style={{ fontSize: 11.5, color: "var(--ok)", display: "flex", alignItems: "center", gap: 5 }}>
                    <CheckCircle2 size={13} /> Policy v2 permits · Requires Owner TOTP
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 4. THE PROBLEM SENTINEL AI SOLVES */}
      <section className="lp-section lp-section-alt" id="problem">
        <div className="lp-container">
          <div className="lp-eyebrow"><AlertTriangle size={13} /> Why Application Teams Struggle</div>
          <h2 className="lp-h2">Application security signals shouldn&apos;t drown in raw logs.</h2>
          <p className="lp-sub">
            Modern SaaS applications generate thousands of authentication, permission, and API events every hour—yet most teams face an impossible choice between blind log storage, noisy alert storms, or unverified AI guesses.
          </p>

          <div className="lp-grid-4" style={{ marginBottom: 28 }}>
            {[
              { title: "Fragmented Logs", desc: "Auth failures, role changes, and data exports live in disconnected stdout streams with no shared actor identity." },
              { title: "Alert Fatigue", desc: "Naive threshold alerts fire dozens of pages for a single attack sequence instead of correlating one incident." },
              { title: "Hidden Threats", desc: "Low-and-slow credential stuffing followed by one sensitive export blends into routine API traffic." },
              { title: "Slow Triage", desc: "Engineers spend hours grepping JSON logs and cross-referencing runbooks during active incidents." },
              { title: "Limited SecOps Staff", desc: "Startups and product teams rarely have a dedicated 24/7 SOC analyst to interpret every anomaly." },
              { title: "Heavyweight Tooling", desc: "Enterprise SIEMs demand weeks of query-language tuning before understanding your app's own roles." },
              { title: "Unsafe Automation", desc: "Giving an LLM direct webhook or database write access risks revoking legitimate customers on a hallucination." },
              { title: "Missing Business Context", desc: "Generic tools don't know whether /api/export was called by an approved finance bot or a hijacked user." },
            ].map((item) => (
              <div key={item.title} className="lp-panel" style={{ padding: 16 }}>
                <strong style={{ fontSize: 14.5 }}>{item.title}</strong>
                <span style={{ fontSize: 13.5, color: "var(--mut)", lineHeight: 1.55 }}>{item.desc}</span>
              </div>
            ))}
          </div>

          {/* Before vs After Comparison */}
          <div className="lp-grid-2">
            <div className="lp-panel" style={{ borderColor: "rgba(248, 113, 113, 0.35)" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8, color: "var(--crit)", fontWeight: 700, fontSize: 14 }}>
                <XCircle size={17} /> Before: Fragmented Ad-Hoc Operations
              </div>
              <ul style={{ margin: "6px 0 0", paddingLeft: 18, color: "var(--mut)", fontSize: 14, lineHeight: 1.75 }}>
                <li>Raw unredacted logs scattered across containers and third-party drains</li>
                <li>40+ duplicate alerts when a single script tests passwords</li>
                <li>Copy-pasting sensitive customer logs into external paid chatbots</li>
                <li>Ad-hoc production SQL or unverified scripts during high-stress containment</li>
                <li>No cryptographic proof of who approved or executed an action</li>
              </ul>
            </div>

            <div className="lp-panel" style={{ borderColor: "rgba(45, 212, 191, 0.45)" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8, color: "var(--acc)", fontWeight: 700, fontSize: 14 }}>
                <CheckCircle2 size={17} /> With Sentinel AI: Unified Evidence-First Workflow
              </div>
              <ul style={{ margin: "6px 0 0", paddingLeft: 18, color: "var(--fg)", fontSize: 14, lineHeight: 1.75 }}>
                <li>Typed SDK normalises events, redacts secrets, and returns durable receipts</li>
                <li>Deterministic rules correlate multi-step signals into one versioned incident</li>
                <li>Local Ollama AI + pgvector RAG investigates within strict PostgreSQL RLS scope</li>
                <li>Independent default-deny policy + TOTP step-up human approval before execution</li>
                <li>Isolated response worker verifies session revocation and writes hash-chained audit</li>
              </ul>
            </div>
          </div>
        </div>
      </section>

      {/* 5. WHAT SENTINEL AI ACTUALLY IS */}
      <section className="lp-section" id="product">
        <div className="lp-container">
          <div className="lp-eyebrow"><Sparkles size={13} /> Platform Definition</div>
          <h2 className="lp-h2">An application-aware security operations platform.</h2>
          <p className="lp-sub">
            Sentinel AI connects directly to your web applications and APIs, combining deterministic detection engineering with bounded agentic AI and human-governed response. Select any capability node below to inspect how the ecosystem fits together.
          </p>

          <div className="lp-grid-2" style={{ alignItems: "stretch" }}>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 10 }}>
              {ECOSYSTEM_NODES.map((node) => {
                const Icon = node.icon;
                const active = selectedPillar.id === node.id;
                return (
                  <button
                    key={node.id}
                    type="button"
                    className={`lp-panel lp-panel-interactive${active ? " active" : ""}`}
                    style={{ padding: 14, flexDirection: "row", alignItems: "center", gap: 10 }}
                    onClick={() => setSelectedPillar(node)}
                  >
                    <span className="lp-icon-box"><Icon size={17} /></span>
                    <span style={{ fontWeight: 600, fontSize: 13.5 }}>{node.title}</span>
                  </button>
                );
              })}
            </div>

            <div className="lp-panel" style={{ justifyContent: "space-between", padding: 24 }}>
              <div>
                <span className="badge" style={{ color: "var(--acc)", marginBottom: 10 }}>Connected Pillar</span>
                <h3 style={{ fontSize: 22, margin: "4px 0 10px" }}>{selectedPillar.title}</h3>
                <p style={{ fontSize: 15, color: "var(--mut)", lineHeight: 1.65, margin: 0 }}>
                  {selectedPillar.summary}
                </p>

                {/* Connected Ecosystem SVG Diagram */}
                <svg viewBox="0 0 460 120" width="100%" height="120" style={{ marginTop: 18 }} role="img" aria-label="Sentinel AI Ecosystem Loop">
                  <line x1="70" y1="60" x2="390" y2="60" stroke="var(--acc)" strokeWidth="1.8" className="lp-flow-line" />
                  {[
                    { x: 12, label: "Telemetry" },
                    { x: 122, label: "Detect & Correlate" },
                    { x: 248, label: "AI + RAG" },
                    { x: 356, label: "Policy & Audit" },
                  ].map((b) => (
                    <g key={b.label}>
                      <rect x={b.x} y={36} width={94} height={48} rx={8} fill="var(--elev)" stroke="var(--line)" />
                      <text x={b.x + 47} y={64} textAnchor="middle" fill="var(--fg)" fontSize="10.5" fontWeight="600">{b.label}</text>
                    </g>
                  ))}
                </svg>
              </div>

              <div style={{ padding: 12, borderRadius: 9, background: "var(--elev)", border: "1px solid var(--line)", fontSize: 13, color: "var(--mut)" }}>
                <strong style={{ color: "var(--fg)" }}>Clear Scope &amp; Complementarity:</strong> Sentinel AI focuses on <em>application-layer</em> authentication, authorisation, data access, and session containment. It complements—and does not claim to replace—endpoint antivirus/EDR, network firewalls, DDoS WAFs, or organisation-wide infrastructure SIEMs.
              </div>
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
