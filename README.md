<div align="center">

<img src="docs/assets/sentinel-logo.png" alt="Sentinel AI Logo" width="96" height="96" />

# Sentinel AI 2.0

### **Detect. Understand. Respond.**
**Unified AI-Native Application Security Platform for Modern Software Teams**

[![Live Beta](https://img.shields.io/badge/Live_Beta-sentinel--ai--beta--wheat.vercel.app-0ea5e9?style=for-the-badge)](https://sentinel-ai-beta-wheat.vercel.app)
[![Stack](https://img.shields.io/badge/Next.js_15_|_Fastify_5_|_PG17_pgvector-0f172a?style=for-the-badge)](#architecture)
[![AI](https://img.shields.io/badge/Cloudflare_Workers_AI_|_Local_Ollama-10b981?style=for-the-badge)](#ai-security-analyst--hybrid-rag)
[![Tests](https://img.shields.io/badge/Verified_Tests-212%2F212_Passing-16a34a?style=for-the-badge)](#verified-engineering-metrics)
[![Budget](https://img.shields.io/badge/Cloud_Spend-₹0_Free_Tier-6366f1?style=for-the-badge)](#infrastructure--zero-spend-architecture)

</div>

---

## Overview

**Sentinel AI 2.0** is an application-layer cybersecurity operations platform built around the full defensive lifecycle: **Discover → Detect → Investigate → Respond → Improve**.

Modern software teams face fragmented application logs, alert fatigue, unmonitored APIs, dependency vulnerabilities, misconfigured web headers, and slow manual investigations. Sentinel AI unifies:

- **Application SIEM & Telemetry** (32 structured event types, 6 framework templates, durable PostgreSQL ingestion)
- **Deterministic Detection & UEBA** (22 OWASP API Top 10 & MITRE ATT&CK-mapped rules + online Welford statistical baselines)
- **Vulnerability & Repository Security** (SBOM inventory, OSV advisory lookups, secret-redacted Gitleaks/Semgrep ingestion)
- **Web Security Auditing & Asset Inventory** (ownership-verified, SSRF-safe passive TLS/header/CORS/cookie checks)
- **Application-Level Data Loss Prevention (DLP)** (metadata-only bulk download, export, public-share, and deletion policies)
- **Threat Intelligence** (source-attributed CISA Known Exploited Vulnerabilities & MITRE ATT&CK enrichment)
- **Human-Governed SOAR** (default-deny policies, separation of duties, expiring approvals, HMAC-signed adapters, isolated execution)
- **Multi-Domain AI Security Analyst (Copilot)** (permission-aware hybrid `pgvector` + full-text RAG, evidence-grounded citations, local Ollama & Cloudflare Workers AI)
- **Explainable Security Posture Management** (deterministic scoring, historical snapshots, exportable Markdown/JSON executive reports)

> **Scope note:** Sentinel AI complements existing infrastructure security controls. It focuses on application-layer telemetry, configuration, vulnerability, and incident intelligence—it is not an endpoint antivirus/EDR agent or a drop-in replacement for every legacy enterprise SIEM.

---

## Visual Showcase

### Public Product Experience (Dark & Light Themes)
<table>
  <tr>
    <td width="50%">
      <img src="docs/assets/hero-dark.png" alt="Sentinel AI Hero - Dark Mode" />
      <p align="center"><em>Hero Dashboard Preview — Dark Theme</em></p>
    </td>
    <td width="50%">
      <img src="docs/assets/hero-light.png" alt="Sentinel AI Hero - Light Mode" />
      <p align="center"><em>Hero Dashboard Preview — Light Theme</em></p>
    </td>
  </tr>
</table>

### End-to-End Security Workflow & AI Security Analyst
<table>
  <tr>
    <td width="50%">
      <img src="docs/assets/workflow-dark.png" alt="Interactive End-to-End Security Workflow" />
      <p align="center"><em>Interactive 11-Stage Security Pipeline (SDK → Detection → AI → Approval → Audit)</em></p>
    </td>
    <td width="50%">
      <img src="docs/assets/copilot-dark.png" alt="AI Security Analyst Copilot Showcase" />
      <p align="center"><em>Evidence-Grounded AI Copilot with Clickable Citations & Uncertainty Handling</em></p>
    </td>
  </tr>
</table>

### Mobile Responsive Layout (`375px`)
<p align="center">
  <img src="docs/assets/mobile-375.png" alt="Sentinel AI Mobile Responsive View (375px)" width="300" />
</p>

---

## Architecture

Sentinel AI enforces strict trust boundaries between the public web UI, the authenticated API, the PostgreSQL tenant-isolated data plane (`FORCE ROW LEVEL SECURITY`), background processing, AI inference, and isolated response execution.

```mermaid
flowchart TB
    subgraph External["Integrated Applications (e.g. Voxora, StoreIt)"]
        SDK["Sentinel TypeScript SDK / REST / Spring Boot / FastAPI"]
        SCAN["Local & CI Scanner (scripts/scan-repo.mjs)\nOSV · CycloneDX · Gitleaks · Semgrep"]
    end

    subgraph Edge["Frontend (Vercel Hobby · Next.js 15)"]
        WEB["Landing · Auth/MFA · Security Overview · AI Copilot\nIntegrations · Rules/UEBA · Vulns · Web Security · DLP · Threat Intel · SOAR"]
    end

    subgraph Core["Backend API & Adaptive Worker (Render Free · Fastify 5)"]
        API["Fastify REST + SSE API\nBetter Auth · RBAC · Per-App Grants · SSRF Guard · Secret Redaction"]
        WORKER["Bounded Outbox Worker\n22 Detection Rules · Welford UEBA · Incident Correlation · AI Investigations"]
        POLICY["Independent Policy Engine\nDefault-Deny · Separation of Duties · Step-Up MFA"]
    end

    subgraph Data["PostgreSQL 17 + pgvector (Neon Free / Local Docker)"]
        PG["47+ FORCE RLS Tables · Restricted Roles (sentinel_app / sentinel_response)\nTelemetry · Incidents · SBOM/Vulns · Web Audits · DLP · Threat Intel · Audit Chain"]
    end

    subgraph Providers["Zero-Spend AI, Threat Feeds & Email Providers"]
        AI["Cloudflare Workers AI (Hosted)\nLlama 3.1 8B + BGE-Small 384d\n---\nLocal Ollama (Dev)\nQwen 2.5 1.5B + All-MiniLM 384d"]
        MAIL["Gmail REST API over HTTPS (Hosted)\nGmail SMTP TLS 465 (Local)\nMailpit (CI/Tests)"]
        FEEDS["Public Free Feeds\nCISA KEV · OSV API · MITRE ATT&CK"]
    end

    subgraph Isolated["Isolated Execution (Local Only — Disabled in Hosted Beta)"]
        RESP["apps/response-worker\nRestricted sentinel_response DB Role · HMAC Signed Adapters"]
    end

    SDK -- "HTTPS + Scoped API Key" --> API
    SCAN -- "Secret-Redacted JSON" --> API
    WEB -- "Same-Origin HTTPS + CSRF + Cookies" --> API
    API --> PG
    API --> WORKER
    WORKER --> PG
    WORKER --> AI
    API --> AI
    API --> MAIL
    API --> FEEDS
    API --> POLICY
    POLICY -. "Approved Jobs Only" .-> RESP
    RESP -. "Restricted Role" .-> PG
```

---

## Core Platform Capabilities (R1 + Sentinel AI 2.0)

| Module | Route | Key Features |
|---|---|---|
| **Security Overview & Posture** | `/app/[orgId]` | Real-time workspace KPIs, explainable 0–100 operational posture score (with deductions & disclaimer), prioritised remediation recommendations, and exportable Markdown/JSON reports. |
| **AI Security Analyst (Copilot)** | `/app/[orgId]/copilot` | Dedicated multi-turn conversational analyst with scope selector (org/app/env/incident), SSE streaming, persistent history, deterministic queries across incidents/vulns/KEV/web/DLP, clickable citations, and post-revocation narrative withholding. |
| **Integrations & Telemetry** | `/app/[orgId]/integrations` | 4-step Integration Wizard for Express, Next.js, Java Spring Boot, FastAPI, Django, and Generic REST; scoped credentials (`snt_live_*`); live test-event trigger; ingestion health & rejection diagnostics. |
| **Event Explorer** | `/app/[orgId]/events` | Filterable security telemetry across 32 event types (Auth, MFA, API abuse, rate-limit violations, file downloads, exports, public shares, deletions) with automatic secret/body redaction. |
| **Detection Rules & UEBA** | `/app/[orgId]/rules` | 22 configurable, versioned detection rules mapped to OWASP API Security Top 10 & MITRE ATT&CK, plus per-application Welford statistical behaviour baselines and anomaly indicators. |
| **Incidents & Investigations** | `/app/[orgId]/incidents/[id]` | Evidence-backed correlated incident timelines, confidence levels (`low`/`medium`/`high`), `suspicious_indicator` vs `confirmed_attack` classification, and structured AI investigation reports. |
| **Vulnerabilities & Repo Security** | `/app/[orgId]/vulnerabilities` | Ownership-attested repository registry, SBOM component inventory, live `api.osv.dev` batch vulnerability lookups, secret-redacted local/CI scan ingestion, deduplication, and rescan resolution tracking. |
| **Web Security & Asset Inventory** | `/app/[orgId]/web-security` | Unified inventory across apps, envs, integrations, repos, and domains; `http_well_known` / `dns_txt` ownership verification; SSRF-safe passive checks for HTTPS, TLS expiry, HSTS, CSP, XCTO, Referrer, Permissions, Clickjacking, Cookies, and CORS. |
| **Data Protection (DLP)** | `/app/[orgId]/dlp` | Metadata-only per-application DLP thresholds (bulk downloads, exports, public sharing, destructive deletes), sensitivity tiers (`public`/`internal`/`confidential`/`restricted`), and StoreIt Spring Boot telemetry patterns. |
| **Threat Intelligence** | `/app/[orgId]/threat-intel` | Source-attributed CISA Known Exploited Vulnerabilities (KEV) & MITRE ATT&CK catalog with bounded caching and automatic `is_kev` enrichment on workspace vulnerability findings. |
| **Response Centre (SOAR)** | `/app/[orgId]/responses` | Human-governed response proposals across 6 actions (`session.revoke`, `account.suspend`, `api_key.revoke`, `share_link.revoke`, `access.restrict`, `notification.send`), HMAC-signed adapters, step-up MFA approval, separation of duties, and emergency automation freeze. |
| **Knowledge Base (Hybrid RAG)** | `/app/[orgId]/knowledge` | Approved runbooks & security playbooks chunked and indexed with `pgvector` (384d) + PostgreSQL full-text search, strictly isolated by `(embedding_provider, embedding_model)`. |
| **Reports, Retention & Audit** | `/app/[orgId]/reports` | Scoped JSON/PDF/Markdown exports, automated retention & expiry maintenance, tamper-evident hash-chained audit logs, and encrypted backup/restore drills. |
| **Account Security & MFA** | `/account/security` | Local vector SVG QR TOTP enrolment (zero external QR APIs), 6-digit paste-enabled OTP verification, step-up protected recovery code regeneration, session management, and MFA reconfiguration. |

---

## Security & Zero Trust Engineering

- **Authentication & MFA:** Better Auth with `Secure; HttpOnly; SameSite=Lax` cookies, email verification, DB-backed brute-force rate limiting, TOTP MFA with local QR generation, recovery codes, and step-up verification for sensitive mutations.
- **Tenant & Application Isolation:** Every tenant-scoped table enforces PostgreSQL `FORCE ROW LEVEL SECURITY` (`core.current_org()`), paired with RBAC (`owner`, `admin`, `security_manager`, `analyst`, `developer`, `auditor`, `viewer`) and per-application grants (`core.application_grants`).
- **Least-Privilege Database Roles:** Runtime API runs as `sentinel_app` (`NOSUPERUSER NOBYPASSRLS NOINHERIT`); response worker runs as `sentinel_response`. Migration-owner credentials are strictly excluded from the hosted runtime.
- **SSRF & Secret Protection:** Web auditing validates schemes, resolves DNS prior to connection, blocks all private/loopback/link-local/CGNAT/metadata/IPv6-private ranges across every redirect hop, and enforces daily quotas. Telemetry and vulnerability ingestion redact API keys, private keys, JWTs, cookies, raw bodies, and DB URIs before persistence.
- **AI Safety & Grounding:** All workspace telemetry, logs, and user inputs are fenced inside `<untrusted_workspace_data>`. Citations are validated against authorised evidence registries; revoking a user's app grant withholds historical assistant narratives (`RESTRICTED_HISTORICAL_CONTENT`), not merely citation pills.
- **Human-in-the-Loop SOAR:** AI can recommend actions but can never self-approve or execute consequential changes. Proposer identity is derived strictly from server-side authentication context.

---

## Infrastructure & Zero-Spend Architecture

Sentinel AI operates with **₹0 additional infrastructure spend** across three independent profiles:

| Component | Hosted Beta (`APP_ENV=hosted_beta`) | Local Development (`APP_ENV=development`) | Automated Tests & CI |
|---|---|---|---|
| **Frontend** | Vercel Hobby (`Next.js 15`) | `localhost:3000` (`next dev`) | Build + Typecheck + Playwright |
| **Backend API** | Render Free (`Fastify 5`, Singapore) | `localhost:4000` (`tsx`) | Fastify `.inject()` |
| **Database & Vectors** | Neon Free PostgreSQL 17 + `pgvector` | Docker PostgreSQL 17 + `pgvector` (`54329`) | Local / GitHub Actions PG17 |
| **Background Worker** | Adaptive dormant embedded worker (0 SQL when idle) | Standalone `apps/worker` | Direct `processNextJob()` |
| **Response Worker** | Disabled (`RESPONSE_EXECUTION_ENABLED=false`) | Isolated `apps/response-worker` | Isolated `sentinel_response` tests |
| **LLM & Embeddings** | Cloudflare Workers AI (`Llama 3.1 8B` + `BGE-Small 384d`) | Local Ollama (`qwen2.5:1.5b` + `all-minilm 384d`) | Deterministic test provider |
| **Transactional Email** | Gmail REST API over HTTPS (`gmail.send` scope) | Gmail SMTP over TLS 465 | Mailpit (`localhost:1025/8025`) |

---

## Repository Structure

```text
sentinel-ai/
├── apps/
│   ├── api/                    # Fastify 5 REST/SSE API, Better Auth, RBAC, Ingest, Detection, AI Copilot,
│   │                           # Vulnerabilities, Web Security, DLP, Threat Intel, SOAR, Posture & Tests
│   ├── web/                    # Next.js 15 App Router frontend (Landing, Docs, Auth/MFA, 14+ Workspace Modules)
│   ├── worker/                 # Background outbox processor (22 detection rules, Welford UEBA, AI investigations)
│   ├── response-worker/        # Isolated response executor using restricted sentinel_response DB role
│   └── demo-app/               # Synthetic target application for local end-to-end telemetry & containment demos
├── packages/
│   ├── ai/                     # Provider abstraction (Cloudflare Workers AI, Ollama, Deterministic), Hybrid RAG,
│   │                           # Multi-domain Copilot retrieval, citation validation, prompt-injection fencing
│   ├── config/                 # Strict Zod environment validation & hosted_beta fail-closed security guards
│   ├── database/               # PostgreSQL pool builder (Mozilla CA TLS) + 28 ordered SQL migrations (0001–0028)
│   └── sdk/                    # Zero-dependency TypeScript telemetry SDK (@sentinel/sdk) with retries & receipts
├── scripts/
│   ├── local-up.sh             # One-command local startup (Docker PG/Mailpit, migrations, API, workers, web)
│   ├── seed-demo.mjs           # Populates clearly labelled synthetic demo workspace with telemetry & incidents
│   ├── scan-repo.mjs           # Local/CI scanner bridge (OSV, CycloneDX, Gitleaks, Semgrep -> redacted JSON)
│   ├── provision-neon.mjs      # Hardened, free-plan-gated Neon PostgreSQL provisioner with foreign-DB guards
│   ├── provision-voxora-integration.mjs  # Scoped telemetry setup helper for Voxora integration
│   ├── verify-cloudflare-ai.mjs / verify-ollama.mjs / verify-copilot-ollama.mjs
│   ├── gmail-oauth-setup.mjs   # Minimum-scope (gmail.send) Google OAuth helper
│   └── backup.sh / restore-drill.sh      # AES-256 encrypted backup & full RLS/role restoration drill
├── docs/
│   ├── assets/                 # Sanitised screenshots & Sentinel AI logo used in documentation
│   ├── CLOUD_DEPLOYMENT_AND_VOXORA.md    # Hosted beta deployment & Voxora telemetry readiness guide
│   ├── LOCAL_RELEASE.md        # Local flagship release runbook
│   └── *.md                    # 18 authoritative engineering & security specifications
├── CHECKPOINT.md               # Live engineering progress & verification evidence log
├── TASKS.md                    # Milestone & task tracker
└── BLOCKERS.md                 # External/commercial blockers (e.g. M9 pen-test & compliance)
```

---

## Quick Start (Local Development)

### Prerequisites
- **Node.js** `>= 22`, **pnpm** `>= 9`, and **Docker Desktop** (for local PostgreSQL 17 + pgvector & Mailpit).
- *(Optional for local AI)* **Ollama** with `qwen2.5:1.5b` and `all-minilm`:
  ```bash
  ollama pull qwen2.5:1.5b
  ollama pull all-minilm
  ```

### 1. Install, Configure & Migrate
```bash
git clone https://github.com/Ritik0712-ai/sentinel-ai.git
cd sentinel-ai
pnpm install
cp .env.example .env
# Populate AUTH_SECRET (>=32 chars) and local DB URLs in .env

docker compose up -d
pnpm build
node --env-file=.env packages/database/dist/migrate.js
```

### 2. Start the Full Local Stack
```bash
./scripts/local-up.sh
# Optional: seed a clearly labelled synthetic demo workspace
node --env-file=.env scripts/seed-demo.mjs
```
- **Web App:** `http://localhost:3000`
- **Fastify API:** `http://localhost:4000` (`/healthz`, `/readyz`)
- **Mailpit UI (when `MAIL_PROVIDER=mailpit`):** `http://localhost:8025`

### 3. Run Verification Tests
```bash
pnpm build && pnpm typecheck && pnpm test
# Full PostgreSQL integration suite (requires local Docker Postgres)
set -a; source .env; set +a
MAIL_PROVIDER=mailpit pnpm --filter @sentinel/api exec vitest run src/
```

---

## Integrating External Applications

### TypeScript / Node.js (`@sentinel/sdk` — e.g. Voxora)
```ts
import { SentinelClient } from "@sentinel/sdk";

const sentinel = new SentinelClient({
  endpoint: process.env.SENTINEL_API_URL!, // e.g. https://sentinel-ai-api-13do.onrender.com
  apiKey: process.env.SENTINEL_API_KEY!,   // Scoped snt_live_* ingest key
});

await sentinel.track({
  event_type: "auth.login_failed",
  actor_id: "usr_48291",
  outcome: "failure",
  metadata: { ip_hash: "a94f...", reason: "invalid_password" },
});
```

### Java Spring Boot (e.g. StoreIt Metadata-Only DLP)
Use the **Integration Wizard** (`/app/[orgId]/integrations`) and **Data Protection** (`/app/[orgId]/dlp`) pages for copyable Spring Boot, Express, Next.js, FastAPI, Django, and Generic REST snippets. Never transmit raw passwords, tokens, cookies, or private file bytes.

### Local / CI Repository Vulnerability & SBOM Scanning
```bash
# Generates secret-redacted JSON ready for POST /api/v1/organisations/:orgId/repositories/:repoId/ingest-findings
node scripts/scan-repo.mjs --dir /path/to/your-repo \
  --osv osv.json \
  --gitleaks gitleaks.json \
  --semgrep semgrep.json \
  --out sentinel-findings.json
```

---

## Verified Engineering Metrics

All metrics below are directly measured from the repository and recorded verification runs (as of commit `ee2c146`, 13 Dec 2026):

| Metric | Verified Value |
|---|---|
| **Automated API & Security Tests** | **21 test files / 212 tests passing** (unit + real PostgreSQL RLS integration) |
| **Database Schema Migrations** | **28 ordered SQL migrations** (`0001_baseline.sql` – `0028_r29_posture.sql`) |
| **Detection Rules** | **22 rules** (`RULE-01`–`RULE-22`) mapped to OWASP API Top 10 & MITRE ATT&CK |
| **Telemetry Event Taxonomy** | **32 structured event types** across Auth, API Security, and Resource/DLP |
| **Integration Templates** | **6 frameworks** (Express, Next.js, Java Spring Boot, FastAPI, Django, Generic REST) |
| **Workspace Packages & Apps** | **5 apps + 4 shared packages** in a TypeScript pnpm monorepo |
| **Critical Production Advisories** | **0 critical** (`pnpm audit --prod --audit-level=critical`) |

---

## Hosted Beta Limitations

The public deployment at **[sentinel-ai-beta-wheat.vercel.app](https://sentinel-ai-beta-wheat.vercel.app)** is an **invite-only, non-commercial portfolio & beta demonstration** operating on free-tier infrastructure:

- **Account Cap:** Strictly limited to 10 accounts (`REGISTRATION_MODE=invite_only`).
- **Scale-to-Zero Compute:** Render Free sleeps after 15 minutes of inactivity (no artificial keep-alive traffic is used; continuous 24/7 SLA monitoring is not claimed). Accepted SDK events remain durable in Neon PostgreSQL and process automatically when the service wakes.
- **Response Execution:** Consequential target response execution is intentionally disabled (`RESPONSE_EXECUTION_ENABLED=false`) in the hosted beta; full isolated response execution is verified locally via `apps/response-worker`.
- **Compliance & Commercial Readiness:** Sentinel AI is not SOC 2, ISO 27001, or commercially certified. Independent external penetration testing and compliance validation remain gated under `M9` (see [BLOCKERS.md](BLOCKERS.md)).

---

## Authoritative Documentation

| Document | Scope |
|---|---|
| [docs/PRD.md](docs/PRD.md) | Product scope, personas, and release requirements |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System boundaries, services, and trust zones |
| [docs/DATABASE.md](docs/DATABASE.md) | PostgreSQL schemas, RLS invariants, and restricted roles |
| [docs/API.md](docs/API.md) | REST/SSE contracts, error taxonomy, and versioning |
| [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md) | Better Auth, TOTP MFA, recovery codes, and step-up sessions |
| [docs/PERMISSIONS.md](docs/PERMISSIONS.md) | RBAC capability matrix and per-application grants |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, SSRF, redaction, and zero-trust controls |
| [docs/AI_ENGINEERING.md](docs/AI_ENGINEERING.md) | Provider abstraction, hybrid RAG, evidence grounding, and prompt fencing |
| [docs/DETECTION_ENGINE.md](docs/DETECTION_ENGINE.md) | Telemetry ingestion, deterministic rules, UEBA, and correlation |
| [docs/CLOUD_DEPLOYMENT_AND_VOXORA.md](docs/CLOUD_DEPLOYMENT_AND_VOXORA.md) | Zero-spend Neon/Render/Vercel/Cloudflare/Gmail deployment & Voxora guide |
| [docs/LOCAL_RELEASE.md](docs/LOCAL_RELEASE.md) | Local flagship deployment, backup, and restore runbook |
| [docs/TESTING_AND_EVALUATION.md](docs/TESTING_AND_EVALUATION.md) | Verification tiers, adversarial tests, and release gates |
