<div align="center">

<img src="docs/assets/sentinel-logo.png" alt="Sentinel AI Logo" width="96" height="96" />

# Sentinel AI 4.3

### **Detect. Understand. Respond.**
**Unified Local-First & Cloud AI-Native Cybersecurity Platform**

[![Release](https://img.shields.io/badge/Release-v4.3.1-0d9488?style=for-the-badge)](https://github.com/Ritik0712-ai/sentinel-ai/releases/tag/v4.3.1)
[![Live Beta](https://img.shields.io/badge/Live_Beta-sentinel--ai--beta--wheat.vercel.app-0ea5e9?style=for-the-badge)](https://sentinel-ai-beta-wheat.vercel.app)
[![Stack](https://img.shields.io/badge/Next.js_15_|_Fastify_5_|_PG17_pgvector_|_Tauri_v2-0f172a?style=for-the-badge)](#architecture)
[![AI](https://img.shields.io/badge/Cloudflare_Workers_AI_|_Local_Ollama-10b981?style=for-the-badge)](#zero-spend-architecture)
[![Tests](https://img.shields.io/badge/Verified_Tests-267_Passing-16a34a?style=for-the-badge)](#verified-engineering-metrics)
[![Security Audit](https://img.shields.io/badge/Security_Audit-v4.3.1_Published-0f766e?style=for-the-badge)](docs/security-audit/SECURITY_AUDIT_REPORT.md)
[![License](https://img.shields.io/badge/License-Apache--2.0-3b82f6?style=for-the-badge)](LICENSE)
[![Budget](https://img.shields.io/badge/Cloud_Spend-₹0_Free_Tier-6366f1?style=for-the-badge)](#zero-spend-architecture)

</div>

---

## Overview

**Sentinel AI 4.3** is an open-source (`Apache-2.0`), local-first and cloud-compatible cybersecurity operations platform covering the full defensive lifecycle: **Discover → Detect → Investigate → Respond → Improve**.

It unifies **6 core security domains** across applications, endpoints, websites, supply chains, containers, and cloud posture — paired with a native **Tauri v2 Desktop Companion (v3.4.0)**, a non-root Python endpoint agent, deterministic **Security Doctor** assessments, vector PDF reporting, evidence-grounded AI Copilot analysis, and human-governed SOAR responses.

- **Unified 6-Domain Security Posture** — Endpoints & Devices, Applications & APIs, Web Security, Repositories & Supply Chain, Containers, and Cloud Posture (CSPM)
- **Native Endpoint Agent & Desktop Companion (v3.4.0)** — Bundled Python agent, 5-step guided onboarding (zero Terminal commands), per-mode isolated OS Keychain credentials, live ports/connections/processes/software views, and native notifications
- **Sentinel Security Doctor** — Deterministic, explainable host checks with honest coverage transparency (never displays a misleading `100` score or letter grade when coverage is partial or unassessed)
- **Application SIEM, Rule Studio & UEBA** — 32 structured event types, 22 OWASP API Top 10 & MITRE ATT&CK rules, custom rules with 7-day dry-run replay, maintenance suppression windows, and Welford statistical baselines
- **General-Purpose Multi-User Telemetry** — Explicit `TEST` / `STAGING` / `PRODUCTION` modes with app-scoped HMAC actor pseudonymisation (no mandatory `SENTINEL_TEST_EMAIL`) and 6 framework templates
- **Supply Chain, Containers & Cloud Posture** — Lockfile SBOM extraction, live `api.osv.dev` lookups, reviewable PR proposals (auto-merge disabled), env-value-stripped container risk checks, and read-only AWS/Azure CSPM evaluators
- **Optional On-Demand Defensive Telemetry** — Metadata-only integration with `osqueryi`, `yara`, `clamscan`, and `trivy` plus MITRE ATT&CK cross-source correlation (strictly on-demand — zero background daemons)
- **AI Security Analyst & Hybrid RAG** — Multi-turn Copilot with SSE streaming, natural-language Event Explorer translation, remediation drafting, clickable citations, and post-revocation narrative withholding
- **Vector PDF Reporting Engine** — Pure `pdfkit` A4 executive overview, endpoint, project, and incident investigation reports with KPI grids, radial gauges, charts, paginated tables, and observed-facts vs AI-analysis separation
- **Human-Governed SOAR** — Default-deny policies, separation of duties, step-up MFA approval, HMAC-signed adapters, and isolated execution via `sentinel_response`

> **Honest scope note:** Sentinel AI is a lightweight, transparent cybersecurity operations platform built for developers, personal machines, and authorized workloads. Its endpoint agent uses **non-root periodic snapshots** rather than kernel-level EDR/EndpointSecurity tracing or enterprise antivirus. Cloud and container evaluators are recommendation-only, and consequential response execution remains disabled in the restricted hosted beta.

---

## Download and run the desktop app (macOS)

**Free source build — no Apple Developer membership, App Store purchase, or paid license required.** The Desktop Companion v3.4.0 has been verified on Apple Silicon M2. The app's configured minimum macOS version is 12.0; other macOS versions and Intel hardware have not been independently verified. A public signed/notarized installer is not currently available: download the source and build a local `.app` instead.

### 1. Install the free prerequisites (one time)

- [Node.js](https://nodejs.org/) 22 or newer and [pnpm](https://pnpm.io/installation) (the repository pins `pnpm@12.25.1`).
- [Python 3](https://www.python.org/downloads/) 3.10 or newer (required to run the bundled agent scripts).
- [Rust](https://rustup.rs/) stable, including Cargo.
- macOS Xcode Command Line Tools (includes Git). If not already installed, open Terminal and run:

```bash
xcode-select --install
```

After installing the tools, reopen Terminal and check `git --version`, `node --version`, `pnpm --version`, `python3 --version`, `rustc --version`, and `cargo --version`.

### 2. Download the source and build

Use GitHub **Code → Download ZIP** ([download source ZIP](https://github.com/Ritik0712-ai/sentinel-ai/archive/refs/heads/main.zip)) and extract it, or clone with Git (recommended for future updates):

```bash
git clone https://github.com/Ritik0712-ai/sentinel-ai.git
cd sentinel-ai
```

If you downloaded the ZIP, use `cd` to enter the extracted `sentinel-ai-main` folder instead. From the repository root:

```bash
cd apps/desktop
pnpm dlx @tauri-apps/cli@2 build --bundles app
open "src-tauri/target/release/bundle/macos/Sentinel AI.app"
```

The build automatically bundles the Python agent resources. The first build needs internet access, disk space, and may take several minutes. With the default Cargo target directory, the app is at `apps/desktop/src-tauri/target/release/bundle/macos/Sentinel AI.app` relative to the repository root. If you set `CARGO_TARGET_DIR`, look under that directory instead. After a successful launch, you can drag your locally built `Sentinel AI.app` into Applications in Finder and reopen it normally.

### 3. Connect and start monitoring

| Operating mode | Choose this if… | Setup |
|---|---|---|
| **Hosted HTTPS Beta** | You want to use the desktop app with the existing hosted dashboard. | Sign in at [Sentinel AI](https://sentinel-ai-beta-wheat.vercel.app). Hosted registration is restricted and capped at 10 accounts; an approved account and internet access are required. No local Docker or Ollama is needed. The free backend can sleep. |
| **Local Loopback** | You want your own independent stack and local telemetry/AI. | From the repository root, install the dependencies in the [local setup guide](docs/LOCAL_INSTALLATION.md), then run `./scripts/install-local.sh` and `./scripts/sentinel-local.sh start`. Open `http://127.0.0.1:3000` to create your local account/workspace. The local API is `http://127.0.0.1:4000`; configure Ollama for local AI. No hosted-beta account is required. |

Complete the desktop app's guided onboarding:

1. Choose Hosted or Local mode and review the telemetry disclosure. Only enroll a device you own or are authorized to monitor.
2. Run the backend connection check. In Hosted mode, allow time for the free API to wake up if idle.
3. In the matching web dashboard, open your workspace → **Endpoints & Devices**, enroll your device, and generate the scoped `snt_dev_*` credential.
4. Enter the Device ID and token in the desktop wizard. The app stores the token in the OS Keychain. Keep it private.
5. Confirm telemetry delivery, select **Start Monitoring**, then run **Security Doctor**. Review findings and remediation guidance in the desktop app and verify your device appears in the dashboard.

> **Security and platform status:** This is a locally built development app, not a publicly signed or notarized installer. Keep Gatekeeper, SIP, and other OS security protections enabled. If your Mac blocks the build, stop and use the documented local web/agent route instead. Native Intel macOS, Windows, and Linux remain unverified; see [platform support](docs/PLATFORM_SUPPORT.md). Sentinel AI is a non-root periodic monitoring tool, not a replacement for antivirus or kernel-level endpoint protection.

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

### Sentinel AI 4.3 — Unified 6-Domain Web Dashboard
<p align="center">
  <img src="docs/assets/dashboard-overview-dark.png" alt="Sentinel AI 4.3 Unified 6-Domain Security Overview" width="100%" />
</p>
<p align="center"><em>Security Overview with 7 Live KPIs, Module Shortcuts, Honest Single-Snapshot Posture, and Unified 6-Domain Posture</em></p>

### Sentinel Desktop Companion v3.4.0 (Tauri v2 — Apple Silicon M2)
<table>
  <tr>
    <td width="50%">
      <img src="docs/assets/desktop-doctor-dark.png" alt="Sentinel Desktop Security Doctor" />
      <p align="center"><em>Security Doctor — Honest Coverage Transparency &amp; Remediation</em></p>
    </td>
    <td width="50%">
      <img src="docs/assets/desktop-monitoring-dark.png" alt="Sentinel Desktop Monitoring Controls" />
      <p align="center"><em>Monitoring — Live PID Status &amp; Allowlisted 4×2 Lifecycle Controls</em></p>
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
      <p align="center"><em>Evidence-Grounded AI Copilot with Clickable Citations &amp; Uncertainty Handling</em></p>
    </td>
  </tr>
</table>

### Mobile Responsive Layout (`375px`)
<p align="center">
  <img src="docs/assets/mobile-375.png" alt="Sentinel AI Mobile Responsive View (375px)" width="300" />
</p>

---

## Architecture

Sentinel AI enforces strict trust boundaries across the public web app, desktop companion, native endpoint agent, Fastify API, PostgreSQL `FORCE ROW LEVEL SECURITY` data plane, AI providers, and isolated response execution.

```mermaid
flowchart TB
    subgraph Endpoints["Endpoints & Optional On-Demand Scanners"]
        DESKTOP["Sentinel Desktop v3.4.0 (Tauri v2)\nBundled Python Agent · OS Keychain · No Shell Plugin"]
        AGENT["Native Python Agent (v3.2.0)\nPorts · Connections · Processes · Config · FIM · Offline Queue"]
        OPT["Optional On-Demand Scanners (Zero Daemons)\ntrivy · osqueryi · yara · clamscan"]
    end

    subgraph External["Applications, Cloud & Repositories"]
        SDK["@sentinel/sdk / Express / Next.js / Spring Boot / FastAPI / Django"]
        SCAN["CLIs: scan-repo.mjs · scan-containers.mjs · collect-cloud-posture.mjs"]
    end

    subgraph Edge["Web Frontend (Vercel Hobby · Next.js 15)"]
        WEB["Overview · AI Copilot · Endpoints & Fleet · Doctor · Rules Studio\nVulns/SBOM · Web Security · DLP · Threat Intel · Cloud · Containers · Defensive · SOAR · Reports"]
    end

    subgraph Core["Backend API & Adaptive Worker (Render Free · Fastify 5)"]
        API["Fastify REST + SSE API + PDFKit Vector Reports\nBetter Auth · TOTP MFA · RBAC · Per-App Grants · SSRF Guard · Redaction"]
        WORKER["Bounded Outbox Worker\n22 Rules + Custom Studio · Welford UEBA · Attack Graph · AI Investigations"]
        POLICY["Independent Policy Engine\nDefault-Deny · Separation of Duties · Step-Up MFA"]
    end

    subgraph Data["PostgreSQL 17 + pgvector (Neon Free / Local Docker)"]
        PG["38 Ordered SQL Migrations (0001–0038)\nFORCE RLS · Immutable Audit Ledger · Restricted Roles (sentinel_app / sentinel_response)"]
    end

    subgraph Providers["Zero-Spend AI, Threat Feeds & Email"]
        AI["Cloudflare Workers AI (Hosted): Llama 3.1 8B + BGE-Small 384d\nLocal Ollama (Dev): qwen2.5:1.5b + all-minilm 384d"]
        MAIL["Gmail REST API HTTPS (Hosted) · Gmail SMTP TLS 465 (Local) · Mailpit (CI)"]
        FEEDS["Public Free Feeds: CISA KEV · OSV API · MITRE ATT&CK"]
    end

    subgraph Isolated["Isolated Execution (Local Only — Disabled in Hosted Beta)"]
        RESP["apps/response-worker\nRestricted sentinel_response Role · HMAC-Signed Adapters"]
    end

    DESKTOP --> AGENT
    OPT -. "On-Demand JSON" .-> AGENT
    AGENT -- "HTTPS/Loopback + snt_dev_*" --> API
    SDK -- "HTTPS + snt_live_*" --> API
    SCAN -- "Redacted Metadata JSON" --> API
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

## Core Platform Capabilities

| Module | Route | Key Capabilities |
|---|---|---|
| **Security Overview & Unified Posture** | `/app/[orgId]` | 7 live KPIs, 4-path **Guided Setup Guide**, explainable 0–100 posture score, **Unified 6-Domain Security Posture** card, prioritised remediation, and `Cmd+K` global search. |
| **AI Security Analyst (Copilot)** | `/app/[orgId]/copilot` | Multi-turn conversational analyst with scope selector (org/app/env/incident), SSE streaming, NL Event Explorer query translator, remediation drafter, clickable citations, and post-revocation narrative withholding. |
| **Endpoints & Fleet Management** | `/app/[orgId]/endpoints` | Authorized device enrollment (`snt_dev_*`), key rotation, live ports/TCP connections/processes/Homebrew inventory, device groups, policies, OS filtering, offline detection, and persistent background service commands. |
| **Sentinel Security Doctor** | `/app/[orgId]/doctor` | Deterministic host checks (`pass` / `fail` / `unknown` / `inaccessible` / `unsupported` / `stale`), recurrence tracking, justified dismissals, and **coverage transparency** (suppresses letter grades below 75% coverage). |
| **Integrations & Telemetry** | `/app/[orgId]/integrations` | 4-step wizard for Express, Next.js, Java Spring Boot, FastAPI, Django, and Generic REST; `TEST` / `STAGING` / `PRODUCTION` modes with HMAC actor pseudonymisation; 14-day key expiry reminders; delivery diagnostics. |
| **Event Explorer** | `/app/[orgId]/events` | Filterable telemetry across 32 event types (Auth, MFA, API abuse, rate-limit violations, resource/file/DLP events) with natural-language filter translation and automatic secret/body redaction. |
| **Detection Rules, Studio & UEBA** | `/app/[orgId]/rules` | 22 built-in OWASP API Top 10 & MITRE ATT&CK rules, custom **Rule Studio** with 7-day read-only dry-run replay, maintenance suppression windows, and online Welford statistical baselines. |
| **Incidents & Attack Graph** | `/app/[orgId]/incidents/[id]` | Correlated timelines, visual **Attack Graph & Kill-Chain stages**, confidence levels, triage checklist, false-positive feedback, and structured AI investigation reports. |
| **Actor Risk Profiles** | `/app/[orgId]/actors/[actorId]` | Per-application pseudonymous actor timelines, triggered rules, and anomaly context (never correlates identities across unrelated apps). |
| **Vulnerabilities & Supply Chain** | `/app/[orgId]/vulnerabilities` | Ownership-attested repositories, 5-format lockfile SBOM extractor, live `api.osv.dev` batch lookups, severity SLAs, scan diffs, reviewable remediation PR proposals (auto-merge disabled), and SHA-pinned zero-cost GitHub Actions CI YAML. |
| **Web Security & Asset Inventory** | `/app/[orgId]/web-security` | Unified central asset inventory, observed **Shadow-API** catalog, `http_well_known` / `dns_txt` ownership verification, and SSRF-safe passive TLS/header/CORS/cookie auditing. |
| **Data Protection (DLP)** | `/app/[orgId]/dlp` | Metadata-only per-application bulk download, export, public-share, and deletion thresholds plus sensitivity classifications (no private file bytes collected). |
| **Threat Intelligence** | `/app/[orgId]/threat-intel` | Cached CISA Known Exploited Vulnerabilities (KEV) & MITRE ATT&CK catalog with automatic `is_kev` enrichment on workspace vulnerability findings. |
| **Cloud Security (CSPM)** | `/app/[orgId]/cloud` | Read-only AWS & Azure posture evaluator paired with dry-run-by-default CLI (`scripts/collect-cloud-posture.mjs --confirm-readonly`); recommendation-only. |
| **Container Security** | `/app/[orgId]/containers` | Config risk checks (privileged, `docker.sock`, root user, exposed ports) + optional Trivy CVE ingestion via `scripts/scan-containers.mjs` with **env values stripped**. |
| **Defensive Telemetry** | `/app/[orgId]/defensive` | Normalized metadata-only ingestion for `osquery`, native auth, Sysmon, `YARA`, `ClamAV`, and `Suricata` with signature freshness tracking, MITRE cross-source correlation, and FP suppression. |
| **Response Centre (SOAR)** | `/app/[orgId]/responses` | 6 human-governed actions, HMAC-signed scoped adapters, outbound Slack/Discord/Teams/Generic webhooks, step-up MFA approval, separation of duties, and emergency freeze. |
| **Knowledge Base (Hybrid RAG)** | `/app/[orgId]/knowledge` | Approved runbooks & playbooks chunked and indexed with `pgvector` (384d) + PostgreSQL full-text search, isolated by `(embedding_provider, embedding_model)`. |
| **Compliance Readiness** | `/app/[orgId]/compliance` | Evidence-backed OWASP API Top 10 (2023) & NIST CSF 2.0 self-assessment mapping (explicitly not a third-party certification). |
| **Reports, Retention & Audit** | `/app/[orgId]/reports` | Typed **vector PDFKit engine** (executive overview, endpoint, project, and incident investigation PDFs), JSON/Markdown exports, weekly posture digest, retention expiry, and immutable hash-chained audit ledger (`0038` safe workspace deletion preserves `core.audit_records`). |
| **Account Security & MFA** | `/account/security` | Local vector SVG QR TOTP enrolment (zero external QR APIs), paste-enabled 6-digit OTP verification, step-up recovery-code regeneration, and session management. |

---

## Sentinel Desktop Companion (v3.4.0) & Native Endpoint Agent

The native **Tauri v2** desktop companion under `apps/desktop/` provides guided macOS endpoint monitoring with no Terminal commands required after installation:

- **Self-contained agent bundle:** Packages all 10 runtime Python files from `agents/sentinel-agent/` inside `Sentinel AI.app/Contents/Resources/sentinel-agent/` (`scripts/sync-agent-resources.mjs`), auto-detects Python 3, injects safe macOS `PATH` entries (`/opt/homebrew/bin`, `~/.local/bin`), and runs from any working directory.
- **5-Step Guided Onboarding Wizard:** Welcome & runtime preflight → Hosted/Local mode & privacy consent → Backend/Dashboard URLs with real `/healthz` test → Browser button to **Endpoints & Devices** + Device ID & `snt_dev_*` input → Live verified telemetry delivery & Start Monitoring.
- **Strict Security & Isolation:** Zero `tauri-plugin-shell`, strict CSP, allowlisted subcommands only, tokens passed exclusively via `SENTINEL_ENROLL_TOKEN` (never CLI argv), separate **Hosted** vs **Local** state dirs (`~/.sentinel-desktop/state/{hosted,local}`) and OS Keychain accounts (`device-ingest-token-{hosted,local}`) with automatic restart recovery.
- **7-Section UI:** Security Overview, Security Doctor, Network Activity, Processes, Vulnerabilities, Monitoring (4×2 lifecycle controls with confirmation modal & live PID-backed status), and Settings (collapsed-by-default raw JSON Developer Diagnostics).

**Get the desktop app:** follow the [free macOS download and build guide](#download-and-run-the-desktop-app-macos). No Apple Developer membership is needed to build the app for your own Mac. See [Desktop documentation](docs/DESKTOP_APP.md) for build details and [platform support](docs/PLATFORM_SUPPORT.md) for other operating systems.

---

## Local-First Installation & Optional Scanners

### One-Command Local Setup
```bash
git clone https://github.com/Ritik0712-ai/sentinel-ai.git
cd sentinel-ai
./scripts/install-local.sh      # macOS / Linux (idempotent, loopback-only defaults)
# Windows PowerShell (unverified on native Windows 11 host — see B13):
# .\scripts\install-local.ps1
```

Or run the existing developer stack directly with Docker Desktop (PostgreSQL 17 + `pgvector` + Mailpit):
```bash
pnpm install && cp .env.example .env
docker compose up -d
pnpm build
node --env-file=.env packages/database/dist/migrate.js
./scripts/local-up.sh
# Optional synthetic demo workspace:
node --env-file=.env scripts/seed-demo.mjs
```

- **Web App:** `http://localhost:3000` · **API:** `http://localhost:4000` (`/healthz`, `/readyz`) · **Mailpit:** `http://localhost:8025`
- **Offline operation:** After initial dependency/model downloads (`ollama pull qwen2.5:1.5b && ollama pull all-minilm`), core monitoring, detection, Security Doctor, and local AI operate offline. If Ollama is unavailable, deterministic detections continue normally and AI analysis reports unavailable rather than fabricating output.

### Optional On-Demand Scanners (Zero Background Daemons)
Sentinel integrates with optional free open-source scanners verified on Apple Silicon M2 strictly **on demand** (never enabling `clamd` or `osqueryd` LaunchDaemons):

| Tool | Verified Version | Purpose |
|---|---|---|
| `trivy` | `0.77.0` | Container/Dockerfile misconfig & dependency CVE scanning (cache on SSD recommended) |
| `osqueryi` | `5.24.1` | Read-only SQL host inventory & listening port queries (user-local `.app`, no daemon) |
| `yara` | `4.6.0` | On-demand rule matching against explicitly authorized files |
| `clamscan` | `1.5.5` | On-demand file scanning (`brew services`: `clamav none`) |

---

## Zero-Spend Architecture

| Component | Hosted Beta (`APP_ENV=hosted_beta`) | Local Self-Hosted (`APP_ENV=development`) | CI & Automated Tests |
|---|---|---|---|
| **Frontend** | Vercel Hobby (`Next.js 15`) | `localhost:3000` | Build + Typecheck + Playwright |
| **Backend API** | Render Free (`Fastify 5`, Singapore) | `localhost:4000` | Fastify `.inject()` |
| **Database & Vectors** | Neon Free PG17 + `pgvector` (`0001`–`0038`) | Docker PG17 + `pgvector` (`54329`) | Local / GitHub Actions PG17 |
| **Background Worker** | Adaptive dormant embedded worker (0 SQL idle) | Standalone `apps/worker` | Direct `processNextJob()` |
| **Response Worker** | Disabled (`RESPONSE_EXECUTION_ENABLED=false`) | Isolated `apps/response-worker` | Restricted `sentinel_response` tests |
| **Desktop & Agent** | Tauri v2 (`Sentinel AI.app`) + bundled Python | Tauri v2 / native Python agent | `cargo test` + `unittest` |
| **LLM & Embeddings** | Cloudflare Workers AI (`Llama 3.1 8B` + `BGE-Small 384d`) | Local Ollama (`qwen2.5:1.5b` + `all-minilm 384d`) | Deterministic test provider |
| **Transactional Email** | Gmail REST API HTTPS (`gmail.send`) | Gmail SMTP TLS 465 | Mailpit (`1025`/`8025`) |

---

## Repository Structure

```text
sentinel-ai/
├── apps/
│   ├── api/                    # Fastify 5 REST/SSE API, Better Auth, RBAC, 6-domain modules, Vector PDFKit engine
│   ├── web/                    # Next.js 15 App Router frontend (landing, docs, auth/MFA, 20 workspace routes)
│   ├── desktop/                # Tauri v2 Desktop Companion (v3.4.0), bundled agent sync, 5-step wizard & 7-section UI
│   ├── worker/                 # Background outbox processor (22 rules, Rule Studio, UEBA, AI investigations)
│   ├── response-worker/        # Isolated response executor (restricted sentinel_response DB role)
│   └── demo-app/               # Synthetic target application for local containment demos
├── agents/
│   └── sentinel-agent/         # Native Python 3 endpoint agent (v3.2.0), collectors, notify, FIM, defensive adapters
├── packages/
│   ├── ai/                     # Cloudflare Workers AI, Ollama & Deterministic providers, Hybrid RAG, grounding
│   ├── config/                 # Strict Zod environment validation & hosted_beta fail-closed guards
│   ├── database/               # PG17 pool builder + 38 ordered SQL migrations (0001–0038)
│   └── sdk/                    # Zero-dependency TypeScript telemetry SDK (@sentinel/sdk)
├── scripts/                    # install-local.{sh,ps1}, sentinel-local.sh, local-up.sh, scan-repo.mjs,
│                               # scan-containers.mjs, collect-cloud-posture.mjs, sentinel-tail.mjs,
│                               # backup.sh, restore-drill.sh, build-release-manifest.mjs, verification scripts
├── docs/                       # Specifications, architecture guides, patch guides & sanitized assets/
├── LICENSE                     # Apache License 2.0
├── SECURITY.md / PRIVACY.md / CONTRIBUTING.md / CHANGELOG.md
└── CHECKPOINT.md / TASKS.md / BLOCKERS.md
```

---

## Verified Engineering Metrics

Directly measured on **`v4.3.1`** (`security/v4.3.1-audit-hardening` → `main`, 24 Dec 2026):

| Metric | Verified Value |
|---|---|
| **Unit Tests** | **177 passing** (`169` API + `8` package via `pnpm test`) |
| **PostgreSQL 17 Integration Tests** | **28 files / 70 tests passing** (incl. 3-workspace isolation, `80/80` `FORCE RLS` & 5-vector AI adversarial suite) |
| **Python Endpoint Agent Tests** | **14/14 passing** (`test_agent.py` + `test_cross_platform.py`, re-verified after `SEC-09`) |
| **Desktop Rust Bridge Tests** | **6/6 passing** (`cargo test`) + `validate-bridge.test.mjs` PASS |
| **End-to-End Browser & Auth CSP** | **9/9 Playwright E2E** (`0` page errors) + **14/14 authenticated routes & 66/66 APIs** (`0` CSP violations) |
| **6 Free Security Scanners + Trivy** | **0 real secrets** (`gitleaks` 79 commits, 2 SHA text FPs), **0 vulns** (`osv-scanner`, `pip-audit`, `cargo-audit`, `trivy fs`, `pnpm audit`), `semgrep` & `bandit` triaged |
| **Authenticated Backup Encryption** | **`AES-256-GCM`** (`scrypt`, AAD, `authTagLength: 16`) — tamper flips & wrong key rejected |
| **Database Schema Migrations** | **38 ordered SQL migrations** (`0001_baseline.sql` – `0038_workspace_deletion_grants.sql`) applied locally & on Neon Free |
| **Detection Rules & Event Taxonomy** | **22 built-in rules** + Custom Rule Studio · **32 structured telemetry event types** · **6 framework templates** |
| **Monorepo Footprint** | **6 apps + 4 shared packages + 1 native Python agent** |

---

## Hosted Beta Limitations & Registration Policy

The live deployment at **[sentinel-ai-beta-wheat.vercel.app](https://sentinel-ai-beta-wheat.vercel.app)** (`Render` deploy `dep-dcmeh83l550s73c7jerg`, commit `462c0ea`) is a restricted, non-commercial beta running on free-tier infrastructure:

- **Open Signup with Strict Cap:** `REGISTRATION_MODE=open`, strictly capped at **`HOSTED_MAX_ACCOUNTS=10`** (concurrency-safe enforcement verified in `project-data.int.test.ts`).
- **Scale-to-Zero Compute:** Render Free sleeps after 15 minutes of inactivity (no keep-alive pings; first wake/connection test may take ~1–2 minutes).
- **Response Execution Disabled:** `RESPONSE_EXECUTION_ENABLED=false` in hosted beta; full isolated execution is verified locally via `apps/response-worker`.
- **Platform & Signing Limits:** Verified on Apple Silicon macOS (M2). Native Ubuntu Linux & Windows 11 host tests remain unverified (`B13`). Local desktop `.app`/`.dmg` builds are unsigned (`B15`).
- **Commercial Launch (`M9`):** Not SOC 2 / ISO 27001 certified; independent external pen-testing and managed compliance remain gated under [BLOCKERS.md](BLOCKERS.md) (`B05`, `B06`).

---

## Authoritative Documentation

| Document | Scope |
|---|---|
| [docs/COMPLETE_CAPABILITIES_GUIDE.md](docs/COMPLETE_CAPABILITIES_GUIDE.md) | End-to-end breakdown of hosted vs local capabilities & limitations |
| [docs/DESKTOP_APP.md](docs/DESKTOP_APP.md) | Sentinel Desktop v3.4.0 architecture, security invariants, build & launch guide |
| [docs/LOCAL_INSTALLATION.md](docs/LOCAL_INSTALLATION.md) | Self-hosted installation, startup, backup, upgrade & uninstall guide |
| [docs/ENDPOINT_ARCHITECTURE.md](docs/ENDPOINT_ARCHITECTURE.md) | Native agent collectors, offline queue, credentials & isolation |
| [docs/PLATFORM_SUPPORT.md](docs/PLATFORM_SUPPORT.md) | 10-capability macOS / Linux / Windows compatibility matrix (`B13`) |
| [docs/CLOUD_DEPLOYMENT_AND_VOXORA.md](docs/CLOUD_DEPLOYMENT_AND_VOXORA.md) | Zero-spend Neon / Render / Vercel / Cloudflare / Gmail deployment guide |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) · [SECURITY.md](SECURITY.md) · [PRIVACY.md](PRIVACY.md) | Threat model, vulnerability reporting, and metadata-only privacy guarantees |
| [docs/PRD.md](docs/PRD.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/DATABASE.md](docs/DATABASE.md) · [docs/API.md](docs/API.md) | Core product, system, schema & REST/SSE contracts |
| [docs/AUTHENTICATION.md](docs/AUTHENTICATION.md) · [docs/PERMISSIONS.md](docs/PERMISSIONS.md) · [docs/AI_ENGINEERING.md](docs/AI_ENGINEERING.md) | Auth/MFA, RBAC/grants, hybrid RAG & AI safety specifications |
| [CHANGELOG.md](CHANGELOG.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [LICENSE](LICENSE) | Release history, contribution workflow & Apache-2.0 license |
