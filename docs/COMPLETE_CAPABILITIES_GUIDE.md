# Sentinel AI — Complete Start-to-End Capabilities Guide (v1.0 → v3.0)

> **Repository:** https://github.com/Ritik0712-ai/sentinel-ai  
> **License:** Apache-2.0 ([LICENSE](../LICENSE))  
> **Live Hosted Beta (Restricted, Non-Commercial):** https://sentinel-ai-beta-wheat.vercel.app  
> **Hosted API:** https://sentinel-ai-api-13do.onrender.com  
> **Local Self-Hosted Default:** http://127.0.0.1:3000 (API `http://127.0.0.1:4000`)  
> **Infrastructure Spend:** **₹0** (100% free tiers + local open-source stack)

---

## 1. What Sentinel AI Is

Sentinel AI is a **unified, AI-native application and local-first endpoint cybersecurity platform** covering the full security lifecycle:

**Discover → Detect → Investigate → Respond → Improve**

It combines:
- **Application Security & SIEM** (multi-framework telemetry ingestion, 22 built-in OWASP/MITRE detection rules + Custom Rule Studio, UEBA baselines, incident correlation, attack graphs)
- **Local-First Endpoint Security** (native non-root host agent for listening ports, active TCP connections, periodic process snapshots, File Integrity Monitoring, OS security config checks, and software inventory)
- **Vulnerability & Supply Chain Management** (SBOM, OSV advisories, CISA KEV enrichment, SLAs, single-package upgrade prioritizer, CI scanner)
- **Web Security Auditing & Asset Inventory** (ownership-verified, SSRF-guarded HTTPS/TLS/header/CORS checks + shadow-API discovery)
- **Application-Level Data Loss Prevention (DLP)** (metadata-only bulk download, export, delete, and public-sharing anomaly detection)
- **Threat Intelligence** (CISA KEV + MITRE ATT&CK catalog)
- **Human-Governed SOAR Response Automation** (independent policy engine, separation of duties, expiring approvals, dry-run previews, signed webhooks)
- **Evidence-Grounded AI Security Analyst** (organisation-aware multi-domain Copilot + incident investigations with hybrid `pgvector` + full-text RAG)
- **Security Posture & Compliance Readiness** (explainable posture scoring, trends, OWASP API Top 10 & NIST CSF 2.0 self-assessment, weekly digests, audit logs, encrypted backups)

---

## 2. Hosted Live Website vs Local Self-Hosted: What Works Where

| Capability | Live Hosted Beta (`sentinel-ai-beta-wheat.vercel.app`) | Local Self-Hosted (`127.0.0.1:3000`) |
|---|---|---|
| **Cost** | ₹0 (Vercel Hobby + Render Free + Neon Free + Cloudflare Workers AI Free + Gmail API Free) | ₹0 (Docker PG17 + Local Ollama + Local Mailpit / optional Gmail SMTP) |
| **Account Registration** | **Invite-only** (`REGISTRATION_MODE=invite_only`, max 10 beta accounts) | **Open** (`REGISTRATION_MODE=open`, unlimited local accounts) |
| **Authentication & MFA** | Real Better Auth + TOTP QR MFA + Recovery Codes + Step-Up Auth + Rate Limiting | Same (real Better Auth + TOTP QR MFA + Recovery Codes + Step-Up Auth) |
| **Email Delivery** | Real **Gmail REST API over HTTPS (443)** (`gmail.send` scope, 50/day cap) | **Mailpit** (`127.0.0.1:8025`, 100% offline) or optional **Gmail SMTP (465 TLS)** |
| **AI Inference & Embeddings** | **Cloudflare Workers AI** (`@cf/meta/llama-3.1-8b-instruct-fast` + `@cf/baai/bge-small-en-v1.5`, 384d, 120 req/day app cap) | **Local Ollama** (`qwen2.5:1.5b` + `all-minilm`, 384d, 100% offline after model pull, unlimited local runs) |
| **Background Processing** | Adaptive dormant embedded worker inside Render Free (sleeps after 15m idle; cold-start delay; **not** 24/7 SLA) | Dedicated always-on local worker process (`apps/worker`) |
| **Application Monitoring Modes** | **TEST & STAGING only** (`PRODUCTION_MONITORING_ENABLED=false` until reviewed) | **TEST, STAGING & PRODUCTION** enabled |
| **Voxora & StoreIt Telemetry** | Supported in TEST/STAGING with HMAC-pseudonymized multi-user IDs | Supported locally & in TEST/STAGING/PRODUCTION |
| **Endpoint Agent (MacBook / Host)** | Can enroll devices & receive HTTPS telemetry from an explicitly pointed agent (still subject to Render cold starts & 450 MB Neon cap) | **Primary recommended mode**: 100% local loopback (`127.0.0.1`), zero telemetry leaves your machine, instant offline detection |
| **Consequential Response Execution** | **Disabled (`409 response_execution_disabled_hosted`)** — proposals & approvals work, live execution blocked for beta safety | **Enabled for controlled local/synthetic demos** (still governed by independent policy, separation of duties & isolated response worker) |
| **Offline Operation** | Requires internet | **100% offline** for ingestion, deterministic detection, FIM, local Ollama AI, and local desktop notifications (only OSV/KEV feed refreshes need internet) |
| **Encrypted DB Backups & Restore** | Neon managed snapshots (free tier) | Full local AES-256 encrypted backup & restoration scripts (`./scripts/sentinel-local.sh backup`, `scripts/backup.sh`) |

---

## 3. Complete Feature Inventory (Start to End)

### A. Identity, Access Control & Multi-Tenancy
- **Authentication:** Email + password sign-up/sign-in via Better Auth, email verification & resend, password reset, secure `HttpOnly; SameSite=Lax` cookies, DB-backed brute-force rate limiting.
- **Two-Factor Authentication (MFA):** Locally rendered TOTP QR code (never sent to external QR APIs), manual secret copy, 6-digit OTP verification, single-use recovery codes, step-up re-authentication for sensitive actions (disabling MFA, regenerating codes, minting credentials, approving responses).
- **7-Role RBAC + Per-Application Grants:** `owner`, `admin`, `security_manager`, `analyst`, `developer`, `auditor`, `viewer`. Privileged roles require TOTP MFA before workspace mutations.
- **Database-Enforced Tenant Isolation:** Restricted non-superuser roles (`sentinel_app`, `sentinel_response`, `NOBYPASSRLS`) + `FORCE ROW LEVEL SECURITY` (`core.current_org()`) across all tenant tables in PostgreSQL 17.
- **Platform Operations (`/platform`):** Isolated platform-operator controls for workspace oversight and usage quotas (denied to regular org owners).

### B. Application Security & Telemetry Ingestion
- **General-Purpose Multi-User Monitoring:** Application-scoped HMAC-SHA256 actor pseudonymisation (no raw emails, passwords, tokens, cookies, or private request bodies transmitted).
- **32+ Event Taxonomy:** Authentication, MFA, sessions, authorization denials, API abuse/rate limits, resource/file access, bulk exports, public sharing, administrative & policy changes.
- **Integration Wizard (`/integrations`):** Guided setup for **Node.js/Express, Next.js, Java Spring Boot, Python FastAPI, Django, and Generic REST** + TypeScript SDK (`@sentinel/sdk`).
- **Scoped Ingestion Credentials:** `snt_live_*` keys (`ingest:events` only), 14-day expiry reminders (`GET /credentials/expiring`), integration health monitoring, rejection diagnostics, and live test-event sender.
- **Terminal Live Tail CLI:** `scripts/sentinel-tail.mjs` for real-time terminal event streaming.

### C. Detection Engine, Rule Studio, UEBA & Incidents
- **22 Built-In Detection Rules (`RULE-01`–`RULE-22`):** Mapped to **OWASP API Security Top 10 (2023)** and **MITRE ATT&CK** covering credential stuffing, account takeover, MFA abuse, privilege escalation, API abuse, 403 bursts, bulk downloads, and anomalous sharing.
- **Custom Rule Studio (`/rules`):** Create threshold/attribute/sequence rules, run **7-day read-only dry-run replays** before enabling, and set time-boxed **maintenance suppression windows**.
- **Lightweight UEBA:** Online Welford statistical baselines (`incidents.behaviour_baselines`) per app/env/actor with deviation thresholds, dynamic incident confidence, and `suspicious_indicator` vs `confirmed_attack` classification.
- **Incident Investigation & Attack Graph (`/incidents/[id]`):** Correlated timelines, interactive **Incident Attack Graph** with kill-chain stages, interactive triage checklist, false-positive feedback, and investigator notes.
- **Actor Risk Profiles (`/actors/[actorId]`):** Unified per-actor risk score, triggered rules, recent events, and related incidents.
- **Natural-Language Event Explorer (`/events`):** Translates plain-English security queries into strictly typed, read-only SQL filters (no arbitrary SQL).

### D. Vulnerability Management & Supply Chain (`/vulnerabilities`)
- **Ownership-Attested Repository Registration** + SBOM dependency inventory.
- **Free Open-Source Tool Integration:** Live free **OSV API (`api.osv.dev`)** batch checking + local/CI scanner (`scripts/scan-repo.mjs` for OSV-Scanner, CycloneDX, Gitleaks, Semgrep) with automatic secret redaction before ingestion.
- **Remediation Management:** Severity-based SLAs & overdue counters, **Single-Package Upgrade Prioritizer** (rank upgrades that resolve the most CVEs/KEVs at once), CISA KEV badges, deduplication, rescan resolution, and copyable zero-cost `.github/workflows/sentinel-scan.yml`.

### E. Web Security Auditing & Asset Inventory (`/web-security`)
- **Ownership-Verified Non-Intrusive Audits:** Requires `http_well_known` or `dns_txt` ownership proof before scanning.
- **Strict SSRF Protection:** Blocks loopback, RFC1918, link-local, CGNAT, cloud metadata, and IPv6 private IPs; manual redirect validation, 8s timeout, 10/day quota.
- **Checks:** HTTPS/TLS validity, HTTP→HTTPS redirect, HSTS, CSP, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, clickjacking protection, cookie flags, and CORS misconfigurations.
- **Central Asset Inventory & Shadow-API Discovery:** Tracks apps, environments, domains, repositories, integrations, and observed undocumented API endpoints (`GET /api-discovery`).

### F. Application-Level Data Loss Prevention (`/dlp`)
- **Metadata-Only DLP:** Never collects or inspects private file contents.
- **Configurable Per-App Policies:** Detects bulk downloads, excessive exports, unusual public sharing, unauthorized resource access, and destructive bursts (includes StoreIt Spring Boot integration patterns).

### G. Threat Intelligence (`/threat-intel`)
- **Public Feeds:** Cached **CISA Known Exploited Vulnerabilities (KEV)** and **MITRE ATT&CK** catalogs with timestamps, source attribution, and automatic workspace vulnerability KEV enrichment.

### H. Human-Governed SOAR & Outbound Webhooks (`/responses`)
- **Independent Policy Engine:** Default-deny policies, typed allowlisted actions (session revocation, temporary suspension, API key revocation, public-link revocation, access restriction, notifications), and HMAC-SHA256 signed adapters.
- **Strict Governance:** Server-derived proposer provenance (humans cannot spoof AI provenance), **separation of duties** (proposer cannot approve their own proposal), expiring approvals, emergency freeze, and isolated response worker (`apps/response-worker` using `sentinel_response` DB role).
- **Outbound Alert Webhooks:** SSRF-validated HTTPS channels for Slack, Discord, Microsoft Teams, and generic HMAC-SHA256 webhooks.

### I. Unified Local-First Endpoint Security (`/endpoints` — Sentinel AI 3.0)
- **Native Non-Root Python Agent (`agents/sentinel-agent/`):** Runs directly on the monitored OS (verified on Apple Silicon M2 MacBook Air; zero mandatory third-party Python dependencies; ~27 MB peak RSS).
- **Separate Device Identities (`snt_dev_*`):** Isolated in `endpoint.device_credentials` (`device:ingest` only), 1:1 bound to a single `device_id` (`403` on spoofing), instant revocation (`401`).
- **Real Host Telemetry:**
  - Hardware, OS, kernel, memory, agent health, and transparent **blind spots**
  - **Listening TCP/UDP ports** with `loopback` / `specific_interface` / `all_interfaces` classification + 1-click **Approve Port to Baseline**
  - **Active ESTABLISHED TCP network connections** (`network.connections_snapshot`)
  - **Periodic process snapshots** (`periodic_snapshot`, sanitized paths, zero raw cmdlines/env vars)
  - **Authorized-path File Integrity Monitoring (FIM)** via SHA-256 (`fim.created`, `fim.modified`, `fim.deleted`, `fim.permission_changed`, `followlinks=False`, bounded caps, never uploads file contents)
  - **OS Security Configuration Checks** (Firewall, FileVault/disk encryption, Gatekeeper)
  - **Installed Software Inventory** (Homebrew on macOS) + **OSV Advisory Check** (records `feed_updated_at`; offline/stale feeds explicitly return `offline_or_stale` and never claim "0 vulnerabilities")
- **Deterministic Offline Rules (`EP-01`–`EP-06`):** Work 100% without Ollama or internet.
- **Offline Resilience:** Bounded local JSONL queue (`2,000` events / `25 MB`, `0600`), pause/resume, automatic flush on recovery, and offline desktop notifications (`osascript` / `notify-send`).
- **Safe Endpoint Response Proposals:** Allowlisted guided recommendations + synthetic-lab-only actions (`lab:` target prefix mandatory; real PIDs/files blocked with `403`); single-operator installs remain `recommendation_only` to preserve separation of duties.

### J. Evidence-Grounded AI Security Analyst (`/copilot` & `/knowledge`)
- **Organisation-Aware Multi-Domain Copilot:** Answers questions across applications, incidents, alerts, events, vulnerabilities/KEV, web findings, DLP policies, knowledge runbooks, and **enrolled endpoint devices & OS findings** (`[DEV-*]`, `[EP-*]`).
- **Hybrid RAG:** PostgreSQL `pgvector` (384d cosine similarity) + PostgreSQL full-text search over approved security playbooks & runbooks.
- **Anti-Hallucination & Prompt-Injection Safeguards:** Deterministic SQL for all counts/facts, fenced untrusted telemetry, clickable evidence citations, rejection of fabricated references, RBAC/grant revalidation on thread reopen, and graceful AI-unavailable states (never fabricates answers).
- **AI Rule & Remediation Drafter:** Generates grounded detection rule drafts and code-fix guidance.

### K. Security Posture, Compliance, Reports & UX
- **Explainable Posture Score (`/` Overview):** Interactive SVG Posture Trend & Severity charts, score breakdown, and prioritized remediation list.
- **Compliance Readiness (`/compliance`):** Self-assessment mapping against **OWASP API Security Top 10 (2023)** and **NIST CSF 2.0**, plus Weekly Executive Posture Digest.
- **Global Command Palette (`Cmd+K`):** Instant search across pages, incidents, alerts, rules, vulnerabilities, and actors.
- **Hash-Chained Audit Ledger & Reports (`/reports`):** Append-only SHA-256 hash-chained `core.audit_records`, Markdown/JSON/PDF exports, data retention controls, light/dark/system themes, and responsive `1440px` + `375px` layouts.

---

## 4. What Sentinel AI Cannot / Will Not Do (Honest Boundaries)

1. **Not Enterprise Antivirus or Kernel EDR:** It does not replace commercial antivirus, kernel-level real-time `execve` blocking, or ransomware prevention. Periodic process polling (`periodic_snapshot`) cannot observe ultra-short-lived processes between intervals.
2. **No Autonomous Destructive Actions:** AI can investigate and recommend, but can **never** execute arbitrary shell commands, kill real OS processes, quarantine personal files, or bypass human approval and separation of duties.
3. **No Invasive Surveillance or Secret Collection:** Never collects passwords, auth tokens, cookies, keystrokes, browser histories, private file contents, or unsanitized process command lines/environment variables.
4. **No Unauthorized Scanning or Exploitation:** Never scans websites/repositories/devices without explicit ownership attestation; never performs brute-force attacks, fuzzing, or exploitation.
5. **No Commercial Compliance Certifications:** Does **not** claim SOC 2, ISO 27001, HIPAA, or GDPR certification. Compliance Readiness is an engineering self-assessment tool.
6. **No 24/7 Commercial SLA on Hosted Free Tier:** Render Free sleeps after 15 minutes of inactivity (no artificial keep-alive pings are used), Neon Free is capped at 450 MB app guard, Cloudflare AI at 120 req/day, and Gmail API at 50 emails/day.
7. **Platform & Partial Feature Boundaries:**
   - **Verified host OS:** macOS Apple Silicon M2 (`arm64`). **Ubuntu Linux** (`collectors/linux.py`) and **Windows 11** (`collectors/windows.py`, `scripts/install-local.ps1`) are implemented as documented collectors/installers but **not yet verified on native Linux/Windows hosts**.
   - **OS Auth Log Streaming:** Schema (`auth.system_activity`) exists, but non-root macOS `log stream` collection is not yet enabled.
   - **Background Service Auto-Install:** `service-template` prints `launchd`/`systemd` configs for manual review rather than auto-installing background daemons without explicit consent.
   - **Commercial Multi-Customer Launch (`M9`):** Blocked on zero-spend constraints (managed KMS, independent penetration test, trademark clearance, paid SLA hosting).

---

## 5. Quick Command Reference

```bash
# Local-first one-command setup (fresh machine)
./scripts/install-local.sh

# Local daily management
./scripts/sentinel-local.sh start | stop | restart | status | upgrade | backup | uninstall

# Native Endpoint Agent (run on monitored host, non-root)
python3 agents/sentinel-agent/sentinel_agent.py enroll --api-url http://127.0.0.1:3000/api/v1/endpoint/ingest --device-id <ID> --token <TOKEN>
python3 agents/sentinel-agent/sentinel_agent.py once
python3 agents/sentinel-agent/sentinel_agent.py run --interval 60
python3 agents/sentinel-agent/sentinel_agent.py fim-add /path/to/authorized/dir
python3 agents/sentinel-agent/sentinel_agent.py service-template
```
