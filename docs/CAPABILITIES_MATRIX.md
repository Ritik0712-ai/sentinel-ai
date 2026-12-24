# Sentinel AI 4.3 — Final Capabilities Matrix

Honest status across the four verification states as of `v4.3.0` (24 Dec 2026, strict `₹0` additional spend, maintenance mode).

Legend: **Yes** = verified with recorded evidence · **Partial** = limited scope or pending host · **Blocked/No** = gated or unsupported at `₹0`.

| Capability / Module | Implemented | Locally Verified | Hosted-Verified | Unsupported / Blocked Notes |
|---|---|---|---|---|
| **Auth, TOTP MFA & Step-Up Sessions** | Yes | Yes | Yes | Google OAuth (`B09`) intentionally deferred |
| **RBAC, Per-App Grants & `FORCE RLS`** | Yes | Yes (`27/27` PG17 suites) | Yes (`sentinel_app` 0-row un-scoped check) | Commercial KMS/SOC 2 gated (`B05`) |
| **Workspace Deletion (Immutable Audit Ledger)** | Yes (`0038`) | Yes (`project-data.int.test.ts`) | Yes (`Sentinel 4.3 Release Smoke` deleted, `18` audits retained) | — |
| **Application Telemetry (`TEST`/`STAGING`/`PROD` + HMAC)** | Yes | Yes | Yes (Portfolio, Voxora, StoreIt registered) | `PRODUCTION` mode disabled in hosted beta |
| **Detection Rules (`RULE-01`–`22`), Rule Studio & UEBA** | Yes | Yes | Yes | — |
| **Incidents, Attack Graph & Actor Risk Profiles** | Yes | Yes | Yes | Cross-app identity correlation intentionally disabled |
| **AI Copilot, Investigations & Hybrid RAG** | Yes | Yes (Ollama `qwen2.5:1.5b` + `all-minilm`) | Yes (Cloudflare `Llama 3.1 8B` + `BGE-Small`) | Hosted beta capped at 120 AI calls/day |
| **Human-Governed SOAR & Policy Engine** | Yes | Yes (`sentinel_response` worker) | Disabled (`RESPONSE_EXECUTION_ENABLED=false`) | Autonomous destructive host actions never enabled |
| **Vulnerabilities, SBOM & Supply Chain PR Proposals** | Yes | Yes (live `api.osv.dev` + `trivy 0.77.0`) | Yes | PR auto-merge intentionally disabled |
| **Web Security Audits & Shadow-API Discovery** | Yes | Yes (SSRF guard verified) | Yes | Passive non-intrusive checks on verified domains only |
| **Application-Level DLP (Metadata-Only)** | Yes | Yes | Yes | Never collects raw private file bytes |
| **Threat Intelligence (CISA KEV + MITRE ATT&CK)** | Yes | Yes | Yes | Uses cached free public feeds |
| **Cloud Security Posture (CSPM — AWS/Azure)** | Yes | Yes (dry-run + evaluator) | Yes (recommendation-only) | Live AWS account scan requires user IAM & approval |
| **Container Security (Env-Stripped + Trivy)** | Yes | Yes (`postgres` & `mailpit` scanned) | Yes | No raw Docker socket exposed to API or AI |
| **Defensive Telemetry (`osquery`, `YARA`, `ClamAV`, `Suricata`)** | Yes | Yes (all 4 binaries on demand, zero daemons) | Yes (normalized ingest & correlation) | Strictly on-demand metadata; not real-time AV/EDR |
| **Endpoint Agent (macOS Apple Silicon M2)** | Yes (`v3.2.0`) | Yes (`14/14` unit + live M2) | Yes (`6` events/cycle reaching dashboard) | Non-root periodic snapshots; not kernel EndpointSecurity |
| **Endpoint Agent (Ubuntu Linux & Windows 11)** | Yes | Unit tests only | No | Native Ubuntu & Windows 11 host tests pending (`B13`) |
| **Fleet Management & Unified 6-Domain Overview** | Yes | Yes | Yes | Remote host execution disabled by design |
| **Security Doctor (Coverage Transparency)** | Yes | Yes (`doctor.int.test.ts` + UI) | Yes (live Render verified) | Deterministic & recommendation-only |
| **Vector PDF Reports (Overview, Endpoint, Project, Incident)** | Yes (`pdfkit`) | Yes (`7` samples + live downloads) | Yes (`42.8 KB` overview, `41.4 KB` endpoint) | — |
| **Sentinel Desktop Companion (Tauri v2, `v3.4.0`)** | Yes | Yes (`6/6` Rust, `9/9` UI shots, `9/9` live) | Yes (live hosted Mode A verified) | Unsigned Apple Silicon dev build (`B15`, no \$99/yr signing) |
| **Multi-Hour Battery/Sleep Soak Profiling** | Harness ready (`soak-test-m2.py`) | 2-min baseline only | N/A (local agent) | 3–4 hr workday soak incl. lid sleep/wake pending user run |
| **Email Delivery** | Yes | Yes (Mailpit + Gmail SMTP 465) | Yes (Gmail REST API `gmail.send`, 50/day cap) | — |
| **Commercial Production (`M9`)** | No | No | No | Blocked: external pen-test, KMS, trademark, SLA (`B05`/`B06`) |
