# Milestone backlog
Status values: TODO, IN_PROGRESS, IMPLEMENTED, VERIFIED, BLOCKED, DEFERRED. VERIFIED needs linked evidence for the applicable profile.

| ID | Task | Status |
|---|---|---|
| M0-01 | Inspect workspace and free tool availability | VERIFIED |
| M0-02 | Scaffold monorepo, local services, CI baseline | VERIFIED (local; CI workflow unrun) |
| M1 | Identity, tenant onboarding, RBAC and audit foundation | VERIFIED (local API/DB + web build; B08 browser smoke & B09 OAuth deferred) |
| M2 | Application registration, scoped credential, SDK and durable event acceptance | VERIFIED (local API/DB/SDK/worker + web build) |
| M3 | Telemetry, context, deterministic detection and incidents | VERIFIED (local API/DB/worker + web build) |
| M4 | Local AI provider, RAG, investigator and copilot | VERIFIED (live Ollama qwen2.5:1.5b + all-minilm + deterministic CI adapter) |
| M5 | Independent policy, approval and isolated response | VERIFIED (local API/DB/response-worker/demo-app) |
| M6 | Remaining UI, notifications, reports, docs and governance | VERIFIED (local API/DB + web build) |
| M7 | Usage, operator controls, resilience and full regression | VERIFIED (local org usage/retention/export/SSE + full regression) |
| M8 | Local release and zero-cost hosted beta | VERIFIED (`100% ₹0` spend: Local R1 Flagship + Live Hosted Cloud Beta at `https://sentinel-ai-beta-wheat.vercel.app` -> `https://sentinel-ai-api-13do.onrender.com` + Neon PG17 + Cloudflare Workers AI + Gmail REST API + Voxora `development` integration & scoped credential verified; production Voxora untouched) |
| M9 | Customer validation and commercial release gates | BLOCKED (B05, B06) |
| FREEZE | **v4.3.0 Maintenance Mode** (PR #1 merged, vitest security upgrade, portable source-build release published, feature development frozen) | VERIFIED (see `docs/releases/v4.3.0/` & `CHECKPOINT.md`) |
| SEC-431 | **v4.3.1 Security Hardening & Maintenance Release** (`SEC-01`–`SEC-09`, 6/6 free scanners, `AES-256-GCM` backups, 14-route auth CSP, GitHub protections/Dependabot, `docs/security-audit/`, `docs/releases/v4.3.1/`) | VERIFIED (Maintenance Mode active; `v4.3.0` preserved intact) |
| 3.1 | Premium Product Experience: design system (`9e1e662`), `AppShell` hydration, 4-path Guided Onboarding & live checklist (`839b978`, live on Vercel) | VERIFIED (live Vercel HTTP 200; build/typecheck/unit 164/164, PG17 21/21 59/59, browser E2E 9/9, visual QA) |
| 3.2 | Persistent Endpoint Monitoring (`feat/sentinel-3.2-persistent-agent`: v3.2.0 agent, opt-in launchd/systemd/Windows user service, rotation API, notifications/quiet hours/dedup/ack/summaries, M2 benchmark) | VERIFIED (Python 9/9, M2 benchmark pass, build/typecheck/unit 164/164, PG17 21/21 59/59, browser E2E 9/9; real login-startup activation left opt-in) |
| 3.3 | Sentinel Security Doctor (deterministic scored checks, guided remediation centre, rescanning) | VERIFIED (local branch `feat/sentinel-3.3-to-4.3` @ `2124284`) |
| 3.4 | Native Desktop Application (Tauri + bundled allowlisted agent, 5-step guided onboarding, 7-section UI, Hosted/Local isolation, tray/menu bar) | VERIFIED (14/14 Python, 6/6 Rust, bridge PASS, 9/9 UI screenshots, 9-step live hosted acceptance PASS on packaged `Sentinel AI.app` `13M` + `.dmg` `4.2M`; signing remains blocked at ₹0 per B15) |
| 3.5 | GitHub & Software Supply Chain Security (scoped GitHub integration, lockfile SBOM, scan diffs, reviewed remediation PRs) | VERIFIED (local branch `feat/sentinel-3.3-to-4.3` @ `569cc69`) |
| 3.6 | Cross-Platform Compatibility (real Ubuntu Linux & Windows 11 verification + capability matrix) | IMPLEMENTED (matrix + unit tests PASS @ `1f7f895`; native Ubuntu/Windows host tests blocked by B13) |
| 3.7 | Product Hardening & Release (incl. B17 `revoke` commit-before-204 fix, threat model, checksums, SECURITY/PRIVACY docs) | VERIFIED (local branch `feat/sentinel-3.3-to-4.3` @ `6c5c2b7`) |
| 4.0 | Cloud Security Posture Management (AWS read-only first, then Azure) | VERIFIED (local evaluator + dry-run CLI + UI @ `9cbb239`; live cloud scan requires user `--confirm-readonly`) |
| 4.1 | Container Security (optional Trivy image/config scanner, no raw Docker socket) | VERIFIED (local config evaluator + env-stripping CLI + UI @ `c31da54`; Trivy optional per B16) |
| 4.2 | Advanced Endpoint & Network Security (optional osquery, native auth events, YARA/ClamAV/Suricata imports) | VERIFIED (normalized ingestion + correlation + probes @ `80a89f6`; optional binaries per B16) |
| 4.3 | Multi-Device Fleet Management (groups, policies, org-wide unified posture) | VERIFIED (local branch `feat/sentinel-3.3-to-4.3` @ `7e01289`) |

Expand only the active milestone into small tasks with requirement IDs, affected files and checks. See docs/IMPLEMENTATION_PLAN.md. Do not count tests or commits as features.
