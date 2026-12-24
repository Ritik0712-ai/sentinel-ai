# Changelog

## 4.3.1 — Security Hardening & Maintenance Release (2026-12-24)
Official security maintenance release completing the cybersecurity regression, privacy, and 6-scanner audit ([`docs/security-audit/`](docs/security-audit/SECURITY_AUDIT_REPORT.md)). Published release `v4.3.0` is preserved intact; no new product features were introduced. Sentinel AI remains in **maintenance mode**.

### Security Hardening (`SEC-01`–`SEC-09`)
- **SEC-01 (`apps/web/next.config.mjs`):** Added `Content-Security-Policy`, `Permissions-Policy`, and explicit `Strict-Transport-Security`. Verified across 4 public + 14 authenticated dashboard routes with `0` violations.
- **SEC-02 (`apps/api/src/app.ts`):** Added global Fastify `onSend` hook enforcing `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and default `Cache-Control: no-store, no-cache, must-revalidate, private` + `Pragma: no-cache` on `/api/v1/*` and `/api/auth/*` (66/66 auth API GETs verified).
- **SEC-03 (`apps/web/components/ui/Primitives.tsx`):** Added `sanitizeHref(raw, external)` to `ActionLink` blocking `javascript:`, `data:`, `vbscript:`, protocol-relative `//`, and backslash redirects.
- **SEC-04 (`.github/workflows/ci.yml`):** Added explicit top-level `permissions: { contents: read }`.
- **SEC-05 (`packages/ai/src/investigator.ts`):** Expanded `UNSAFE_OUTPUT_RE` to reject `<img`, `<svg`, `<iframe`, `<object`, `<embed`, inline `on*=`, `vbscript:`, and `data:text/html` payloads.
- **SEC-06 (GitHub Repository Settings):** Enabled `main` branch protection (`verify` required, strict, no force-push, no deletion, `enforce_admins: false`), Dependabot alerts, and Dependabot security updates (`allow_auto_merge: false`).
- **SEC-08 (`scripts/backup-crypto.mjs`, `scripts/backup.sh`, `scripts/restore-drill.sh`):** Upgraded backups from unauthenticated `AES-256-CBC` to authenticated **`AES-256-GCM`** (`scrypt`, random salt/IV as AAD, explicit `authTagLength: 16`). Verified tamper flips (even with recomputed SHA-256), header flips, and wrong passphrases fail before reaching PostgreSQL.
- **SEC-09 (`agents/sentinel-agent/sentinel_agent.py`):** Added explicit `import urllib.parse` and strict HTTPS / loopback-HTTP scheme+host validation in `flush_queue`.

### Verification & Documentation
- Expanded `apps/api/src/security-audit-regression.int.test.ts` (3-workspace isolation, `80/80` `FORCE RLS`, runtime DB roles, injection/SSRF/mass-assignment/413, and 5-vector AI adversarial regression) and documented 5 live Ollama `qwen2.5:1.5b` probes honestly (`SEC-07`).
- Ran all 6 free scanners (`gitleaks 8.30.1`, `semgrep 1.190.0`, `bandit 1.9.4_1`, `osv-scanner 2.8.1`, `pip-audit 2.10.1_4`, `cargo-audit 0.23.0`) + `trivy 0.77.0` + `pnpm audit`.
- Added 7 audit deliverables under `docs/security-audit/` (including pure-vector 2-page executive PDF) and `docs/releases/v4.3.1/` manifest & SHA-256 checksums.
- Tightened strict-mode `rejected` badge selector in `scripts/browser-e2e.mjs`.

## 4.3.0 — Final Release & Maintenance Mode (2026-12-24)
Sentinel AI transitions to **maintenance mode** (security fixes, dependency updates, and bug fixes only; major feature development frozen).

### Added & Hardened
- **M3.3 Security Doctor:** Deterministic host checks (`pass`/`fail`/`unknown`/`inaccessible`/`unsupported`/`stale`), coverage transparency (no letter grade below 75% coverage; honest `Unassessed`/`Partial`/`Complete` banners), recurrence detection, justified dismissals, and Guided Remediation Centre (`/app/[orgId]/doctor`).
- **M3.4 Sentinel Desktop Companion (v3.4.0, Tauri v2):** Self-contained macOS Apple Silicon app bundling all 10 runtime Python agent files (`Contents/Resources/sentinel-agent/`), 5-step guided first-run onboarding (zero Terminal commands), per-mode isolated Hosted/Local state & OS Keychain accounts (`SENTINEL_ENROLL_TOKEN`, never CLI argv), 7-section sidebar UI (Overview, Doctor, Network, Processes, Vulnerabilities, Monitoring 4×2 controls, Settings w/ collapsed raw JSON diagnostics), and verified live against hosted Sentinel beta (`9/9` acceptance steps). *Build is unsigned (`B15`) under strict `₹0` spend.*
- **M3.5 Supply Chain & GitHub Security:** Lockfile SBOM extractor (`package-lock.json`, `pnpm-lock.yaml`, `requirements.txt`, `go.mod`, `pom.xml`), historical scan diffs, SHA-pinned least-privilege CI workflow, and approval-gated remediation PR proposals (auto-merge disabled).
- **M3.6 Cross-Platform Compatibility:** Linux/Windows `collect_active_connections`, unit tests for degraded modes, and 10-capability matrix (`B13`).
- **M3.7 Product Hardening:** Fixed `B17` credential revocation & device credential `mint`/`rotate` `COMMIT`-before-response ordering; added `SECURITY.md`, `PRIVACY.md`, `CONTRIBUTING.md`, `docs/THREAT_MODEL.md`, and deterministic SHA-256 release manifest builder.
- **M4.0–M4.3 Platform Expansion:** Read-only AWS/Azure CSPM evaluators (`--confirm-readonly` dry-run default), env-value-stripped container security checks, metadata-only defensive telemetry (`osquery`, `YARA`, `ClamAV`, `Suricata`, native auth, Sysmon) with MITRE ATT&CK cross-source correlation, and multi-device fleet management + Unified 6-Domain Security Posture overview.
- **Workspace Deletion Fix (`0038_workspace_deletion_grants.sql`):** Fixed HTTP 500 during full workspace deletion while preserving `core.audit_records` append-only immutability (`audit_no_update` trigger intact) and `REGISTRATION_MODE=open` / `HOSTED_MAX_ACCOUNTS=10`.
- **Optional On-Demand Scanners (Zero Daemons):** Verified `trivy 0.77.0`, `osqueryi 5.24.1`, `yara 4.6.0`, and `ClamAV 1.5.5` strictly on demand (`clamav: none`, no `osquery` LaunchDaemon).
- **Documentation & README:** Updated `README.md`, `docs/DESKTOP_APP.md`, `docs/CAPABILITIES_MATRIX.md`, `docs/AWS_READONLY_ASSESSMENT.md`, and `docs/releases/v4.3.0/` release artifacts.

### Security Updates & Known Limitations
- **Resolved all dependency advisories (`vitest 2.1.9 → 4.1.12`):** Post-upgrade `pnpm audit --prod --audit-level=high` reports **0** vulnerabilities, and offline `trivy fs` on `pnpm-lock.yaml` reports **0** vulnerabilities across all severities (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW` — down from `4/1/10/1`).
- Native Ubuntu Linux & Windows 11 host verification remain pending (`B13`).
- Public Developer ID signed/notarized macOS installers remain blocked at `₹0` (`B15`); local source builds are the primary free distribution method.
- Commercial production gates (external pen-test, KMS, compliance certifications) remain open under `M9` (`B05`, `B06`).

## 3.2.0 & PDF Redesign (`main` @ `6f83457`)
- Merged Milestone 3.2 persistent endpoint monitoring (opt-in user-session `launchd`/`systemd --user`/Windows templates, local notifications, credential rotation, M2 profiling).
- Merged executive, project, endpoint, and incident vector PDF report redesign (`pdfkit`).

## 3.1.0 (`main` @ `839b978`)
- UI/UX design-system refinement, `AppShell` workspace metadata hydration, and 4-path Guided Onboarding checklist.
