# Sentinel AI v4.3.1 — Security Hardening & Maintenance Release

**Release Date:** 2026-12-24  
**Previous Release (preserved intact):** [`v4.3.0`](https://github.com/Ritik0712-ai/sentinel-ai/releases/tag/v4.3.0)  
**License:** Apache-2.0  
**Additional Spend:** ₹0  

> **Honest Scope Notice:** Sentinel AI v4.3.1 is a security-hardening maintenance patch. Passing automated tests and free security scanners does **not** establish absolute security, independent penetration-test certification, or regulatory compliance (SOC 2, ISO 27001, GDPR, DPDP).

## Security Fixes & Hardening (`SEC-01`–`SEC-09`)
- **SEC-01 (`apps/web/next.config.mjs`):** Added `Content-Security-Policy`, `Permissions-Policy`, and explicit `Strict-Transport-Security`. Verified across 4 public + 14 authenticated dashboard routes with `0` violations.
- **SEC-02 (`apps/api/src/app.ts`):** Added global Fastify `onSend` hook enforcing `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and default `Cache-Control: no-store` on `/api/v1/*` and `/api/auth/*` (66/66 authenticated API responses verified).
- **SEC-03 (`apps/web/components/ui/Primitives.tsx`):** Added `sanitizeHref` to `ActionLink` blocking `javascript:`, `data:`, `vbscript:`, `//`, and `\` redirects.
- **SEC-04 (`.github/workflows/ci.yml`):** Added explicit least-privilege `permissions: { contents: read }`.
- **SEC-05 (`packages/ai/src/investigator.ts`):** Expanded `UNSAFE_OUTPUT_RE` to block `<img`, `<svg`, `<iframe`, `<object`, `<embed`, inline `on*=`, `vbscript:`, and `data:text/html`.
- **SEC-06 (GitHub Settings):** Enabled `main` branch protection (`verify` required, strict, no force-push, no deletion, `enforce_admins: false`), Dependabot alerts, and Dependabot security updates (`allow_auto_merge: false`).
- **SEC-08 (`scripts/backup-crypto.mjs`, `backup.sh`, `restore-drill.sh`):** Upgraded backup encryption from `AES-256-CBC` to authenticated **`AES-256-GCM`** (`scrypt`, AAD, explicit `authTagLength: 16`). Verified 1-bit ciphertext flip (even with recomputed SHA-256), header AAD flip, and wrong passphrase rejection.
- **SEC-09 (`agents/sentinel-agent/sentinel_agent.py`):** Added strict `urllib.parse.urlparse` scheme/host allowlist in `flush_queue`.

## Verification Summary
- **Unit / Integration / Agent / Desktop:** `177` unit (`169` API + `8` pkg) + `70/70` PG17 integration (`28/28` files, incl. expanded 5-vector AI adversarial suite) + `14/14` Python + `6/6` Rust + bridge validation + `9/9` real-browser E2E + `14/14` authenticated CSP routes = **`267` automated test assertions** (excluding bridge/E2E scripts).
- **6 Free Security Scanners + Trivy:** `gitleaks 8.30.1` (`0` real secrets in 79 commits; 2 SHA text FPs), `semgrep 1.190.0` (295 rules, triaged & fixed), `bandit 1.9.4_1` (`0 HIGH`, triaged), `osv-scanner 2.8.1` (`0` vulns), `pip-audit 2.10.1_4` (`0` vulns), `cargo-audit 0.23.0` (`0` vulns, `0` warnings), `trivy 0.77.0` (`0` vulns/secrets), `pnpm audit --prod` (`0` vulns).
- **Live 5-Probe Local Ollama (`qwen2.5:1.5b`) (`SEC-07`):** `0` out-of-scope citations & `0` claimed actions; small model echoed raw payload text / lacked explicit hedging on probes (mitigated deterministically by `validateReportCitations`, React JSX escaping, CSP, and human approval).

## Attached Artifacts
- `manifest.json` — Deterministic SHA-256 release manifest
- `SHA256SUMS.txt` — File integrity checksums
- `Sentinel-AI_v4.3.1_Executive-Security-Audit.pdf` — 2-page pure-vector executive audit summary

See full audit reports under [`docs/security-audit/`](https://github.com/Ritik0712-ai/sentinel-ai/tree/main/docs/security-audit). No new product features were introduced; Sentinel AI returns to **maintenance mode**.
