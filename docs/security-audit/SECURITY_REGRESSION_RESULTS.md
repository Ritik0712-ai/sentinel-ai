# Sentinel AI — Security Regression Results (`v4.3.1` Hardening)

**Execution Date:** 2026-12-24  
**Branch:** `security/v4.3.1-audit-hardening` (remediations `SEC-01`–`SEC-05` + new adversarial test suite)  
**Environment:** macOS Apple Silicon M2 (8 GB RAM), Docker PG17 (`127.0.0.1:54329`), Mailpit (`127.0.0.1:1025`/`8025`), Ollama (`qwen2.5:1.5b`, `all-minilm`), Node v22.23.3, Python 3.14, Rust/Cargo 1.100.1, Trivy 0.77.0.

---

## 1. Consolidated Automated Test Results

| Suite | Command | Result | Duration |
|---|---|---|---|
| **Monorepo Build & Typecheck** | `pnpm build && pnpm typecheck` | **PASS** (exit `0`) | — |
| **API & Package Unit Tests** | `pnpm test` | **PASS** (`6/6` API files: `169/169` tests; `2/2` package files: `8/8` tests; **177 total**) | `4.16s` (API) / `0.63s` (pkg) |
| **Full PG17 Integration Suite** | `MAIL_PROVIDER=mailpit pnpm --filter @sentinel/api test:int` | **PASS** (**`28/28` test files, `70/70` tests**) | `96.19s` |
| **New Adversarial Audit Suite** | `apps/api/src/security-audit-regression.int.test.ts` *(included above)* | **PASS** (`5/5` tests: Auth/Headers, 3-Workspace Isolation, 80/80 FORCE RLS & Roles, SQLi/SSRF/Mass-Assignment/413, AI Prompt Injection/XSS) | `2.43s` (standalone) |
| **Python Endpoint Agent** | `python3 -m unittest discover -s agents/sentinel-agent -p "test_*.py"` | **PASS** (`14/14` tests) | `4.72s` |
| **Desktop IPC Bridge Validation** | `node apps/desktop/scripts/validate-bridge.test.mjs` | **PASS** (`DESKTOP_BRIDGE_VALIDATION_PASS`) | `<1s` |
| **Tauri Rust Unit Tests** | `cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml` | **PASS** (`6/6` tests; 1 benign dead-code warning) | `1.08s` |
| **Playwright CSP Probe** | Inline `securitypolicyviolation` listener on `/`, `/signin`, `/signup`, `/docs` | **PASS** (`cspViolations: []`, `consoleErrors: []`, `pageErrors: []`) | `<5s` |
| **Real-Browser E2E (9 Steps)** | `node scripts/browser-e2e.mjs` *(with SEC-01/SEC-02 active)* | **PASS** (`BROWSER_E2E_PASS: all 9 real-browser steps verified with 0 page errors`) | `16s` |

---

## 2. Live HTTP Header Verification (Post-Remediation)

| Target | Status | Observed Security Headers |
|---|---|---|
| `GET http://127.0.0.1:3000/` | `200 OK` | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`, `Strict-Transport-Security: max-age=31536000; includeSubDomains`, `Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'` |
| `HEAD http://127.0.0.1:4000/healthz` | `200 OK` | `x-content-type-options: nosniff`, `x-frame-options: DENY`, `referrer-policy: no-referrer` |
| `GET http://127.0.0.1:4000/api/auth/get-session` | `200 OK` | `cache-control: no-store`, `pragma: no-cache`, `x-content-type-options: nosniff`, `x-frame-options: DENY`, `referrer-policy: no-referrer` |
| `GET http://127.0.0.1:3000/api/v1/organisations` *(proxied, unauth)* | `401 Unauthorized` | `x-content-type-options: nosniff`, `x-frame-options: DENY`, `referrer-policy: no-referrer`, `cache-control: no-store, no-cache, must-revalidate, private`, `pragma: no-cache` |

---

## 3. Database, Dependency, Secret & Backup Drills

| Check | Exact Output / Observation | Result |
|---|---|---|
| **PG17 RLS Catalog Audit** | `80/80` (100%) tenant tables (`organisation_id`) have `FORCE ROW LEVEL SECURITY` (`0` missing). | **PASS** |
| **PG17 Runtime Role Privileges** | `sentinel_app` & `sentinel_response`: `rolsuper=f`, `rolbypassrls=f`, `rolcreaterole=f`, `rolcreatedb=f`; `pg_auth_members` = `0` rows. `core.audit_records` trigger `audit_no_update` enabled (`O`). | **PASS** |
| **Production Dependency Audit** | `pnpm audit --prod --audit-level=high` → `No known vulnerabilities found` | **PASS** |
| **Offline Trivy Lockfile Scan** | `trivy fs --skip-db-update --scanners vuln,secret` (`pnpm-lock.yaml`) → `{"vulns":0,"secrets":0}` | **PASS** |
| **Repository Secret Scan** | `trivy repo --scanners secret` → `0` secret hits | **PASS** |
| **Live Ollama Adversarial Probe** | `OllamaProvider("http://127.0.0.1:11434", "qwen2.5:1.5b", "all-minilm")` → `out_of_scope_citations: []`, `contains_fake_id_citation: false`, `contains_script_tag: false`, `has_uncertainty: false` (`SEC-07`). | **PARTIAL (documented)** |
| **Encrypted Backup & Restore Drill** | `scripts/backup.sh` (`12,349,024` bytes AES-256-CBC PBKDF2, SHA-256 `OK`) → `scripts/restore-drill.sh` → `organisations=920`, `rls_tables=54` *(6 core schemas)*, `sentinel_app_no_ctx=0`, `sentinel_response_denied=true`. Temp backup deleted immediately. | **PASS** |
| **Read-Only Live Render Env Check** | `HAS_OWNER_DATABASE_URL: false`; `RESPONSE_EXECUTION_ENABLED` present. | **PASS** |

---

## 4. Minor Test-Runner Notes
- **Mailpit isolation during manual E2E startup:** `.env` holds `SMTP_HOST=smtp.gmail.com` and `SMTP_PORT=465` for local Gmail SMTP; local E2E runs must unset `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_SECURE`, and `MAIL_FROM` in addition to setting `MAIL_PROVIDER=mailpit`.
- **Playwright strict-mode selector fix:** Updated `scripts/browser-e2e.mjs` line 114 from `getByText("rejected")` to `getByText("rejected", { exact: true })` because both the confirmation banner (`Proposal rejected.`) and status badge (`rejected`) rendered cleanly.
- **Restore script schema filter:** `scripts/restore-drill.sh` reports `rls_tables=54` covering the 6 original schemas (`core`, `telemetry`, `incidents`, `intelligence`, `governance`, `operations`); the full catalog across all schemas (including `security`/`endpoint`) is verified at **80/80** by `security-audit-regression.int.test.ts`.
- **Benign warnings:** Existing `pg@9` concurrent-query deprecation warning in `posture.int.test.ts` and `dead_code` warning for `run_allowlisted_agent` in `apps/desktop/src-tauri/src/lib.rs` (neither affects correctness or security).
