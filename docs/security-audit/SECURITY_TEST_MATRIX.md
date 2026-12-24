# Sentinel AI — Security Test Matrix (`v4.3.1` Audit)

Status values strictly distinguish **Executed (Passed)**, **Executed (Finding / Partial)**, and **Not Executed** (e.g., unavailable CLI tools or missing native OS hosts).

---

## 1. Security Domains & Verification Status

| Domain | Check / Control | Method / Tool | Status | Evidence |
|---|---|---|---|---|
| **Auth & Account Security** | Password policy, weak password reject, unverified email block | `identity.int.test.ts`, `security-audit-regression.int.test.ts` | **PASS** | `28/28` (`70/70`) PG17 suite |
| **Auth & Account Security** | TOTP MFA enrolment, local QR generation, recovery codes | `identity.int.test.ts`, `browser-e2e.mjs` | **PASS** | `BROWSER_E2E_PASS` (9/9) |
| **Auth & Account Security** | CSRF protection, rate limiting, concurrent `HOSTED_MAX_ACCOUNTS=10` | `project-data.int.test.ts`, `security-audit-regression.int.test.ts` | **PASS** | Atomic advisory lock verified |
| **Auth & Account Security** | Post-revoke API key / device credential race (`B17`) | `ingest.int.test.ts`, `endpoint.int.test.ts` | **PASS** | `COMMIT`-before-response |
| **Tenant Isolation & Privacy** | 3-workspace isolation (Alpha, Beta, Gamma) across all domains | `security-audit-regression.int.test.ts` | **PASS** | `5/5` adversarial suite |
| **Tenant Isolation & Privacy** | `FORCE ROW LEVEL SECURITY` on all tenant tables (`organisation_id`) | Live PG17 catalog query | **PASS** | `80/80` (100%) forced RLS |
| **Tenant Isolation & Privacy** | Restricted `sentinel_app` & `sentinel_response` roles (no inherit/bypass) | Live PG17 `pg_roles` / `pg_auth_members` | **PASS** | `pg_auth_members = 0` |
| **Tenant Isolation & Privacy** | Cross-tenant pool switching (`app.organisation_id`) | `security-audit-regression.int.test.ts` | **PASS** | Zero cross-tenant leak |
| **Tenant Isolation & Privacy** | Workspace deletion preserving immutable audit ledger (`0038`) | `project-data.int.test.ts` | **PASS** | `audit_no_update` trigger enabled |
| **Input & API Hardening** | Strict Zod schemas (`102` `z.object` / `103` `.strict()`) | Static audit + integration tests | **PASS** | Unknown fields rejected |
| **Input & API Hardening** | SQLi, path traversal, mass assignment, prototype pollution, SSRF, `413` | `security-audit-regression.int.test.ts`, `web-security.int.test.ts` | **PASS** | All blocked safely |
| **Web & API Headers** | `Content-Security-Policy`, `Permissions-Policy`, `HSTS` (`SEC-01`) | `curl` + Playwright CSP probe | **PASS** | `0` CSP violations |
| **Web & API Headers** | `nosniff`, `DENY`, `no-referrer`, `no-store` on `/api/v1/*` & `/api/auth/*` (`SEC-02`) | `curl` + Next proxy + integration test | **PASS** | Verified live locally |
| **Frontend XSS Hygiene** | `ActionLink` `sanitizeHref` (`SEC-03`) | Static audit + `pnpm build` + E2E | **PASS** | Blocks `javascript:` / `//` / `\` |
| **AI Security & RAG** | Indirect prompt injection & cross-tenant citation rejection (`SEC-05`) | `security-audit-regression.int.test.ts` | **PASS** | `<img`/`<svg`/`on*=` blocked |
| **AI Security & RAG** | Live Ollama `qwen2.5:1.5b` adversarial probe | `OllamaProvider.answerCopilot` | **PARTIAL** | No fake/out-of-scope cites; `has_uncertainty: false` (`SEC-07`) |
| **Endpoint Agent** | Non-root operation, `0700`/`0600` files, env-only token, FIM limits | `unittest` (`14/14`) + static grep | **PASS** | Zero dangerous sinks |
| **Desktop Companion** | Allowlisted IPC, HTTPS/loopback enforcement, isolated Keychain | `validate-bridge.test.mjs` + `cargo test` (`6/6`) | **PASS** | Zero shell plugin |
| **Backup & Recovery** | Encrypted AES-256-CBC backup, SHA-256, isolated RLS restore drill | `scripts/backup.sh` + `scripts/restore-drill.sh` | **PASS** | `sentinel_app_no_ctx=0`, `response_denied=true` |
| **Supply Chain & CI** | `pnpm audit --prod --audit-level=high` | `pnpm audit` | **PASS** | `0` vulnerabilities |
| **Supply Chain & CI** | Offline lockfile vuln + secret scan | `trivy fs` / `trivy repo` (`0.77.0`) | **PASS** | `0` vulns, `0` secrets |
| **Supply Chain & CI** | Least-privilege `ci.yml` (`SEC-04`) | YAML audit | **PASS** | `permissions: contents: read` |
| **Hosted Beta (Read-Only)** | Reachability, headers, Render `OWNER_DATABASE_URL` absent | `curl` + Render/GitHub API (read-only) | **PASS** | `HAS_OWNER_DATABASE_URL: false` |
| **GitHub Governance** | `main` branch protection & Dependabot alerts (`SEC-06`) | Read-only GitHub API | **FINDING** | Disabled; owner action recommended |

---

## 2. Not Executed / Unavailable Free Tools & Platforms

| Tool / Target | Reason Not Executed | Substitute Used / Next Step |
|---|---|---|
| `gitleaks` | Binary not installed in local environment | Substituted with `trivy repo --scanners secret` (`0` hits). |
| `semgrep` | Binary not installed in local environment | Substituted with targeted grep/AST checks on SQL, TLS, XSS, and Python sinks. |
| `bandit` | Binary not installed in local environment | Substituted with Python static sink check (`PYTHON_CLEAN_NO_DANGEROUS_SINKS`) + `14/14` unit tests. |
| `osv-scanner` | Binary not installed in local environment | Substituted with `trivy fs` (`0` vulns) + `pnpm audit --prod --audit-level=high` (`0`). |
| `pip-audit` | Binary not installed in local environment | Python agent uses stdlib only (no third-party pip runtime deps required). |
| `cargo-audit` | Binary not installed in local environment | Tauri crates built via `Cargo.lock`; run `cargo audit` when installed in CI or dev host. |
| **Ubuntu Linux / Windows 11 native host tests** | Only macOS Apple Silicon M2 available (`B13`) | Unit tests cover cross-platform collectors; native host verification pending. |
| **Live AWS CSPM scan** | Requires owner read-only credentials & explicit approval | Dry-run verified only (`docs/AWS_READONLY_ASSESSMENT.md`). |
| **Intrusive live production testing** | Strictly prohibited by audit safety rules | Executed exclusively against isolated local Docker PG17 + synthetic tenants. |
| **Third-party external penetration test** | Outside `₹0` budget (`B05`) | Commercial production gate remains open under `M9`. |
