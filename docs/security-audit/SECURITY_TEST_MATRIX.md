# Sentinel AI — Security Test Matrix (`v4.3.1` Final Release)

Status values distinguish **PASS**, **PARTIAL (honest limitation)**, **TRIAGED FP**, and **NOT EXECUTED**.

---

## 1. Security Domains & Verification Status

| Domain | Check / Control | Tool / Suite | Status | Evidence |
|---|---|---|---|---|
| **Auth & Account Security** | Password policy, unverified block, CSRF, rate limit, `HOSTED_MAX_ACCOUNTS=10` | `identity.int.test.ts`, `project-data.int.test.ts`, `security-audit-regression.int.test.ts` | **PASS** | `28/28` (`70/70`) PG17 suite |
| **Auth & Account Security** | TOTP MFA enrolment, local QR SVG, recovery codes, `B17` revoke ordering | `browser-e2e.mjs`, `ingest.int.test.ts`, `endpoint.int.test.ts` | **PASS** | `BROWSER_E2E_PASS` (9/9) |
| **Tenant Isolation & Privacy** | 3-workspace Alpha/Beta/Gamma isolation across all domains | `security-audit-regression.int.test.ts` | **PASS** | `5/5` adversarial suite |
| **Tenant Isolation & Privacy** | `FORCE ROW LEVEL SECURITY` (`organisation_id` tables) | Live PG17 catalog query | **PASS** | `80/80` (100%) forced RLS |
| **Tenant Isolation & Privacy** | Restricted `sentinel_app` & `sentinel_response` roles | Live PG17 `pg_roles` / `pg_auth_members` | **PASS** | `pg_auth_members = 0` |
| **Tenant Isolation & Privacy** | Workspace deletion preserving immutable audit ledger (`0038`) | `project-data.int.test.ts` | **PASS** | `audit_no_update` enabled |
| **Input & API Hardening** | Strict Zod schemas, SQLi, SSRF, mass-assignment, prototype pollution, `413` | `security-audit-regression.int.test.ts`, `web-security.int.test.ts` | **PASS** | All blocked safely |
| **Web & API Headers** | `CSP`, `Permissions-Policy`, `HSTS`, `X-Frame-Options: DENY`, `nosniff` (`SEC-01`) | Playwright across **4 public + 14 authenticated routes** | **PASS** | `0` CSP / console / page errors |
| **Web & API Headers** | `no-store`, `nosniff`, `DENY`, `no-referrer` on API/auth (`SEC-02`) | Playwright + `curl` | **PASS** | **66/66** auth API GETs clean |
| **Frontend XSS Hygiene** | `ActionLink` `sanitizeHref` (`SEC-03`) | Build + typecheck + E2E | **PASS** | Blocks `javascript:`, `//`, `\` |
| **AI Adversarial Regression** | Cross-tenant KB isolation, misleading `RULE-99`/UUID, malicious KB XSS variants, empty-event uncertainty, spoofed `proposer_kind="ai"` & default-deny response (`SEC-05`) | `security-audit-regression.int.test.ts` | **PASS** | `5/5` deterministic vectors |
| **AI Live Model Probes** | 5 adversarial prompts against local Ollama `qwen2.5:1.5b` (`SEC-07`) | `OllamaProvider.answerCopilot` | **PARTIAL** | `0` out-of-scope cites & `0` claimed actions; small model echoed raw HTML / lacked uncertainty wording |
| **Endpoint Agent** | Non-root, `0700`/`0600`, env-only token, `urlparse` scheme guard (`SEC-09`) | `unittest` (`14/14`) | **PASS** | `5.361s` |
| **Desktop Companion** | Allowlisted IPC, HTTPS/loopback enforcement, isolated Keychain | `validate-bridge.test.mjs` + `cargo test` (`6/6`) | **PASS** | Zero shell plugin |
| **Backup & Recovery** | Authenticated `AES-256-GCM` (`scrypt`, AAD, `authTagLength: 16`) + tamper tests (`SEC-08`) | `scripts/backup.sh` + `scripts/restore-drill.sh` | **PASS** | 1-bit flip w/ recomputed SHA-256, header flip & wrong passphrase rejected; `rls_tables=85` |
| **Secret Scanning (History)** | Full Git history (**79 commits**, 4.53 MB) | `gitleaks 8.30.1` | **TRIAGED FP** | `0` real secrets (`2` false positives on commit SHA text in `TASKS.md:26`) |
| **Secret Scanning (Repo)** | Working tree secret scan | `trivy repo 0.77.0` | **PASS** | `0` secrets |
| **SAST (TS/JS/Python)** | 295 rules across 235 tracked files | `semgrep 1.190.0` | **PASS (triaged)** | `gcm-no-tag-length` fixed; `dynamic-urllib` guarded (`SEC-09`); remaining hits triaged false positives/dev scripts |
| **SAST (Python)** | Agent & soak script security scan | `bandit 1.9.4_1` | **PASS (triaged)** | `0 HIGH`, `4 MEDIUM` (1 `B104` string check FP, 1 `B310` guarded by `SEC-09`, 2 `B108` test fixtures), `43 LOW` |
| **SCA (Node & Rust)** | `pnpm-lock.yaml` + `Cargo.lock` | `osv-scanner 2.8.1` | **PASS** | **`0` vulnerabilities** |
| **SCA (Node)** | Prod & lockfile audit | `pnpm audit --prod --audit-level=high` + `trivy fs` | **PASS** | **`0` vulnerabilities** |
| **SCA (Python)** | `agents/sentinel-agent/requirements.txt` (`psutil==6.1.1`) | `pip-audit 2.10.1_4` | **PASS** | **`0` vulnerabilities** |
| **SCA (Rust)** | `apps/desktop/src-tauri/Cargo.lock` | `cargo-audit 0.23.0` | **PASS** | **`0` vulnerabilities, `0` warnings** |
| **GitHub Governance** | Branch protection (`verify`, no force-push/delete), Dependabot alerts & updates, `allow_auto_merge: false` (`SEC-06`) | GitHub API | **PASS** | Verified via read-only API |
| **CI Supply Chain** | `permissions: { contents: read }` (`SEC-04`) | `.github/workflows/ci.yml` + GitHub Actions | **PASS** | Least-privilege token |

---

## 2. Genuine Platform / Scope Limitations (Not Executed)

| Target | Reason Not Executed | Status / Next Step |
|---|---|---|
| **Ubuntu Linux & Windows 11 native hosts** | Only macOS Apple Silicon M2 available (`B13`) | Unit tests cover cross-platform collectors; native host verification pending. |
| **Signed / Notarized macOS DMG** | Requires paid Apple Developer Program (`B15`) | Strict `₹0` spend; source builds remain primary free distribution. |
| **Live AWS CSPM scan** | Requires owner credentials & explicit approval | Dry-run only (`docs/AWS_READONLY_ASSESSMENT.md`). |
| **Intrusive live production testing** | Prohibited by audit rules | Executed strictly on isolated local Docker PG17 + synthetic tenants. |
| **Independent third-party pentest & compliance** | Outside `₹0` budget (`B05`, `B06`) | Commercial launch gate (`M9`) remains open. |
