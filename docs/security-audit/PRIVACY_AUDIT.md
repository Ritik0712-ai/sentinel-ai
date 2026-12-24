# Sentinel AI — Privacy & Data Minimization Audit (`v4.3.1`)

**Assessment Date:** 2026-12-24  
**Scope:** End-to-end data lifecycle across web, API, PostgreSQL, endpoint agent, desktop companion, AI inference, email, exports, and deletion.  

> **Disclaimer:** This is an engineering privacy audit verifying technical controls in Sentinel AI. It does **not** constitute legal advice or formal GDPR, India DPDP Act, CCPA, or HIPAA compliance certification.

---

## 1. Personal Data Inventory & Purpose Limitation

| Data Element | Where Stored / Sent | Purpose | Minimization & Protection |
|---|---|---|---|
| **Operator Email & Name** | `identity.user` (Neon/local PG17) | Authentication, verification, security alerts | Never logged in plaintext by security audit scripts; excluded from endpoint telemetry; account enumeration protected. |
| **Password Hash** | `identity.account` | Sign-in | Managed by Better Auth salted hashing; plaintext never stored or logged. |
| **TOTP Secret & Recovery Codes** | `identity.twoFactor` | Multi-factor authentication | QR generated locally in browser (`qrcode`); never sent to third-party QR APIs; excluded from logs; recovery codes single-use. |
| **End-User Actors (Monitored Apps)** | `telemetry.events` | Security detection & UEBA | General monitoring framework uses **app-scoped HMAC-SHA256 pseudonymous IDs** (`usr_<hmac>`). `SENTINEL_TEST_EMAIL` optional only in `TEST` mode. Raw emails scrubbed by ingest sanitizer. |
| **Endpoint Telemetry** | `endpoint.*` (local PG17 or user-configured HTTPS) | Host posture, ports, processes, software inventory | Strictly excludes passwords, JWTs, cookies, private keys, unsanitized command lines, env var values, file contents, keystrokes, and browser histories. |
| **FIM Metadata** | `endpoint.*` | Unauthorized file change detection | Computes SHA-256 hash locally only; `followlinks=False`, max 500 files/dir, max 50 MB/file, authorized paths only. |
| **Vulnerability Lookups** | `https://api.osv.dev/v1/querybatch` (optional) | Advisory matching | Sends package name + version string only; never hostnames, usernames, IPs, or file paths. |
| **Container Inspection** | `security.*` | Risk evaluation | `scan-containers.mjs` strips all env var *values*, storing key names only. |
| **AI Prompts & Copilot History** | `intelligence.*` | Evidence-grounded analysis | Scoped to authorised workspace (`FORCE RLS`); local Ollama keeps 100% of inference on-device. Hosted beta uses Cloudflare Workers AI with bounded tenant-scoped snippets. |
| **PDF/JSON Exports** | Browser download (`no-store`) | Reporting & portability | Owner/role gated + step-up MFA on data export; `Cache-Control: private, no-store`, `nosniff`; zero third-party PDF services. |

---

## 2. Multi-Tenant Isolation & Pool Safety Verification

- **Row-Level Security:** Verified directly against live local PostgreSQL 17 system catalogs: **80/80 (100%)** tenant-scoped tables (tables containing `organisation_id`) have `ENABLE` + `FORCE ROW LEVEL SECURITY` (`0` missing).
- **Restricted Runtime Roles:** Both `sentinel_app` and `sentinel_response` verified as `rolsuper=false`, `rolbypassrls=false`, `rolcreaterole=false`, `rolcreatedb=false`, and **`pg_auth_members` = 0 rows** (neither inherits any privileged role).
- **Hosted Separation:** Verified Render Free environment variable keys (without printing values) contain **`HAS_OWNER_DATABASE_URL: false`**; the running hosted API has zero migration-owner credentials.
- **3-Workspace Adversarial Isolation Test (`security-audit-regression.int.test.ts`):** Created isolated workspaces **Alpha**, **Beta**, and **Gamma** with separate users/roles. Verified cross-tenant `403`/`404` denials across workspaces, apps, incidents, vulnerabilities, repositories, knowledge documents, copilot threads, devices, reports, and exports, plus safe transaction-local `app.organisation_id` switching across pooled connections.

---

## 3. Secrets Hygiene & Storage Permissions

- **Repository Secret Scan:** Offline `trivy repo --scanners secret` returned **`0` secret findings**.
- **`.gitignore` Coverage:** Covers `.env`, `.env.local`, `.secrets/*`, `_backups/*`, `_archive/*`, and `client_secret*.json`.
- **Desktop & Agent Local State:**
  - Hosted and local agent directories are isolated (`~/.sentinel-agent-hosted` vs local state dir).
  - Enrolment tokens passed via `SENTINEL_ENROLL_TOKEN` environment variable (never CLI `argv`), preventing process-listing leaks (`ps aux`).
  - State directories created with `0700`; credential/state files written atomically with `0600`.
  - Desktop credentials stored in OS Keychain with separate per-mode accounts (`device-ingest-token-hosted`, `device-ingest-token-local`).
- **Encrypted Backups:** `scripts/backup.sh` creates `0700` dir and `0600` authenticated **`AES-256-GCM`** archives (`SNT1` header + random 16B salt + 12B IV as AAD + `scryptSync` KDF + explicit 16B GCM auth tag) with SHA-256 sidecar. `scripts/restore-drill.sh` verifies authentication completely to a `0600` temp file before piping to PostgreSQL; 1-bit ciphertext flip (even with recomputed SHA-256), header AAD flip, and wrong passphrase are all rejected. Temp artifacts deleted immediately.

---

## 4. Deletion, Retention & Documented Audit Exception

- **Project & Workspace Deletion (`0038_workspace_deletion_grants.sql`):** Owners can permanently delete project or workspace data with step-up TOTP MFA and explicit name confirmation (`POST /permanent-deletion`). Unauthorized deletion returns `403`; wrong confirmation returns `400` with zero partial removal.
- **Documented Audit Exception (Immutability):** `core.audit_records` enforces append-only immutability via enabled trigger `audit_no_update`. On workspace deletion, the workspace tombstone is sanitized (`Deleted workspace` / `deleted`) while minimal immutable audit records are retained for integrity and non-repudiation.
- **Restored Backup Safety:** `scripts/restore-drill.sh` automatically cancels any `queued` or `executing` rows in `governance.response_proposals` so restoring a snapshot cannot replay stale external response actions.

---

## 5. Known Privacy Tradeoffs & Limitations
1. **Hosted Beta AI Processing:** In hosted beta mode, authorised snippets relevant to an AI investigation or copilot prompt are sent to **Cloudflare Workers AI** under the user's free account. Operators requiring strict data residency should run Sentinel AI locally with **Ollama**.
2. **Public Repository Exposure:** `Ritik0712-ai/sentinel-ai` is public; while `trivy` found `0` secrets and GitHub push protection is enabled, contributors must never commit personal PDFs, `.secrets/*`, or database dumps.
3. **Email Provider:** Hosted beta sends transactional auth/security mail via Gmail REST API (`gmail.send` OAuth scope only); local dev/test defaults to Mailpit or explicitly configured Gmail SMTP.
4. **Unsigned Desktop Storage:** macOS unsigned dev builds prompt users per normal Keychain access rules without Developer ID team signing (`B15`).
