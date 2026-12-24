# Sentinel AI — Final Threat Model (`v4.3.1` Security Hardening Audit)

**Assessment Date:** 2026-12-24  
**Baseline Release:** `v4.3.0` (`main` @ `02c7947cdcafb688cc78c3b8ec89ced9c7e7665a`)  
**Hardening Branch:** `security/v4.3.1-audit-hardening`  
**Frameworks Referenced:** OWASP Top 10 (2021), OWASP API Security Top 10 (2023), OWASP ASVS v4 (engineering guidance only), OWASP LLM Top 10 (prompt injection, improper output handling, excessive agency).  
**Spend Constraint:** Strictly `₹0` additional expenditure.  

> **Scope Disclaimer:** This threat model documents Sentinel AI's engineering security posture and residual risks. It is **not** a formal compliance certification (SOC 2, ISO 27001, GDPR, DPDP) or an independent third-party penetration test.

---

## 1. System Boundaries & Attack Surfaces

| Component / Boundary | Trust Level | Primary Sensitive Assets | Key Controls Implemented |
|---|---|---|---|
| **Next.js 15 Frontend** (`apps/web`, Vercel Hobby) | Untrusted browser client | Session cookies (Better Auth), tenant UI state, TOTP QR rendering | Same-origin `/api/*` rewrite, `Content-Security-Policy`, `Permissions-Policy`, `HSTS`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `ActionLink` `sanitizeHref` (`SEC-03`), local QR code generation (`qrcode`, zero external secret sharing). |
| **Fastify API** (`apps/api`, Render Free / local) | Server-side enforcement boundary | Auth sessions, API keys, tenant data, audit ledger, PDF reports | Default-deny route classification (`unclassifiedRoutes` = 0), strict Zod schemas (`102` `z.object` / `103` `.strict()`), uniform `404` on foreign IDs, `onSend` security + `Cache-Control: no-store` headers (`SEC-02`), step-up MFA for sensitive ops, bounded request body sizes (`413`). |
| **Better Auth Identity Layer** | Server-side auth boundary | Password hashes, TOTP secrets, recovery codes, verification/reset tokens | Password policy enforcement, email verification requirement, single-use recovery codes, rate limiting (`identity."rateLimit"`), `REGISTRATION_MODE=open` capped atomically at `HOSTED_MAX_ACCOUNTS=10` via PostgreSQL advisory transaction lock. |
| **PostgreSQL 17 + pgvector** (Neon Free / local Docker) | Multi-tenant persistence boundary | All tenant records across `core`, `telemetry`, `incidents`, `intelligence`, `governance`, `operations`, `security`, `endpoint` | `ENABLE` + `FORCE ROW LEVEL SECURITY` on **80/80** tenant tables (`app.organisation_id` transaction-local GUC), restricted `sentinel_app` & `sentinel_response` roles (`rolsuper=f`, `rolbypassrls=f`, `pg_auth_members=0`), append-only `core.audit_records` trigger (`audit_no_update`), live Render env has **no** `OWNER_DATABASE_URL`. |
| **Background & Response Workers** (`apps/worker`, `apps/response-worker`) | Isolated execution boundary | Incident detections, queued response proposals | Separate restricted `sentinel_response` DB role (cannot write to `core.organisations`), human approval + separation of duties, server-derived proposal provenance, `RESPONSE_EXECUTION_ENABLED=false` in hosted beta. |
| **Python Endpoint Agent** (`agents/sentinel-agent`) | Host user-space process | Device ingest token, local telemetry snapshots, FIM SHA-256 hashes | Token passed via `SENTINEL_ENROLL_TOKEN` env var (never CLI `argv`), state dirs `0700` / files `0600` (atomic tmp+replace), loopback default, non-root execution, `followlinks=False` bounded FIM, explicit blind-spot disclosure. |
| **Tauri v2 Desktop Companion** (`apps/desktop`) | Native desktop shell | Per-mode OS Keychain credentials, local/hosted mode config | No shell plugin, allowlisted subcommand IPC, strict mode isolation (`device-ingest-token-{hosted,local}`), `HTTPS`-only hosted mode, loopback-only local mode, dashboard URL allowlist (`6/6` Rust unit tests + bridge validation PASS). |
| **AI Providers** (Local Ollama `qwen2.5:1.5b` + `all-minilm` / Cloudflare Workers AI) | Untrusted probabilistic model boundary | Retrieved telemetry context, incident evidence, copilot threads | Bounded read-only retrieval tools, tenant-scoped RAG (`pgvector` + FTS), prompt fencing for untrusted data, citation ID + cross-tenant validation, expanded `UNSAFE_OUTPUT_RE` blocking XSS/injection tags (`SEC-05`), `120`/day hosted AI cap. |
| **Email Transport** (Gmail REST API / SMTP / Mailpit) | Outbound notification boundary | Verification/reset links, alert notifications | OAuth 2.0 `gmail.send` over HTTPS 443 (`50`/day cap), SSL/TLS SMTP (`465`, cert verification enabled), Mailpit isolated to dev/test, no silent fallback to Mailpit, per-recipient rate limits & dedup. |
| **Public Ingestion Endpoints** (`/api/v1/ingest/events`, `/api/v1/endpoint/ingest`) | Internet-exposed authenticated ingestion | Application/endpoint telemetry events | Scoped hashed bearer keys (`snt_live_*` / `snt_dev_*`), `COMMIT`-before-response on revoke/mint/rotate (`B17`), secret redaction, HMAC pseudonymisation guidance, per-app/org quotas & sampling. |
| **Report Generation** (PDFKit pure-vector engine) | Export boundary | Executive, project, endpoint, and incident PDFs | Owner/role check + step-up MFA on exports, `private, no-store`, `X-Content-Type-Options: nosniff`, WinAnsi sanitization, zero headless-browser attack surface. |
| **Hosting & CI/CD** (Vercel Hobby, Render Free, Neon Free, GitHub Actions) | Infrastructure boundary | Deploy configs, repo source, CI runner tokens | Explicit `permissions: { contents: read }` in `.github/workflows/ci.yml` (`SEC-04`), GitHub secret scanning & push protection enabled, auto-merge disabled, zero paid services. |

---

## 2. STRIDE Threat Analysis

| Threat Category | Concrete Scenario | Existing / Remediated Control | Residual Risk |
|---|---|---|---|
| **Spoofing** | Attacker uses stolen/replayed password reset, expired session, or revoked SDK key. | Better Auth token expiry, single-use recovery codes, TOTP MFA, `B17` commit-before-`204` key revocation, `sentinel_app` checks hash only. | Credential phishing remains possible for accounts without MFA enforced (owners are forced via workspace MFA banner). |
| **Tampering** | Malicious user injects HTML/JS into AI output, `ActionLink`, or modifies audit ledger. | Expanded `UNSAFE_OUTPUT_RE` (`SEC-05`), `ActionLink` `sanitizeHref` (`SEC-03`), `CSP` (`SEC-01`), append-only `audit_no_update` trigger on `core.audit_records`. | Next.js 15 inline hydration requires `'unsafe-inline'` in `script-src`/`style-src` until nonce middleware is added (documented under `SEC-01` residual risk). |
| **Repudiation** | Human operator disguises self-approved response proposal as AI-originated. | Server derives proposer identity & type from authenticated session; audit records capture actor, timestamp, and immutable history. | Single-operator local deployments inherently share one human identity across owner/analyst actions. |
| **Information Disclosure** | Cross-tenant data leakage via pooled DB connection, browser cache, AI RAG, or error stack. | **80/80** `FORCE RLS` tables, transaction-local `app.organisation_id`, `Cache-Control: no-store` (`SEC-02`), uniform `404`, tenant-scoped vector search, `trivy` secret scan = `0` hits. | Small local model (`qwen2.5:1.5b`) may express overconfidence instead of explicit uncertainty on ambiguous prompts (`SEC-07`). |
| **Denial of Service** | Unbounded signup flood, large JSON payloads, or AI/email quota exhaustion. | Atomic `HOSTED_MAX_ACCOUNTS=10` lock, rate limiting, `413` body limits, `120`/day AI cap, `50`/day email cap, bounded agent FIM/buffers. | Free-tier Render/Neon sleep and shared CPU quotas can introduce cold-start latency or temporary throttling. |
| **Elevation of Privilege** | Compromised `sentinel_app` or `sentinel_response` role attempts DDL/bypass RLS, or CI PR abuses `GITHUB_TOKEN`. | `rolsuper=f`, `rolbypassrls=f`, `pg_auth_members=0`, no `OWNER_DATABASE_URL` on Render, `permissions: { contents: read }` (`SEC-04`), GitHub `main` branch protection & Dependabot enabled (`SEC-06`, `allow_auto_merge: false`). | Single-owner `enforce_admins: false` retains solo maintenance control while still requiring `verify` on PRs and blocking force-pushes/deletions. |

---

## 3. Out-of-Scope / Environmental Limitations
- **Host OS compromise:** User-space Python monitoring cannot defend against kernel rootkits or compromised OS administrator accounts.
- **Non-root blind spots:** Sockets owned by other users/root, short-lived `execve` processes between snapshots, and protected macOS firewall state are reported explicitly as blind spots.
- **Platform coverage:** Native Ubuntu Linux and Windows 11 hosts remain unverified (`B13`).
- **Unsigned macOS desktop build:** Local Apple Silicon build is unsigned due to `₹0` constraint (`B15`); users should build from source rather than disable Gatekeeper.
