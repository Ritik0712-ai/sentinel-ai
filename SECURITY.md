# Security Policy

Sentinel AI is an open-source (Apache-2.0), local-first cybersecurity monitoring and application-security platform.

## Honest Scope Notice
Sentinel AI is **not** certified (SOC 2, ISO 27001), is **not** antivirus/anti-malware software, and does **not** perform kernel-level real-time process blocking or autonomous destructive host remediation.

## Security Architecture Highlights
- **Default-deny authorization:** Every Fastify route declares explicit `config.access` capability requirements verified by automated integration tests.
- **Tenant isolation:** PostgreSQL 17 with `ENABLE` + `FORCE ROW LEVEL SECURITY` (`core.current_org()`), restricted non-owner runtime role (`sentinel_app`), and separate response role (`sentinel_response`).
- **Authentication & MFA:** Better Auth session cookies (`Secure; HttpOnly; SameSite=Lax` in hosted mode), TOTP 2FA with local SVG QR rendering, recovery codes, and step-up MFA on sensitive operations.
- **Credential separation:** Application SDK keys (`snt_live_*`) and endpoint device keys (`snt_dev_*`) are SHA-256 hashed at rest, scoped per app/device, and immediately revocable (post-`COMMIT` `204` response).
- **AI safety:** Local Ollama (`qwen2.5:1.5b` + `all-minilm`) or Cloudflare Workers AI (`hosted_beta`), prompt-injection fencing, citation grounding validation (`SEC-05` expanded XSS/injection blocklist), zero arbitrary SQL/shell execution, and human-approved response workflows.
- **Browser & API hardening (`v4.3.1`):** `Content-Security-Policy`, `Permissions-Policy`, explicit `HSTS`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, default `Cache-Control: no-store` on `/api/v1/*` and `/api/auth/*`, and `ActionLink` URL sanitization.
- **Authenticated backups (`v4.3.1`):** `scripts/backup-crypto.mjs` encrypts dumps with **`AES-256-GCM`** (`scrypt`, random salt/IV as AAD, explicit `authTagLength: 16`) so tampering or wrong passphrases fail before reaching PostgreSQL.
- **Repository governance:** `main` branch protection requires passing CI (`verify`), blocks force pushes and branch deletion, and enables Dependabot alerts/security updates with auto-merge disabled. See [docs/security-audit/SECURITY_AUDIT_REPORT.md](docs/security-audit/SECURITY_AUDIT_REPORT.md).
- **SSRF & Secret Protection:** Web auditing blocks loopback, RFC 1918, link-local, CGNAT, cloud metadata, and private IPv6 destinations; vulnerability/lockfile/container ingestion redacts raw secret patterns and strips raw env values.

## Reporting a Vulnerability
Do **not** open public GitHub issues for exploitable security vulnerabilities. Contact the repository maintainer privately via GitHub Security Advisories (`https://github.com/Ritik0712-ai/sentinel-ai/security/advisories`) with:
1. Affected component, branch/commit, and operating mode (`local` vs `hosted_beta`).
2. Reproduction steps using synthetic/local fixtures only (never test against other users' systems).
3. Impact assessment and suggested remediation, if known.

We aim to acknowledge reports within 7 days on a best-effort open-source basis.
