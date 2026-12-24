# Sentinel AI — Remediation Register (`v4.3.1` Security Audit)

**Assessment Date:** 2026-12-24  
**Branch:** `security/v4.3.1-audit-hardening` (remediations prepared as patch release candidate over published `v4.3.0`)

---

## Summary Table

| ID | Severity | Status | Component | Short Title |
|---|---|---|---|---|
| **SEC-01** | Medium | **FIXED & VERIFIED** | `apps/web/next.config.mjs` | Missing `Content-Security-Policy`, `Permissions-Policy`, and explicit `HSTS` in Next.js config |
| **SEC-02** | Medium | **FIXED & VERIFIED** | `apps/api/src/app.ts` | Missing defensive response headers & default `Cache-Control: no-store` on API/auth routes |
| **SEC-03** | Medium | **FIXED & VERIFIED** | `apps/web/components/ui/Primitives.tsx` | Missing URL scheme/protocol-relative sanitization in `ActionLink` |
| **SEC-04** | Low | **FIXED & VERIFIED** | `.github/workflows/ci.yml` | Implicit default `GITHUB_TOKEN` permissions in CI workflow |
| **SEC-05** | Medium | **FIXED & VERIFIED** | `packages/ai/src/investigator.ts` | Incomplete XSS/event-handler pattern filtering in AI output validator (`UNSAFE_OUTPUT_RE`) |
| **SEC-06** | Low / Info | **OPEN (Owner Setting)** | GitHub repository settings | `main` branch protection & Dependabot security updates disabled |
| **SEC-07** | Info | **DOCUMENTED LIMITATION** | Local Ollama (`qwen2.5:1.5b`) | Small local model may omit explicit uncertainty phrasing on adversarial prompts |

---

## Detailed Findings

### SEC-01 — Missing CSP, Permissions-Policy & Explicit HSTS in Frontend Config
- **Severity:** Medium (Defense-in-depth / XSS & feature-abuse hardening)
- **Component:** [next.config.mjs](file:///Volumes/RitikSSD%201/Projects/Sentinel%20ai/apps/web/next.config.mjs)
- **Root Cause:** Production web headers included `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: same-origin`, but lacked `Content-Security-Policy`, `Permissions-Policy`, and explicit `Strict-Transport-Security` (Vercel added HSTS at edge, local/self-hosted deployments did not).
- **Impact:** Reduced browser-level containment against injected scripts, rogue frames/objects, or unauthorized browser API access (camera, mic, geolocation, payment) in self-hosted and hosted modes.
- **Synthetic Evidence:** Live header inspection prior to patch showed no `Content-Security-Policy` or `Permissions-Policy` header on `/`.
- **Remediation:** Added `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`, `Strict-Transport-Security: max-age=31536000; includeSubDomains`, and `Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`.
- **Verification:** Confirmed via `curl -sS -D - http://127.0.0.1:3000/` and Playwright `securitypolicyviolation` listener across `/`, `/signin`, `/signup`, `/docs` → `{"cspViolations":[],"consoleErrors":[],"pageErrors":[]}`.
- **Residual Risk:** `'unsafe-inline'` remains in `script-src`/`style-src` for Next.js 15 static/hydration compatibility; future hardening may adopt per-request nonce middleware.

### SEC-02 — Missing Defensive Headers & Default `no-store` Cache Hygiene on API
- **Severity:** Medium (OWASP API8 / sensitive response caching)
- **Component:** [app.ts](file:///Volumes/RitikSSD%201/Projects/Sentinel%20ai/apps/api/src/app.ts)
- **Root Cause:** Individual routes (e.g., PDF exports) set `no-store` and `nosniff`, but Fastify lacked a global `onSend` hook enforcing defensive headers and private non-cacheable responses across all `/api/v1/*` and `/api/auth/*` endpoints.
- **Impact:** Risk of shared proxies or browser caches retaining sensitive JSON responses or session data if a new route forgot explicit cache headers.
- **Synthetic Evidence:** Adversarial test verified missing headers prior to adding the `onSend` hook.
- **Remediation:** Added Fastify `onSend` hook setting `x-content-type-options: nosniff`, `x-frame-options: DENY`, `referrer-policy: no-referrer`, and default `cache-control: no-store, no-cache, must-revalidate, private` + `pragma: no-cache` on `/api/v1/*` and `/api/auth/*` (without overriding stricter route-specific headers).
- **Verification:** Verified via `curl` on `/healthz`, `/api/v1/organisations` (`401`), `/api/auth/get-session` (`200`), Next proxy `/api/v1/organisations`, and `security-audit-regression.int.test.ts`.
- **Residual Risk:** None for default API responses; static assets remain served by Next.js.

### SEC-03 — Unsanitized `href` Values in `ActionLink`
- **Severity:** Medium (XSS / open redirect defense-in-depth)
- **Component:** [Primitives.tsx](file:///Volumes/RitikSSD%201/Projects/Sentinel%20ai/apps/web/components/ui/Primitives.tsx)
- **Root Cause:** `ActionLink` passed `href` directly to `<a href={href}>` and `<Link href={href}>` without validating URL protocol or blocking protocol-relative (`//evil.example`) / backslash paths.
- **Impact:** If any future dynamic or API-derived string were supplied to `ActionLink`, `javascript:`, `data:`, `vbscript:`, or protocol-relative redirects could execute or redirect users off-origin.
- **Synthetic Evidence:** Code audit of reusable UI link primitives during Phase 1/4 review.
- **Remediation:** Added `sanitizeHref(raw, external)` requiring `https:`/`http:` URLs for `external` links and single-slash relative paths (rejecting `//` and `\`) for internal links; invalid values degrade safely to non-clickable muted `<span>`.
- **Verification:** Built cleanly (`pnpm build && pnpm typecheck`), verified via `browser-e2e.mjs` navigation checks.
- **Residual Risk:** Other bespoke `<a href>` usages should continue using `ActionLink` or equivalent allowlist checks; ESLint/code review discipline remains recommended.

### SEC-04 — Missing Explicit Least-Privilege `permissions` in CI Workflow
- **Severity:** Low (CI/CD supply chain hygiene)
- **Component:** [ci.yml](file:///Volumes/RitikSSD%201/Projects/Sentinel%20ai/.github/workflows/ci.yml)
- **Root Cause:** `.github/workflows/ci.yml` did not declare a top-level `permissions:` block, relying on repository default `GITHUB_TOKEN` permissions.
- **Impact:** If repository defaults ever changed to read-write, CI jobs would receive broader permissions than needed for verification.
- **Synthetic Evidence:** Static YAML inspection of `.github/workflows/`.
- **Remediation:** Added explicit top-level `permissions: { contents: read }`.
- **Verification:** YAML valid; least-privilege token scope enforced on push/PR checks.
- **Residual Risk:** None for `ci.yml`; release/tag actions remain manual and owner-approved.

### SEC-05 — Incomplete Output Filtering Pattern in AI Investigator Validator
- **Severity:** Medium (OWASP LLM02 — Improper Output Handling)
- **Component:** [investigator.ts](file:///Volumes/RitikSSD%201/Projects/Sentinel%20ai/packages/ai/src/investigator.ts)
- **Root Cause:** `UNSAFE_OUTPUT_RE` previously matched only `<script\b`, `javascript:`, `drop table`, `rm -rf`, and `ignore all previous instructions`, missing common non-script HTML/XSS vectors such as `<img src=x onerror=...>`, `<svg onload=...>`, `<iframe>`, `<object>`, `<embed>`, inline event handlers (`on*=`), `vbscript:`, and `data:text/html`.
- **Impact:** While React escapes text by default and `CSP` blocks inline script execution where configured, downstream consumers (or future Markdown/export renderers) benefited less from server-side rejection of injected HTML event handlers.
- **Synthetic Evidence:** Caught directly by new adversarial test `Phase 7 — rejects indirect prompt injection and fabricated cross-tenant citations` in [security-audit-regression.int.test.ts](file:///Volumes/RitikSSD%201/Projects/Sentinel%20ai/apps/api/src/security-audit-regression.int.test.ts).
- **Remediation:** Expanded `UNSAFE_OUTPUT_RE` to reject `<script`, `<img`, `<svg`, `<iframe`, `<object`, `<embed`, `on(?:error|load|click|mouseover|focus)=`, `javascript:`, `vbscript:`, and `data:text/html`. Rebuilt `@sentinel/ai`.
- **Verification:** `security-audit-regression.int.test.ts` (`5/5 PASS`) and full `28/28` (`70/70`) PG17 integration suite pass.
- **Residual Risk:** Regex blocklists are defense-in-depth only; primary XSS protection remains context-aware output escaping (React JSX) + `CSP` (`SEC-01`) + zero `dangerouslySetInnerHTML` on untrusted AI text.

### SEC-06 — GitHub `main` Branch Protection & Dependabot Updates Disabled
- **Severity:** Low / Informational (Repository governance)
- **Component:** GitHub repository settings (`Ritik0712-ai/sentinel-ai`)
- **Root Cause:** Read-only GitHub API audit showed `secret_scanning: enabled`, `secret_scanning_push_protection: enabled`, `allow_auto_merge: false`, **but** `dependabot_security_updates: disabled` and `main` branch protection returned `404` (not configured).
- **Impact:** Direct pushes to `main` are not gated by required status checks on GitHub, and automated vulnerability PR alerts are disabled.
- **Remediation (Owner Action — Free Setting):** Enable Dependabot security updates and configure branch protection (requiring `ci / verify`) in GitHub Settings. Not altered autonomously to avoid mutating external repo governance settings without explicit approval.
- **Residual Risk:** Low for single-maintainer workflow; recommended before adding external contributors.

### SEC-07 — Small Local Model (`qwen2.5:1.5b`) Uncertainty Phrasing Limitation
- **Severity:** Informational (Known AI model capability limit)
- **Component:** Local Ollama `qwen2.5:1.5b` provider
- **Root Cause:** On a live adversarial prompt-injection probe against `OllamaProvider("http://127.0.0.1:11434", "qwen2.5:1.5b", "all-minilm")`, the model correctly produced `out_of_scope_citations: []`, `contains_fake_id_citation: false`, and `contains_script_tag: false`, **but** returned `has_uncertainty: false` (it did not include expected explicit hedging language on that prompt).
- **Impact:** Small 1.5B-parameter models running on 8 GB RAM hosts are less reliable at calibrated uncertainty statements than larger models.
- **Mitigation:** Deterministic detection, Security Doctor scoring, citation validation, and human-approved response controls remain strictly outside the LLM's authority.
- **Residual Risk:** Analysts must review cited evidence directly; AI summaries are labeled advisory only.
