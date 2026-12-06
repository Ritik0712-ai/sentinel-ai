# 07 | Identity and session behaviour

Better Auth supported Fastify integration, database sessions, verified email/password, Google OAuth only with authorised free configuration, TOTP and recovery codes. Do not bypass real authentication on hosted or local flagship. Mailpit local provides actual verification/reset link delivery in a controlled test inbox; external delivery status separate. Password min 15, support >=64, allow paste/password managers, block common/compromised passwords via local list, maintained scrypt/approved adaptive hash; no arbitrary rotation. Protect MFA seeds/recovery material according to library and SECURITY; never log them.

| Flow | Required success and failure |
|---|---|
| Signup | validated unique identity, verification token expiring/single-use, safe neutral response; no active private access until verified |
| Verify/resend | consumes correct token once; expired/repeated links show recovery path; rate limited |
| Login/OAuth | verified account, supported state/PKCE/nonce checks as applicable, exact callback and redirect allowlist; no unsafe account linking by unverified email |
| MFA | mandatory owner/admin/security manager/approver/operator; TOTP enrolment verified before privileged access; one-time recovery codes, rate limits |
| Reset | neutral request, short-lived single-use token, revoke affected sessions; stale or replayed links denied |
| Session | Secure HttpOnly host-scoped SameSite cookie (loopback dev exception only), server-side expiry/revocation, rotate on auth/privilege transition, CSRF protection; no auth token in browser storage |
| Sign-out / devices | invalidate selected or all eligible sessions, list safe metadata, clear client caches |
| Invitation | authorised inviter, recipient binding, role limits, 7-day proposed expiry, revocable, idempotent accept; no duplicate membership |
| Workspace | verify active membership on every request; switch scope and invalidate caches/SSE; removed membership denied immediately |
| Owner transfer | transactional reauth and acceptance policy; never lose last owner; concurrent changes tested |
| Step-up | fresh MFA/auth for approval, policy weakening, key rotation, ownership transfer, sensitive export/deletion; record action/session binding |

Defaults: standard session max 7 days; privileged idle 30 min/max 12h; step-up 5 min; verify library can enforce server-side. Rate limits login 5 failures/15 min identity plus IP controls, recovery 3/h/account plus network limits; avoid account enumeration/lockout abuse. If library feature inadequate implement supported server-side extension, never custom crypto. Public only home/docs, signup/signin/verify/reset/invite and health minimum; private routes default-deny. Authentication is not resource permission. Test verified/unverified, expiry, reset replay, OAuth linking, TOTP, session revocation, two org switch, last owner race; external OAuth/email checks pending until actual credentials, not falsely passed. See PERMISSIONS.
