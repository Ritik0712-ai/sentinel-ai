# 08 | Permissions, ownership and runtime identities

Default deny, RBAC capability + ABAC scope + RLS tenant boundaries. Principal = verified user/session or restricted service identity. `can(principal, action, resource, context)` must check active membership, capability, app/env grant, state, policy, MFA/step-up, and separation of duties where relevant. Tenant scope from trusted identity, not route/header/event/AI arguments. Uniform 404 for out-of-scope resources; 401 missing/invalid identity, 403 known in-scope forbidden action; denied writes unchanged. UI hides or disables only as aid. Test every matrix capability using table-driven real DB/API cases, including two tenants, revoked membership and concurrent ownership change.

Legend O owner, A admin, S security manager, N analyst, D developer, U auditor, V viewer. All roles scoped to assigned applications where configured; owners/admins organisation-wide unless narrower policy; V aggregate dashboard only. Unlisted permissions denied. Platform operator separate principal, no implicit tenant access.

| Capability | Allowed roles | Extra restrictions |
|---|---|---|
| organisation.manage/delete/transfer | O; A manage nonownership settings | transfer/delete O + step-up; last owner protection |
| membership.manage | O,A | no elevation beyond delegable rights; owner transfer separate |
| application.read | O,A,S,N,D,U,V | V aggregate only; D/N/U scoped grants |
| application.manage / credential.manage | O,A,S,D | D assigned app only, step-up for key change |
| event.read | O,A,S,N,D,U | scoped fields/redaction; V denied raw evidence |
| incident.read | O,A,S,N,D,U | assigned scope |
| incident.manage | O,A,S,N | state/version checks |
| investigation.run | O,A,S,N,D | quota, app scope |
| investigation.read / copilot | O,A,S,N,D,U (U read only) | same evidence ACL; no additional rights |
| rule.manage / policy.manage | O,S | step-up for disabling/weakening, audited version |
| knowledge.manage | O,S | review approval, private/global separate |
| response.propose | O,A,S,N | allowlisted action; exact target |
| response.approve/reject | O,S | MFA + step-up + no self-approval of human proposal |
| response.execute | none human | restricted response service only |
| audit.read | O,A,S,U | tenant scoped and redact sensitive fields |
| report.export | O,A,S,N,U | source permissions and step-up for sensitive export |
| usage.read | O,A,S | aggregate scoped usage |
| notification.preferences/account.security | own authenticated user | own identity only |
| support.access | approved operator | explicit customer grant, expiry, scope, audit |

Single-developer workspace may approve AI-generated proposals after step-up, never claim two-person separation. No role grant implicitly conveys platform privileges. Approver authority checked again immediately before dispatch. Freeze wins over permit. Policy change invalidates prior approval unless explicitly reapproved. For response worker, allow only specific execution and verification operations; no arbitrary target/network/tool. Service identity per ingestion/identity/API/detection/investigation/response/maintenance; no migration credential on any normal runtime. Queue dispatch role limited to job records; validate resource ownership on execution, fence stale claims. Object access and SSE, RAG, exports, cached data and backup recovery obey equivalent checks. Global curated knowledge readable when approved, writable only restricted maintenance/review identity. Use test matrix generated from capability constants and route registration; any unclassified private route fails contract test.
