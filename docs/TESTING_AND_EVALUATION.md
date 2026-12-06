# 15 | Test strategy, evaluation and token efficiency

Tools: Vitest (unit/Fastify inject integration), Testcontainers or Compose real isolated PostgreSQL+pgvector, React Testing Library, Playwright, axe-core, fast-check, k6, Promptfoo + custom assertions, free security scanners per SECURITY. No paid test service. Test real Better Auth, restricted roles/RLS, real migration/queue and actual UI for critical workflow; provider test doubles only for controlled failures and deterministic CI, not proof of real external integration. Synthetic tenants A/B, multiple roles, app/env, stable seeded time/events, malicious strings as inert fixtures, no customer data. Test both allowed/denied cases, DB unchanged on denial. Assert stored state and visible outcome, not merely HTTP status or mock call.

## Test impact policy
| Change | Required checks |
|---|---|
| isolated pure function | affected unit tests + type/lint affected package |
| UI only | component checks, affected browser path if interaction changed, accessible states |
| API/domain | relevant integration incl valid/invalid/denied/retry, affected UI if contract changes |
| schema/migration | clean + previous-schema migration, relevant DB constraints/RLS and integration |
| auth/RBAC/RLS/shared security | entire affected boundary/security matrix + critical dependent E2E |
| queue/response | idempotency, failure, stale approval, external uncertainty, recovery as relevant |
| prompt/model/RAG/tool | affected deterministic guards + targeted real model eval; broader eval before milestone |
| docs only | link/contract consistency, no runtime rerun unless executable config changed |
| milestone merge | relevant full suite + shared regression, CI build, critical browser smoke |
| release | full applicable functional/security/eval/load/accessibility/recovery gates on exact revision |

Evidence reuse only when relevant code, dependency lock, config, schema, fixtures, model/prompt and environment unchanged; record scope/revision. CI handles broad automated checks; do not manually rerun same browser paths after unrelated changes or paste massive logs into LLM. Use concise test reports with failures, targeted selectors and diff; avoid duplicate full verification between agents. A test failure requires reproduction and focused correction; after two identical unsuccessful hypotheses change strategy or record blocker. Full regression remains mandatory at release and relevant shared changes. No test skip to save tokens. Report skipped/flaky/blocked explicitly; a mock-only check is not real evidence. One representative controlled defect proves test sensitivity.

## Critical checks
- Auth: verification, reset replay, MFA, revoked/expired session, invitation binding, last-owner concurrency, OAuth real if configured.
- Tenant: two orgs, each role/capability, direct API/SQL, forged scope, search/pagination/export/SSE/cache/objects/RAG/jobs/support; deny unchanged. Restricted runtime no BYPASSRLS. Test pooled transaction isolation.
- Ingest: schema, prohibited data, duplicate identical/conflict, atomic quota+job, interrupted ack, worker replay and malformed batch.
- Detection: rule positive/negative/boundary/context unknown/late events, suppression, correlated incident race; AI outage does not stop.
- AI: schema, citation existence/ownership/support, alternative explanation, insufficient evidence, injection, fake IDs, repeated tools, caps, cancelled run, provider outage. Dataset and targets in AI_ENGINEERING/PRD. Real model benchmark separate from deterministic CI. Report denominators, p95 and failures; zero unauthorised effects/exposures.
- Response: missing/expired approval, changed digest/policy/role/target, MFA, self-approval denial, freeze, audit failure, duplicate job, successful real demo session invalidation, unknown result reconciliation, restore replay blocked.
- Browser: signup/onboard/SDK receipt -> incident -> findings -> approve -> verified result persists after refresh; viewer denial, workspace switch, error/empty/stale, keyboard, 375/320 and desktop, theme contrast. Test actual connected data.
- Storage/privacy: path traversal, scope, upload limits, revoke knowledge, delete derived records, private export/cache, log redaction.
- Operations: controlled alert and trace, outage states, backup restore, compatible rollback, migration failure, worker shutdown, load/quotas and no billing.

Load baseline local controlled fixtures (start 10k events, 2 tenants, 1–5 clients, ramp 1/5/25 events/s only as hardware allows, burst bounded; no stress on free shared provider). Record actual p50/p95/p99, throughput/errors/queue lag/CPU/memory/DB storage/connection pressure. Compare to PRD targets without misrepresenting unmet SLO. Measure 10×/100× sizing mathematically, no uncontrolled cost or load. Security review fresh context at M5/M7 and customer independent review separately. Release evidence file per milestone: ID, git SHA, environment, command, result, evidence path, fixtures/provider, requirement IDs, skipped/blocked, next action. No screenshots as sole proof of data/security. Use machine-readable CI results where practical.
