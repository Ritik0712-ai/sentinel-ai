# 17 | Decisions, traceability and open items

Status: prior user-approved directions plus proposed cost-driven substitutions dated 2026-12-06. User's latest zero-spend mandate controls. Do not repeatedly re-decide. Add concise ADR only for material changes (context, decision, alternative, consequence, verification/revisit). See BLOCKERS for unresolved evidence.

| ADR | Decision / rationale / verification |
|---|---|
| 001 | Universal scalable product; developers/startups initial; verify onboarding and core workflow, not market claim |
| 002 | Cloud SaaS + self-hosted long-term; local-first R1 due zero spend, optional free demo; no guaranteed public SLA |
| 003 | TypeScript-first Next/Fastify modular monolith + workers; avoid microservice overhead; integration/load test |
| 004 | PostgreSQL/Drizzle/pgvector/RLS; local authoritative baseline, Neon Free conditional; verify role isolation/pooling |
| 005 | Better Auth and explicit RBAC/resource policy; avoid custom identity; real boundary tests |
| 006 | pg-boss durable jobs and atomic event+enqueue, tested outbox if required; no Redis/Kafka default |
| 007 | Deterministic detection + versioned application context/incident correlation; no LLM per raw event |
| 008 | Hybrid bounded agent, AI SDK, local inference/embeddings replaces paid OpenAI; synthetic-only Gemini optional; benchmark |
| 009 | Human approval for consequential response, independent policy and restricted executor; demo session revoke only |
| 010 | Premium light/dark hybrid responsive UI; actual accessible contrast and browser proof |
| 011 | Zero Trust + defence in depth, scoped secrets, local key management; managed KMS customer gate not bypassed |
| 012 | Private local filesystem/storage adapter replaces mandatory R2; optional free cloud only with durability/terms verified |
| 013 | Local email Mailpit, external free sender conditional; no fake delivery |
| 014 | REST/OpenAPI/SSE + typed contracts; durable replay and permission checks |
| 015 | Docker portability, free CI/local fallback, no paid hosting or forced keep-alive |
| 016 | Targeted regression, full milestone/release gates; evidence revision-bound; no repeated unchanged manual checks |
| 017 | Local RPO24h target, aspirational customer15min; customer availability and security review gated |
| 018 | Antigravity Gemini/Claude root AGENTS, one active milestone branch, checkpoints; no paid agent usage |

## Coverage map: Vibe Coding Playbook (42 pages)
| Playbook pages | Authoritative docs / delivery |
|---|---|
| 3–6 discovery, master prompt, PRD | PRD, MASTER_BUILD_PROMPT, AGENTS |
| 7 journeys | UX_FLOWS |
| 8–9 architecture, decisions, capacity | ARCHITECTURE, HOSTING_AND_BUDGET, this file |
| 10 milestones | IMPLEMENTATION_PLAN, TASKS |
| 11–14 workspace, instructions, access, conventions | CODE_STYLE, AGENTS, README, HOSTING_AND_BUDGET, BLOCKERS |
| 15–16 design/frontend real data | DESIGN_SYSTEM, UX_FLOWS, TESTING_AND_EVALUATION |
| 17–18 data/migrations/files | DATABASE, SECURITY, OPERATIONS |
| 19–20 identity/permissions | AUTHENTICATION, PERMISSIONS, DATABASE |
| 21 APIs | API (executable OpenAPI generated per slice) |
| 22 jobs/integrations | INTEGRATIONS_AND_JOBS, AI_ENGINEERING, DETECTION_ENGINE |
| 23 billing/webhooks | PRD BILL-01–07 usage/entitlements, API/INTEGRATIONS; payment processing explicitly excluded by zero budget |
| 24–26 test/debug/review | TESTING_AND_EVALUATION, AGENTS, CODE_STYLE |
| 27–29 Git/CI/deploy/hosting | CODE_STYLE, HOSTING_AND_BUDGET, OPERATIONS |
| 30–31 security/governance | SECURITY, PERMISSIONS, DATABASE, AI_ENGINEERING |
| 32 quotas/spend | HOSTING_AND_BUDGET, SECURITY, PRD |
| 33 caching/CDN | OPERATIONS |
| 34 launch/handoff | IMPLEMENTATION_PLAN, OPERATIONS, CHECKPOINT |
| 35–38 logs/monitoring/recovery/scaling | OPERATIONS, ARCHITECTURE, TESTING_AND_EVALUATION |
| 39 extensions | PRD, UX, SECURITY, INTEGRATIONS; native apps/localisation/paid billing/enterprise deferred |
| 40–42 worked example and source maps | vertical slice approach in IMPLEMENTATION_PLAN; mapped above |

## Stage 5 requirement traceability by group
PRD retains all 20 module ID ranges and priorities. Implementation mapping: WEB M6/M8; AUTH/ORG M1; APP/EVT M2/M3; CTX/DET/INC M3; AI/COP/THR M4; POL/RES M5; DASH/NOT/REP M6; AUD M1 onward/M6; BILL/ADM M7; OPS M0 onward/M7/M8. Each active task adds exact IDs and contract/test/evidence path in TASKS/checkpoint or milestone evidence. Individual DDL and OpenAPI fields, detailed per-feature cases, exact model, hardware capacity, email/OAuth access and final customer obligations remain open; generate executable artifacts during relevant slice. No claim of complete implementation or individual feature verification. All P0 scope remains required except explicit external profile restrictions in PRD and budget; do not quietly mark blocked P0 as done.
