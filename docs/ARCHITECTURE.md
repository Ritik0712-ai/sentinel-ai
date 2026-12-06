# 04 | System architecture (HLD / LLD)

Modular monolith, three main runtimes plus restricted response worker. TypeScript strict, supported patched Node LTS (verify at M0), pnpm workspaces/Turborepo, Next App Router, Fastify, Drizzle/pg, PostgreSQL/pgvector, Better Auth, pg-boss, AI SDK Core, local Ollama. See HOSTING_AND_BUDGET for provider eligibility and adapters. No Redis/Kafka/K8s or extra languages without evidence and owner decision. Docker Compose local; use native Ollama on Apple Silicon where available, free container runtime such as Colima or equivalent. Verify model licence and resource fit.

```mermaid
flowchart TD
 B[Browser] --> W[Next Web / same-origin proxy]
 C[Authorised customer SDK] --> A[Fastify API / machine ingress]
 W --> A
 A --> D[(PostgreSQL / RLS / pg-boss)]
 D --> J[General worker]
 J --> D
 J --> L[Local LLM / embeddings]
 J --> F[Private storage and mail adapter]
 D --> R[Restricted response executor]
 R --> T[Authorised demo app]
 R --> D
```
Browser cookie is host-scoped; machine bearer key maps to source/environment; no trust based on internal network. Web has no DB secret; API checks identity/resource, sets transaction-local tenant, writes. Queue contains IDs, never credentials. Jobs claim durable obligations; each uses restricted DB role and revalidates scope. AI receives sanitised scoped evidence, never response secrets. Response executor is separately deployed/credentialed even locally. Local inference listener and DB not publicly reachable. Public demo uses synthetic-only data and conditional topology from budget doc.

## Module boundaries
`apps/web`, `apps/api`, `apps/worker`, `apps/response-worker`, `apps/demo-app`; `packages/contracts`, `database`, `auth`, `security`, `ai`, `sdk`, `ui`, `observability`, `config` created as needed. Domains: identity, organisations, applications, integrations, telemetry/context, detections, incidents, investigations/knowledge, policy/response, notifications/reporting, usage/governance/platform. Transport -> application service -> domain/repository; dependency on typed ports for external effects. Do not import another module's private repository; use explicit domain interface. No business rule duplicated in React or jobs. Share schemas without server secrets. Workers reuse domain services. No frontend direct DB.

## Request and consistency
Browser -> same-origin API -> schema validation -> session/membership -> action/resource policy -> short transaction with RLS -> response. SDK -> key check -> schema/redaction -> quota + dedup + event and enqueue in one transaction -> 202; worker normalises/enriches -> rules -> match/alert/incident -> job -> investigation -> report -> human proposal approval -> independent response verification. State transitions compare version/lease/fencing token; changes and audit commit atomically. No transaction spans LLM or external HTTP. Use durable outbox if transactional enqueue adapter cannot be proven. Queue delivery at least once; domain effects idempotent. Never blindly retry external unknown result.

SSE durable `domain_changes` feed, authenticated cursor replay with small scoped change notifications; no sensitive full payload; refresh TanStack Query; polling fallback and replay expiration refresh. PostgreSQL notification only wake-up, not durable event. Ingest/auth/approval/quota strongly consistent, analytics/detection eventually consistent with freshness shown, external response reconciled. Authorisation rechecked per use and at job execution; versioned evidence and context snapshot per run. Restricted jobs, separate queue concurrency, fair per-tenant scheduling.

## Reliability and scaling
Frontend outage does not stop separately deployed ingestion. Database unavailable -> 503, no false ack. Queue unavailable -> reject acceptance if no durable handoff. AI unavailable -> deterministic monitoring continues, explicit incomplete/failed status. Email/storage outage -> defer and surface. API/worker graceful shutdown stops intake/claims, bounded drain, releases leases and records unresolved effects. Local Docker volumes persistent, backups independent. Scale by measured API CPU, queue age, DB connections/storage, AI concurrency. Add workers or indexes first; partition telemetry when needed; consider ClickHouse/OpenSearch or dedicated broker only after benchmarks. Never scale free resources into charges. No always-on SLO asserted. See OPERATIONS.

## High-risk assumptions to verify M0–M2
1. Better Auth adapter supports required flows and scoped identity roles; don't duplicate authoritative membership.
2. pg-boss and Drizzle same-transaction enqueue, connection mode and privileges; direct connection for session-dependent features, pooled transaction-local RLS. Fallback transactional outbox with test if necessary.
3. Local model structured output/tool support and available RAM/disk; bounded sequential calls if tool support weak, no fabricated output.
