# Milestone backlog
Status values: TODO, IN_PROGRESS, IMPLEMENTED, VERIFIED, BLOCKED, DEFERRED. VERIFIED needs linked evidence for the applicable profile.

| ID | Task | Status |
|---|---|---|
| M0-01 | Inspect workspace and free tool availability | VERIFIED |
| M0-02 | Scaffold monorepo, local services, CI baseline | VERIFIED (local; CI workflow unrun) |
| M1 | Identity, tenant onboarding, RBAC and audit foundation | VERIFIED (local API/DB + web build; B08 browser smoke & B09 OAuth deferred) |
| M2 | Application registration, scoped credential, SDK and durable event acceptance | VERIFIED (local API/DB/SDK/worker + web build) |
| M3 | Telemetry, context, deterministic detection and incidents | VERIFIED (local API/DB/worker + web build) |
| M4 | Local AI provider, RAG, investigator and copilot | VERIFIED (deterministic CI adapter; live Ollama pending B02) |
| M5 | Independent policy, approval and isolated response | VERIFIED (local API/DB/response-worker/demo-app) |
| M6 | Remaining UI, notifications, reports, docs and governance | VERIFIED (local API/DB + web build) |
| M7 | Usage, operator controls, resilience and full regression | VERIFIED (local org usage/retention/export/SSE + full regression; platform operator UI/routes pending M8) |
| M8 | Local release and optional free hosted demo | IN_PROGRESS (local R1 gates, encrypted backup/restore drill, browser E2E, provenance/default-deny/AI grounding & design system VERIFIED; live Ollama models not present in ~/.local/bin/ollama & hosted demo not provisioned) |
| M9 | Customer validation and commercial release gates | BLOCKED |

Expand only the active milestone into small tasks with requirement IDs, affected files and checks. See docs/IMPLEMENTATION_PLAN.md. Do not count tests or commits as features.
