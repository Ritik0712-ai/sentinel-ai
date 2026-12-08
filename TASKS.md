# Milestone backlog
Status values: TODO, IN_PROGRESS, IMPLEMENTED, VERIFIED, BLOCKED, DEFERRED. VERIFIED needs linked evidence for the applicable profile.

| ID | Task | Status |
|---|---|---|
| M0-01 | Inspect workspace and free tool availability | VERIFIED |
| M0-02 | Scaffold monorepo, local services, CI baseline | VERIFIED (local; CI workflow unrun) |
| M1 | Identity, tenant onboarding, RBAC and audit foundation | VERIFIED (local API/DB + web build; B08 browser smoke & B09 OAuth deferred) |
| M2 | Application registration, scoped credential, SDK and durable event acceptance | VERIFIED (local API/DB/SDK/worker + web build) |
| M3 | Telemetry, context, deterministic detection and incidents | VERIFIED (local API/DB/worker + web build) |
| M4 | Local AI provider, RAG, investigator and copilot | VERIFIED (live Ollama qwen2.5:1.5b + all-minilm + deterministic CI adapter) |
| M5 | Independent policy, approval and isolated response | VERIFIED (local API/DB/response-worker/demo-app) |
| M6 | Remaining UI, notifications, reports, docs and governance | VERIFIED (local API/DB + web build) |
| M7 | Usage, operator controls, resilience and full regression | VERIFIED (local org usage/retention/export/SSE + full regression) |
| M8 | Local release and zero-cost hosted beta | VERIFIED (`100% ₹0` spend: Local R1 Flagship + Live Hosted Cloud Beta at `https://sentinel-ai-beta-wheat.vercel.app` -> `https://sentinel-ai-api-13do.onrender.com` + Neon PG17 + Cloudflare Workers AI + Gmail REST API + Voxora `development` integration & scoped credential verified; production Voxora untouched) |
| M9 | Customer validation and commercial release gates | BLOCKED (B05, B06) |

Expand only the active milestone into small tasks with requirement IDs, affected files and checks. See docs/IMPLEMENTATION_PLAN.md. Do not count tests or commits as features.
