# 13 | Hosting, environments and hard zero-spend policy

## Binding constraint
₹0 additional expenditure for application development, runtime, operation and maintenance. Existing computer, disk, electricity/internet and existing coding allowance are assumed available; literal zero economic cost is not possible. No paid resources, payment method, trials that convert to paid, overages, paid API fallback, purchases, or artificial keep-alive traffic to evade provider policies. Check current terms, commercial eligibility, region, quota, card requirement and whether service stops instead of billing before connecting. If uncertain, leave integration disabled. Owner alone may change this constraint explicitly.

| Layer | Full local baseline | Optional free demo |
|---|---|---|
| Web/API | Next + Fastify in local containers/native dev | One free Render web service with reverse proxy if verified feasible; no paid persistent worker |
| Workers | pg-boss separate processes/containers; response separate | Bounded demo job processing while service active, only if tested and allowed; no real response credentials |
| Database | PostgreSQL + pgvector local persistent volume | Neon Free isolated synthetic project, verify actual plan |
| AI | Local Ollama native host; offline model | Gemini free API synthetic-only if account terms verified; otherwise disable AI or show explicitly labelled prerecorded reports |
| Embeddings | Local Ollama model / local library | Approved synthetic embedding free quota or precomputed synthetic corpus |
| Storage | Private scoped filesystem adapter outside public root; persistent volume | PostgreSQL bounded small report data or eligible R2 free-only account; no ephemeral filesystem as durable storage |
| Email | Mailpit for verified local email flow | Free Resend or other verified sender if possible; otherwise restricted demo accounts, no false email success |
| Key service | Local protected key file / OS secret store + envelope encryption | No real recoverable customer response secrets; synthetic-only keys |
| TLS/domain | Loopback dev, trusted TLS for LAN/private release | Provider HTTPS subdomain; no domain purchase |
| CI | Local scripts and disposable PostgreSQL | GitHub Actions free allowance only; local equivalent if unavailable |
| Observability | Pino, OTel and internal metrics | Built-in logs and bounded metrics; no paid services |

Free cloud is conditional, not a guaranteed continuous security platform. Render free web sleeps after idle; Neon polling can keep DB active and consume allowance; Gemini free tier may use submitted content to improve products. No real customer telemetry to free hosted inference. The developer's Antigravity model is not a deployable model API. Local AI runs on existing hardware and must be measured. Do not expose Ollama to public traffic.

## Initial operating caps (proposed, configurable down)
Local development: 2 synthetic tenants, 4 apps, 10k seeded events, 16 KiB/event, 100 events/batch, 1 MiB total. Hosted demo: 5 approved accounts, 2 apps/account, 5k events/org/month, 7-day raw telemetry retention, 10 investigations/org/day and <=20 total/day if free quota supports it; storage threshold 50% warning, 75% reject new optional work, 90% reject ingestion before commit. Set stricter limits based on actual free plan. Hard daily/monthly token/request cap and global concurrency 1 for hosted AI. No background polling when demonstration is dormant unless supported and within budget. No accepted-event deletion merely to conceal exhaustion. Show degraded coverage and retry guidance.

Sizing: 5k events × 5 orgs × 2 KiB ≈51 MB raw/month before retention/indexes; at 2.5× overhead ≈128 MB, excludes auth/audit/jobs/backup. At 10× and 100×, ≈1.28 GB and 12.8 GB, likely beyond free demo; refuse scaling beyond quota, move to local capacity or record blocker. 100 CU-hours at assumed 0.25 CU is 400 active hours (not 730); actual usage varies. No projected paid amount may be provisioned.

## Environments and config
Local/test use isolated synthetic DB/storage/mail/AI adapter. Staging isolated from any demo release. Hosted demo separate project/secrets. Customer production disabled pending B05. Required variables: APP_ENV, WEB_ORIGIN, API_ORIGIN, DATABASE_URL_API, DATABASE_URL_IDENTITY, DATABASE_URL_INGEST, DATABASE_URL_WORKER, DATABASE_URL_RESPONSE, DATABASE_URL_MIGRATION (migration job only), AUTH_SECRET, MAIL_MODE, MAIL_FROM, SMTP_URL or approved free provider key, STORAGE_MODE, STORAGE_ROOT, optional S3 endpoint/bucket/credentials, AI_PROVIDER, AI_BASE_URL, AI_MODEL, EMBEDDING_MODEL, AI_DAILY_CAP, AI_TOKEN_CAP, RESPONSE_ENABLED, KEY_FILE, LOG_LEVEL. Actual names documented in .env.example; startup validates by consumer, redacts values. Never place secrets in NEXT_PUBLIC variables. No paid provider key in baseline.

Deployment: build pinned artifact; local staging migration replay; verify health/core workflow; authorise target and billing status; deploy known revision; smoke test URL, data persistence, cold start, and quota/degradation. Roll back compatible container only; use roll-forward for incompatible migrations. Separate response worker disabled on hosted demo unless explicitly verified safe for synthetic targets. Record actual URL/revision and blocked capabilities. No keep-alive pings to defeat free plan sleep.

## Source checks (6 Dec 2026; recheck before provisioning)
- https://render.com/docs/free ; https://render.com/docs/background-workers
- https://github.com/neondatabase/website/blob/main/content/faqs/free-plan-limits-and-quotas.md
- https://ai.google.dev/gemini-api/docs/pricing
- https://github.com/ollama/ollama/blob/main/docs/macos.mdx
- https://antigravity.google/docs/rules/
These public references support the candidate design, not account-specific access or free availability forever.
