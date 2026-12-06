# Sentinel AI — Local Flagship Release & Zero-Cost Hosting Evaluation

## Local Flagship (R1) Quick Start
1. Prerequisites: Node 22+, pnpm 12+, Docker (Postgres 17 + pgvector, Mailpit), optional local Ollama (`<=3B` model such as `qwen2.5:1.5b` + `all-minilm` for 8 GB RAM hosts).
2. Bootstrap:
   ```bash
   ./scripts/local-up.sh
   ```
3. Run services (loopback-only):
   - API: `pnpm dev:api` (`http://127.0.0.1:4000`)
   - Web: `pnpm dev:web` (`http://localhost:3000`, proxies `/api/*` to API)
   - Worker: `pnpm --filter @sentinel/worker dev`
   - Mailpit inbox: `http://localhost:8025`
4. Backup & Restore Drill:
   - `./scripts/backup.sh` creates a checksummed logical dump under `_backups/`.
   - `./scripts/restore-drill.sh` restores into an isolated `sentinel_restore_drill` database, verifies `core.organisations` and RLS-enabled tables, and drops the drill DB.

## Zero-Cost Hosted Deployment Evaluation (Item 9)
- **Constraint:** ₹0 additional spend; no billing enabled, no expiring credits as dependency.
- **Current status:** No free hosted provider account has been provisioned or verified in this environment.
  - Web (`apps/web`): eligible for static/SSR free tier (e.g. Vercel Hobby / Cloudflare) *only* for synthetic demo; requires `TRUSTED_PROXY=true` only behind a verified reverse proxy (B10).
  - API + Workers (`apps/api`, `apps/worker`, `apps/response-worker`): continuous background workers and private Postgres + pgvector are not guaranteed always-on on zero-spend free tiers (B03); cold-start/degraded coverage must be shown explicitly.
  - Email: public signup/reset requires a verified zero-cost sender domain with SPF/DKIM/DMARC (B04); local Mailpit is used for local verification.
  - Customer-sensitive launch: **BLOCKED** pending B04, B05, B06, B10.
