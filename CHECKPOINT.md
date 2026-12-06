# Checkpoint
- Status: M0 foundation VERIFIED locally. Next: M1 (identity, tenant, RBAC, audit).
- Env (M0-01): macOS arm, 8 GB RAM, Node 22.23.3, pnpm 12.25.1 (via corepack), Docker 29.6.2 running, git OK, gh token invalid, no Ollama.
- Layout: pnpm workspace; apps/api (Fastify health/readyz), apps/web (Next 15 shell), packages/config (zod env), packages/database (SQL migrations runner, pg); docker-compose (pgvector/pg17 on 127.0.0.1:54329, Mailpit); .github/workflows/ci.yml.
- Verification run: `pnpm build` ok; `pnpm typecheck` ok; `pnpm test` config 2/2, api 2/2; `docker compose up -d --wait` healthy; `pnpm db:migrate` applied 0001 (vector, pgcrypto present); API `/readyz` -> 200 {db:true} (use node fetch/localhost; curl to 127.0.0.1 is intercepted by sandbox).
- Not verified: CI on GitHub, web UI in browser, local model inference, anything M1+.
- Notes: pnpm needs `allowBuilds` (esbuild) in pnpm-workspace.yaml. Each package sets own tsconfig outDir. .env is gitignored (dev-only creds in .env.example).
- Next: M1 — choose Better Auth + Drizzle adapter, tenant/membership/audit migrations with RLS and restricted DB roles; read docs/AUTHENTICATION.md, PERMISSIONS.md, DATABASE.md first.
