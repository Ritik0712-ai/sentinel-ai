#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
if [ ! -f .env ]; then cp .env.example .env; echo "Created .env from .env.example (set AUTH_SECRET before non-dev use)"; fi
docker compose up -d --wait
set -a; source .env; set +a
pnpm db:migrate
pnpm build
echo "Local Sentinel AI stack ready."
echo "Run API:             pnpm dev:api"
echo "Run Web:             pnpm dev:web"
echo "Run Worker:          pnpm --filter @sentinel/worker dev"
echo "Backup DB:           ./scripts/backup.sh"
echo "Restore drill:       ./scripts/restore-drill.sh"
