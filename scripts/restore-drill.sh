#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BACKUP_FILE="${1:-$(ls -t "$ROOT/_backups"/sentinel_*.sql 2>/dev/null | head -1)}"
if [ -z "${BACKUP_FILE:-}" ] || [ ! -f "$BACKUP_FILE" ]; then
  echo "No backup file found" >&2; exit 1
fi
shasum -a 256 -c "$BACKUP_FILE.sha256"
DRILL_DB="sentinel_restore_drill"
dc() { docker compose -f "$ROOT/docker-compose.yml" exec -T postgres "$@"; }
dc psql -U sentinel -d postgres -c "DROP DATABASE IF EXISTS $DRILL_DB;" >/dev/null
dc psql -U sentinel -d postgres -c "CREATE DATABASE $DRILL_DB;" >/dev/null
dc psql -U sentinel -d "$DRILL_DB" -c "CREATE EXTENSION IF NOT EXISTS vector; CREATE EXTENSION IF NOT EXISTS pgcrypto;" >/dev/null
dc psql -U sentinel -d "$DRILL_DB" < "$BACKUP_FILE" >/dev/null
ORGS=$(dc psql -U sentinel -d "$DRILL_DB" -tAc "SELECT count(*) FROM core.organisations;")
RLS=$(dc psql -U sentinel -d "$DRILL_DB" -tAc "SELECT count(*) FROM pg_tables WHERE schemaname IN ('core','telemetry','incidents','intelligence','governance','operations') AND rowsecurity=true;")
dc psql -U sentinel -d postgres -c "DROP DATABASE $DRILL_DB;" >/dev/null
echo "Restore drill OK: organisations=$ORGS rls_tables=$RLS"
