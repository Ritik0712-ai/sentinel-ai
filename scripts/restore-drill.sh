#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
: "${BACKUP_PASSPHRASE:?BACKUP_PASSPHRASE must be set to decrypt backup}"
BACKUP_FILE="${1:-$(ls -t "$ROOT/_backups"/sentinel_*.sql.enc 2>/dev/null | head -1)}"
if [ -z "${BACKUP_FILE:-}" ] || [ ! -f "$BACKUP_FILE" ]; then
  echo "No encrypted backup file found" >&2; exit 1
fi
shasum -a 256 -c "$BACKUP_FILE.sha256"

TMP_DIR="$(mktemp -d)"
chmod 700 "$TMP_DIR"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

# Verify AES-256-GCM authentication tag BEFORE piping a single byte into PostgreSQL
PLAINTEXT_SQL="$TMP_DIR/restore.sql"
node "$ROOT/scripts/backup-crypto.mjs" decrypt "$BACKUP_FILE" "$PLAINTEXT_SQL"

DRILL_DB="sentinel_restore_drill"
dc() { docker compose -f "$ROOT/docker-compose.yml" exec -T postgres "$@"; }

dc psql -X -v ON_ERROR_STOP=1 -U sentinel -d postgres -c "DROP DATABASE IF EXISTS $DRILL_DB;" >/dev/null
dc psql -X -v ON_ERROR_STOP=1 -U sentinel -d postgres -c "CREATE DATABASE $DRILL_DB;" >/dev/null
dc psql -X -v ON_ERROR_STOP=1 -U sentinel -d "$DRILL_DB" -c "CREATE EXTENSION IF NOT EXISTS vector; CREATE EXTENSION IF NOT EXISTS pgcrypto;" >/dev/null
dc psql -X -v ON_ERROR_STOP=1 -U sentinel -d "$DRILL_DB" < "$PLAINTEXT_SQL" >/dev/null
rm -f "$PLAINTEXT_SQL"

# Post-restore safety: invalidate in-flight proposals so restored DB never replays external actions
dc psql -X -v ON_ERROR_STOP=1 -U sentinel -d "$DRILL_DB" -c "UPDATE governance.response_proposals SET status='cancelled', updated_at=now() WHERE status IN ('queued','executing');" >/dev/null

# Verify RLS and restricted role boundaries on restored DB
ZERO_ROWS=$(dc psql -X -v ON_ERROR_STOP=1 -U sentinel_app -d "$DRILL_DB" -tAc "SELECT count(*) FROM core.organisations;")
[ "$ZERO_ROWS" -eq 0 ] || { echo "FAIL: sentinel_app bypassed RLS ($ZERO_ROWS rows)" >&2; exit 1; }

if dc psql -X -v ON_ERROR_STOP=1 -U sentinel_response -d "$DRILL_DB" -c "INSERT INTO core.organisations (name,slug,created_by) VALUES ('x','x-x','x');" >/dev/null 2>&1; then
  echo "FAIL: sentinel_response allowed write to core.organisations" >&2; exit 1
fi

ORGS=$(dc psql -X -v ON_ERROR_STOP=1 -U sentinel -d "$DRILL_DB" -tAc "SELECT count(*) FROM core.organisations;")
RLS=$(dc psql -X -v ON_ERROR_STOP=1 -U sentinel -d "$DRILL_DB" -tAc "SELECT count(*) FROM pg_tables WHERE schemaname IN ('core','telemetry','incidents','intelligence','governance','operations','security','endpoint') AND rowsecurity=true;")
dc psql -X -v ON_ERROR_STOP=1 -U sentinel -d postgres -c "DROP DATABASE $DRILL_DB;" >/dev/null
echo "Encrypted restore drill OK: format=AES-256-GCM organisations=$ORGS rls_tables=$RLS sentinel_app_no_ctx=$ZERO_ROWS sentinel_response_denied=true"
