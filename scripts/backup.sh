#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BACKUP_DIR="${1:-$ROOT/_backups}"
mkdir -p "$BACKUP_DIR"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$BACKUP_DIR/sentinel_$TS.sql"
docker compose -f "$ROOT/docker-compose.yml" exec -T postgres pg_dump -U sentinel -d sentinel --no-owner --no-privileges > "$OUT"
shasum -a 256 "$OUT" > "$OUT.sha256"
echo "Backup written: $OUT ($(wc -c < "$OUT") bytes)"
