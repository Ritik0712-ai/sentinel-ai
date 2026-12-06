#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BACKUP_DIR="${1:-$ROOT/_backups}"
: "${BACKUP_PASSPHRASE:?BACKUP_PASSPHRASE must be set for encrypted backup}"
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$BACKUP_DIR/sentinel_$TS.sql.enc"
docker compose -f "$ROOT/docker-compose.yml" exec -T postgres pg_dump -U sentinel -d sentinel --no-owner \
  | openssl enc -aes-256-cbc -pbkdf2 -salt -pass env:BACKUP_PASSPHRASE -out "$OUT"
chmod 600 "$OUT"
shasum -a 256 "$OUT" > "$OUT.sha256"
chmod 600 "$OUT.sha256"
echo "Encrypted backup written: $OUT ($(wc -c < "$OUT") bytes)"
