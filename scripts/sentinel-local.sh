#!/usr/bin/env bash
# Sentinel AI 3.0 — Local Lifecycle Manager (start | stop | status | upgrade | backup | uninstall)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PID_DIR="$ROOT/.local-pids"
mkdir -p "$PID_DIR"
CMD="${1:-status}"

start_services() {
  cd "$ROOT"
  docker compose up -d
  for i in $(seq 1 20); do
    docker compose exec -T postgres pg_isready -U sentinel >/dev/null 2>&1 && break
    sleep 1
  done
  node --env-file=.env packages/database/dist/migrate.js

  if [[ ! -f "$PID_DIR/api.pid" ]] || ! kill -0 "$(cat "$PID_DIR/api.pid")" 2>/dev/null; then
    node --env-file=.env apps/api/dist/server.js > "$PID_DIR/api.log" 2>&1 &
    echo $! > "$PID_DIR/api.pid"
  fi
  if [[ ! -f "$PID_DIR/web.pid" ]] || ! kill -0 "$(cat "$PID_DIR/web.pid")" 2>/dev/null; then
    pnpm --filter @sentinel/web exec next start -H 127.0.0.1 -p 3000 > "$PID_DIR/web.log" 2>&1 &
    echo $! > "$PID_DIR/web.pid"
  fi
  echo "Sentinel AI local services started (loopback-only: http://127.0.0.1:3000, API: http://127.0.0.1:4000)."
}

stop_services() {
  for name in api web; do
    if [[ -f "$PID_DIR/$name.pid" ]]; then
      pid="$(cat "$PID_DIR/$name.pid")"
      kill "$pid" 2>/dev/null || true
      rm -f "$PID_DIR/$name.pid"
    fi
  done
  echo "Stopped Sentinel AI local Node services (PostgreSQL data preserved in Docker volume)."
}

status_services() {
  for name in api web; do
    if [[ -f "$PID_DIR/$name.pid" ]] && kill -0 "$(cat "$PID_DIR/$name.pid")" 2>/dev/null; then
      echo "  $name: running (PID $(cat "$PID_DIR/$name.pid"))"
    else
      echo "  $name: stopped"
    fi
  done
  curl -fsS http://127.0.0.1:4000/readyz 2>/dev/null && echo "" || echo "  api /readyz: unreachable"
  curl -fsS http://127.0.0.1:11434/api/tags >/dev/null 2>&1 && echo "  ollama: running" || echo "  ollama: stopped (deterministic detection still works)"
}

case "$CMD" in
  start) start_services ;;
  stop) stop_services ;;
  restart) stop_services; start_services ;;
  status) status_services ;;
  upgrade)
    cd "$ROOT"
    pnpm install --frozen-lockfile
    pnpm build
    node --env-file=.env packages/database/dist/migrate.js
    echo "Upgrade complete. Run './scripts/sentinel-local.sh restart' to reload services."
    ;;
  backup)
    cd "$ROOT"
    ./scripts/backup.sh
    ;;
  uninstall)
    stop_services
    echo "Services stopped. Local PostgreSQL volume and .env were preserved for safety."
    echo "To permanently remove Docker containers & volumes, run manually: docker compose down -v"
    ;;
  *)
    echo "Usage: $0 {start|stop|restart|status|upgrade|backup|uninstall}"
    exit 1
    ;;
esac
