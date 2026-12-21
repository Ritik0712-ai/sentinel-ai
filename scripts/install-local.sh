#!/usr/bin/env bash
# Sentinel AI 3.0 — Local-First Self-Hosted Installer (macOS & Ubuntu Linux)
# Idempotent: preserves existing .env, secrets, and PostgreSQL data.
# Loopback-only by default (127.0.0.1); requires zero cloud accounts, paid APIs, or external email.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== Sentinel AI 3.0 — Local-First Installer ==="
OS="$(uname -s)"
ARCH="$(uname -m)"
echo "Host: ${OS} (${ARCH})"

# 1. Preflight dependency checks
missing=()
command -v node >/dev/null 2>&1 || missing+=("node (>=22)")
command -v pnpm >/dev/null 2>&1 || missing+=("pnpm (>=9)")
command -v docker >/dev/null 2>&1 || missing+=("docker (with compose)")
command -v python3 >/dev/null 2>&1 || missing+=("python3 (>=3.10 for native endpoint agent)")

if [[ ${#missing[@]} -gt 0 ]]; then
  echo "ERROR: Missing required local dependencies: ${missing[*]}"
  echo "Install them using your OS package manager (Homebrew on macOS, apt on Ubuntu) and re-run ./scripts/install-local.sh."
  exit 1
fi

NODE_MAJOR="$(node -v | sed 's/^v//' | cut -d. -f1)"
if [[ "$NODE_MAJOR" -lt 22 ]]; then
  echo "ERROR: Node.js >= 22 is required (found $(node -v))."
  exit 1
fi
echo "Preflight OK: node $(node -v), pnpm $(pnpm -v), python3 $(python3 --version | awk '{print $2}')"

# 2. Idempotent local .env generation (loopback-only, offline-safe, zero external email/OAuth)
if [[ ! -f .env ]]; then
  AUTH_SECRET_GEN="$(openssl rand -hex 32)"
  cat > .env <<EOF
# Sentinel AI 3.0 — Local-First Configuration (auto-generated, loopback-only)
APP_ENV=development
API_HOST=127.0.0.1
API_PORT=4000
PUBLIC_BASE_URL=http://127.0.0.1:3000
TRUSTED_PROXY=false

# Local PostgreSQL 17 + pgvector (bound to 127.0.0.1:54329)
DATABASE_URL=postgres://sentinel:sentinel_dev_only@127.0.0.1:54329/sentinel
APP_DATABASE_URL=postgres://sentinel_app:sentinel_app_dev_only@127.0.0.1:54329/sentinel
RESPONSE_DATABASE_URL=postgres://sentinel_response:sentinel_response_dev_only@127.0.0.1:54329/sentinel

AUTH_SECRET=${AUTH_SECRET_GEN}
REGISTRATION_MODE=open
RESPONSE_EXECUTION_ENABLED=false
PRODUCTION_MONITORING_ENABLED=true
EMBEDDED_WORKER_ENABLED=true

# Local AI (Ollama — optional; deterministic detection works offline without Ollama)
AI_PROVIDER=ollama
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_MODEL=qwen2.5:1.5b
OLLAMA_EMBED_MODEL=all-minilm

# Local offline email sink (Mailpit — zero external email or OAuth required)
MAIL_PROVIDER=mailpit
SMTP_HOST=127.0.0.1
SMTP_PORT=1025
SMTP_SECURE=true
MAIL_FROM="Sentinel AI Local <no-reply@sentinel.local>"
EOF
  chmod 600 .env
  echo "Created loopback-only .env (mode 0600)."
else
  echo "Preserving existing .env (idempotent)."
fi

# Safety guard: ensure migrations target ONLY loopback local database
DB_URL_LINE="$(grep -E '^DATABASE_URL=' .env | head -n 1 || true)"
if [[ "$DB_URL_LINE" != *"127.0.0.1"* && "$DB_URL_LINE" != *"localhost"* ]]; then
  echo "ERROR: Refusing to run local installer migrations against a non-loopback DATABASE_URL."
  exit 1
fi

if [[ "${SENTINEL_INSTALL_ENV_ONLY:-0}" == "1" ]]; then
  echo "Preflight and loopback .env verification complete (SENTINEL_INSTALL_ENV_ONLY=1)."
  exit 0
fi

# 3. Install Node dependencies & build monorepo
echo "Installing Node workspace dependencies..."
pnpm install --frozen-lockfile
echo "Building Sentinel AI packages & web app..."
pnpm build

# 4. Start local PostgreSQL + pgvector + Mailpit via Docker Compose
if docker info >/dev/null 2>&1; then
  echo "Starting local PostgreSQL 17 (pgvector) and Mailpit..."
  docker compose up -d
  for i in $(seq 1 30); do
    if docker compose exec -T postgres pg_isready -U sentinel >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  echo "Applying database migrations to local PostgreSQL..."
  node --env-file=.env packages/database/dist/migrate.js
else
  echo "WARNING: Docker daemon is not running. Start Docker Desktop/daemon, then run:"
  echo "  docker compose up -d && node --env-file=.env packages/database/dist/migrate.js"
fi

# 5. Setup native Python endpoint agent virtualenv (non-root, user-owned)
if [[ -d agents/sentinel-agent ]]; then
  if [[ ! -d agents/sentinel-agent/.venv ]]; then
    echo "Creating isolated Python virtualenv for native endpoint agent..."
    python3 -m venv agents/sentinel-agent/.venv || true
  fi
  if [[ -x agents/sentinel-agent/.venv/bin/pip ]]; then
    agents/sentinel-agent/.venv/bin/pip install --quiet --upgrade pip || true
    agents/sentinel-agent/.venv/bin/pip install --quiet -r agents/sentinel-agent/requirements.txt || echo "NOTE: psutil install skipped (offline mode); native OS collectors will run without psutil."
  fi
fi

# 6. Optional Ollama detection & local model check
if command -v ollama >/dev/null 2>&1; then
  echo "Ollama detected at $(command -v ollama)."
  if [[ "${SENTINEL_PULL_OLLAMA_MODELS:-0}" == "1" ]]; then
    ollama pull qwen2.5:1.5b
    ollama pull all-minilm
  else
    echo "Tip: Run 'ollama pull qwen2.5:1.5b && ollama pull all-minilm' for offline local AI investigations."
  fi
else
  echo "Ollama not installed (optional). Deterministic detection and incidents work 100% offline without Ollama."
fi

echo ""
echo "=== Sentinel AI 3.0 Local Installation Complete ==="
echo "Start services:  ./scripts/sentinel-local.sh start"
echo "Check status:    ./scripts/sentinel-local.sh status"
echo "Dashboard URL:   http://127.0.0.1:3000"
echo "Mailpit Inbox:   http://127.0.0.1:8025 (for local verification links)"
echo "Enroll agent:    python3 agents/sentinel-agent/sentinel_agent.py enroll --help"
