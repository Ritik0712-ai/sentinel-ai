# Sentinel AI 3.0 — Windows Native Local-First Installer (PowerShell)
# NOTE: Documented Windows installation procedure; requires independent verification on a Windows 11 host.
# Loopback-only by default (127.0.0.1); zero cloud accounts or paid APIs required.
$ErrorActionPreference = "Stop"

Write-Host "=== Sentinel AI 3.0 — Local-First Windows Installer ===" -ForegroundColor Cyan

foreach ($cmd in @("node", "pnpm", "docker", "python")) {
  if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) {
    Write-Error "Missing required tool: $cmd. Install Node.js >=22, pnpm >=9, Docker Desktop, and Python >=3.10."
    exit 1
  }
}

if (-not (Test-Path ".env")) {
  $bytes = New-Object byte[] 32
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  $secret = ($bytes | ForEach-Object { $_.ToString("x2") }) -join ""
  @"
APP_ENV=development
API_HOST=127.0.0.1
API_PORT=4000
PUBLIC_BASE_URL=http://127.0.0.1:3000
TRUSTED_PROXY=false
DATABASE_URL=postgres://sentinel:sentinel_dev_only@127.0.0.1:54329/sentinel
APP_DATABASE_URL=postgres://sentinel_app:sentinel_app_dev_only@127.0.0.1:54329/sentinel
RESPONSE_DATABASE_URL=postgres://sentinel_response:sentinel_response_dev_only@127.0.0.1:54329/sentinel
AUTH_SECRET=$secret
REGISTRATION_MODE=open
RESPONSE_EXECUTION_ENABLED=false
PRODUCTION_MONITORING_ENABLED=true
EMBEDDED_WORKER_ENABLED=true
AI_PROVIDER=ollama
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_MODEL=qwen2.5:1.5b
OLLAMA_EMBED_MODEL=all-minilm
MAIL_PROVIDER=mailpit
SMTP_HOST=127.0.0.1
SMTP_PORT=1025
SMTP_SECURE=false
MAIL_FROM=Sentinel AI Local <no-reply@sentinel.local>
"@ | Set-Content -Path ".env" -Encoding UTF8
  Write-Host "Created loopback-only .env."
} else {
  Write-Host "Preserving existing .env (idempotent)."
}

pnpm install --frozen-lockfile
pnpm build
docker compose up -d
Start-Sleep -Seconds 5
node --env-file=.env packages/database/dist/migrate.js

if (Test-Path "agents\sentinel-agent") {
  if (-not (Test-Path "agents\sentinel-agent\.venv")) {
    python -m venv agents\sentinel-agent\.venv
  }
  & agents\sentinel-agent\.venv\Scripts\pip.exe install --quiet -r agents\sentinel-agent\requirements.txt
}

Write-Host "Installation complete. Start API with 'node --env-file=.env apps/api/dist/server.js' and Web with 'pnpm --filter @sentinel/web exec next start -H 127.0.0.1 -p 3000'." -ForegroundColor Green
