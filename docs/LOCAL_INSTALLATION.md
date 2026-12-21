# Sentinel AI 3.0 — Local-First Installation Guide

Sentinel AI 3.0 runs 100% locally on your own machine with **₹0 additional spend**, no mandatory cloud accounts, no mandatory external email provider, and no paid AI APIs.

## Quick Start (macOS — Verified on Apple Silicon M2)

```bash
git clone https://github.com/Ritik0712-ai/sentinel-ai.git
cd sentinel-ai
./scripts/install-local.sh
```

What `./scripts/install-local.sh` does (idempotently — never overwrites existing `.env` secrets or databases):
1. Checks Node.js, `pnpm`, Python 3, Docker (or local PostgreSQL 17 + `pgvector`), and optional Ollama.
2. Generates a loopback-only (`127.0.0.1`) `.env` with `0600` permissions, `MAIL_PROVIDER=mailpit`, and `AI_PROVIDER=ollama`.
3. Starts local PostgreSQL 17 (`pgvector`) via `docker compose up -d postgres` and verifies the migration target is strictly loopback (`127.0.0.1`/`localhost`) before applying migrations `0001`–`0031`.
4. Builds all workspace packages (`pnpm install && pnpm build`) and creates an isolated Python `.venv` for the native endpoint agent.
5. Checks optional local Ollama models (`qwen2.5:1.5b` + `all-minilm`) without forcing downloads.

## Day-to-Day Management

```bash
./scripts/sentinel-local.sh start     # Start API (127.0.0.1:4000) & Web UI (127.0.0.1:3000)
./scripts/sentinel-local.sh status    # Check API, Web, PostgreSQL, Ollama & agent status
./scripts/sentinel-local.sh stop      # Graceful shutdown
./scripts/sentinel-local.sh backup    # Encrypted local PostgreSQL backup (scripts/backup.sh)
./scripts/sentinel-local.sh upgrade   # Rebuild & apply pending local migrations
./scripts/sentinel-local.sh uninstall # Stop services (preserves DB unless --purge-data)
```

## Enrolling Your Machine (Native Endpoint Agent)

1. Open `http://127.0.0.1:3000`, sign in (with TOTP MFA for privileged roles), and open **Endpoints & Devices**.
2. Enroll your machine with explicit ownership attestation and mint a one-time `snt_dev_*` credential.
3. Run the native agent on the host (never inside Docker):

```bash
python3 agents/sentinel-agent/sentinel_agent.py enroll \
  --api-url http://127.0.0.1:4000/api/v1/endpoint/ingest \
  --device-id <DEVICE_ID> \
  --token <SNT_DEV_TOKEN>

python3 agents/sentinel-agent/sentinel_agent.py once   # Single collection cycle
python3 agents/sentinel-agent/sentinel_agent.py run    # Continuous polling loop
```

Optional non-root user background service template (`launchd` on macOS, `systemd --user` on Linux):
```bash
python3 agents/sentinel-agent/sentinel_agent.py service-template
```

## Offline Operation vs Internet-Dependent Features

| Capability | Offline? | Notes |
|---|---|---|
| Endpoint telemetry, port/process/FIM/OS config detection | **Yes (100% offline)** | Deterministic rules run without Ollama or internet |
| Local AI Security Analyst (`Ollama` + `qwen2.5:1.5b`) | **Yes (after model pull)** | Gracefully degrades to unavailable state if Ollama stops |
| Local desktop notifications (`osascript` / `notify-send`) | **Yes** | No external email or webhook required |
| OSV / CISA KEV vulnerability feed refresh | Requires internet | Stale/offline feeds explicitly report `offline_or_stale` (never "0 vulnerabilities") |

## Windows (Native PowerShell)

A documented native installer is provided at `scripts/install-local.ps1`. See [PLATFORM_SUPPORT.md](./PLATFORM_SUPPORT.md) — Windows 11 and Ubuntu Linux require independent host verification before being marked production-verified.
