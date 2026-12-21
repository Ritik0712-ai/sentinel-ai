# Sentinel AI 3.0 — Local Troubleshooting

### 1. Docker / PostgreSQL is not running
- Start Docker Desktop (macOS) or `sudo systemctl start docker` (Linux), then run `docker compose up -d postgres`.
- Verify health: `./scripts/sentinel-local.sh status`.

### 2. Endpoint agent shows `blind_spots` on macOS
- This is expected when running non-root (least-privilege default). Non-root `lsof`/`ps` only inspect processes owned by your user and periodic snapshots cannot observe ultra-short-lived processes. Do **not** run the entire agent as `root` unnecessarily.

### 3. `403 mfa_required` when enrolling a device or minting a device key
- Privileged roles (`owner`, `admin`, `security_manager`) require TOTP MFA before managing devices or credentials. Enrol TOTP under **Account Security** (`/account/security`) first.

### 4. AI Security Analyst says Ollama is unavailable
- Deterministic endpoint detection (`EP-01`–`EP-06`) continues working normally without Ollama.
- To restore local AI inference, run `ollama serve` and ensure `qwen2.5:1.5b` and `all-minilm` are pulled (`ollama list`).

### 5. OSV Package Check reports `offline_or_stale`
- Your machine is offline or `api.osv.dev` is unreachable. Sentinel AI intentionally refuses to report "0 vulnerabilities" when advisory feeds cannot be refreshed. Retry once internet access is available.

### 6. Agent refuses an `http://` API URL
- By design, plain `http://` is permitted **only** for loopback (`127.0.0.1` / `localhost`). Remote servers must use `https://`.
