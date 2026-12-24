# Sentinel AI Desktop Companion (Tauri v2 — v3.4.0)

A self-contained, local-first macOS desktop application under `apps/desktop/` that bundles the native Python endpoint agent (`agents/sentinel-agent/`), guides first-run enrollment with zero Terminal commands, isolates Hosted and Local credentials/queues, runs deterministic Security Doctor assessments, and launches the authorized Sentinel web dashboard.

## Security Architecture
- **No `tauri-plugin-shell`**: The webview cannot execute arbitrary OS commands.
- **Allowlisted IPC bridge (`apps/desktop/src-tauri/src/lib.rs`)**: All agent operations route through explicit allowlisted subcommands (`status`, `once`, `start`, `stop`, `restart`, `pause`, `resume`, `summary`, `doctor`, `snapshot`, `uninstall`) plus validated `enroll`/`rotate-token` helpers.
- **No tokens on CLI argv**: Enrollment and token rotation pass `snt_dev_*` strictly via the `SENTINEL_ENROLL_TOKEN` environment variable.
- **Per-mode isolation**: Hosted and Local modes use separate state directories (`~/.sentinel-desktop/state/{hosted,local}`) and separate OS Keychain accounts (`device-ingest-token-hosted` / `device-ingest-token-local`) with automatic Keychain credential recovery on restart.
- **Trusted browser navigation**: `open_full_dashboard` validates origins (`https://*.vercel.app`, saved Hosted dashboard origin, or loopback) before calling macOS `/usr/bin/open` (`xdg-open` on Linux).
- **Strict CSP**: `default-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`.
- **Self-contained agent bundle**: `apps/desktop/scripts/sync-agent-resources.mjs` copies the 10 runtime Python files into `Contents/Resources/sentinel-agent/` at build time; the app runs independently of the repo working directory and injects safe macOS `PATH` entries (`/opt/homebrew/bin`, `~/.local/bin`, etc.).

## Guided Onboarding & 7-Section Interface
1. **5-Step First-Run Onboarding Wizard**: Welcome & runtime preflight → Mode A/B selection & privacy consent → Backend/Dashboard URLs with real `/healthz` test → Browser link to **Endpoints & Devices** + Device ID & `snt_dev_*` token input → Live authenticated telemetry verification & Start Monitoring.
2. **Sidebar Views**: Security Overview, Security Doctor (honest `Unassessed`/`Partial`/`Complete` scoring & coverage), Network Activity (listening ports & active TCP connections), Processes (periodic non-root snapshot), Vulnerabilities (Homebrew inventory & on-demand scanner readiness), Monitoring (Start/Stop/Restart/Pause/Resume/Collect Once/Health/Doctor/Test Notification/Uninstall), and Settings (isolated mode profiles, theme, runtime/B15 status, and collapsed-by-default raw JSON Developer Diagnostics).

## Operating Modes
- **Mode A (Hosted HTTPS Beta):** Connects to `https://sentinel-ai-api-13do.onrender.com` with no local Docker, PostgreSQL, or Ollama required. Note: Render Free sleeps after 15 minutes of inactivity, so the first connection test may take ~1–2 minutes while waking up.
- **Mode B (Local Loopback Default):** Connects strictly to `http://127.0.0.1:4000` / `localhost`. PostgreSQL, Docker, and Ollama are **not bundled** — install them via `./scripts/install-local.sh`.

## Build & Launch (Apple Silicon M2)
```bash
# Launch the packaged unsigned local build (works from any working directory)
open "/Volumes/RitikSSD 1/DeveloperCaches/sentinel-tauri-target/release/bundle/macos/Sentinel AI.app"

# Run automated bridge & Python agent checks
node apps/desktop/scripts/validate-bridge.test.mjs
python3 -m unittest discover -s agents/sentinel-agent -p "test_*.py" -v
```

- **Rebuild (SSD caches protect internal disk):**
  ```bash
  export RUSTUP_HOME="/Volumes/RitikSSD 1/DeveloperCaches/rustup"
  export CARGO_HOME="/Volumes/RitikSSD 1/DeveloperCaches/cargo"
  export CARGO_TARGET_DIR="/Volumes/RitikSSD 1/DeveloperCaches/sentinel-tauri-target"
  export PATH="/opt/homebrew/opt/rustup/bin:$CARGO_HOME/bin:$PATH"
  cd apps/desktop && pnpm dlx @tauri-apps/cli@2 build --bundles app
  ```
- **DMG artifact:** Packaged cleanly via `hdiutil create` at `/Volumes/RitikSSD 1/DeveloperCaches/sentinel-tauri-target/release/bundle/dmg/Sentinel AI_3.4.0_aarch64.dmg`.
- **Signing & notarization (`B15`):** Local build is **unsigned** (Apple Developer Program $99/yr is blocked under strict `₹0` spend). Never disable macOS Gatekeeper or SmartScreen globally.
