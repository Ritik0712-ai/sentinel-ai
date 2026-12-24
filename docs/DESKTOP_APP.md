# Sentinel AI Desktop Companion (Tauri v2 — Milestone 3.4)

A lightweight desktop wrapper under `apps/desktop/` that reuses the native Python endpoint agent (`agents/sentinel-agent/`) and provides system-tray integration, Mode A/B setup, Security Doctor access, OS keyring token storage, and lifecycle guidance without duplicating the full Next.js dashboard.

## Security Architecture
- **No `tauri-plugin-shell`**: The webview cannot execute arbitrary OS commands.
- **Allowlisted IPC bridge (`apps/desktop/src-tauri/src/lib.rs`)**: Only explicit commands (`agent_status`, `agent_run_once`, `agent_pause`, `agent_resume`, `doctor_local_check`, `save_connection_mode`, `read_connection_mode`, `store_device_token_os_keychain`, `open_full_dashboard`) are exposed.
- **OS keyring credential storage**: Uses the Rust `keyring` crate (macOS Keychain, Windows Credential Manager, Linux Secret Service) for `snt_dev_*` device tokens.
- **Strict CSP**: `default-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`.

## Operating Modes
- **Mode A (Hosted HTTPS Beta):** Connects to `https://sentinel-ai-api-13do.onrender.com` with no local Docker, PostgreSQL, or Ollama requirement. Requires explicit telemetry consent and discloses beta capacity limits (10 accounts; no autonomous host actions).
- **Mode B (Local Loopback Default):** Connects strictly to `http://127.0.0.1:4000` / `localhost`. PostgreSQL, Docker, and Ollama are **not bundled** — install them via `./scripts/install-local.sh`. All telemetry and AI stay local.

## Build Requirements & Known Blocker (`B15`)
- **Missing local Rust toolchain:** `rustc` and `cargo` are not currently installed in this environment. To build locally on macOS/Linux/Windows using free open-source tools:
  1. Install Rust via `https://rustup.rs` (`rustup`).
  2. Install Tauri CLI (`cargo install tauri-cli --version "^2"`).
  3. Run `cd apps/desktop && cargo tauri build`.
- **Signing & notarization (`₹0` budget):** Public macOS notarized DMG distribution requires an Apple Developer Program membership ($99/yr), which is blocked under the strict `₹0` constraint. Windows EV code signing is similarly paid. Unsigned developer builds may be compiled locally for personal testing — **never disable Gatekeeper or SmartScreen** globally.
- **Automated validation (passes without Rust):**
  ```bash
  node apps/desktop/scripts/validate-bridge.test.mjs
  ```
