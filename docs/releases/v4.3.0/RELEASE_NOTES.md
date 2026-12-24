# Sentinel AI v4.3.0 — Release Notes

**Release Date:** 2026-12-24 · **License:** Apache-2.0 · **Cloud Spend:** `₹0` (Free Tier) · **Status:** Maintenance Mode (feature development frozen)

Sentinel AI v4.3.0 is the final feature-complete release of the unified local-first & cloud AI-native cybersecurity platform covering **6 security domains** (Endpoints & Devices, Applications & APIs, Web Security, Repositories & Supply Chain, Containers, and Cloud Posture), the self-contained **Sentinel Desktop Companion (v3.4.0)**, deterministic **Security Doctor**, vector PDF reporting, and safe workspace deletion (`0038`) with immutable audit retention.

## Highlights
- **Sentinel Desktop Companion v3.4.0 (Tauri v2, Apple Silicon M2 verified):** Bundles all 10 runtime Python agent files inside `Sentinel AI.app`, adds a 5-step guided onboarding wizard (zero Terminal commands), strictly isolates Hosted & Local OS Keychain credentials/queues, and ships a redesigned 7-section sidebar UI (`9/9` live hosted acceptance PASS).
- **Security Doctor Coverage Transparency:** Honest `Unassessed` / `Partial` / `Complete` statuses; letter grades suppressed below `75%` verified coverage.
- **Supply Chain, CSPM, Containers & Defensive Telemetry:** Lockfile SBOM extractor, approval-gated PR proposals (auto-merge off), read-only AWS/Azure CSPM (`--confirm-readonly` dry-run default), env-value-stripped container risk checks, and optional on-demand `trivy`/`osqueryi`/`yara`/`clamscan` integration (zero background daemons).
- **Fleet Management & Unified 6-Domain Overview:** Device groups, policies, offline detection, and consolidated workspace posture card.
- **Workspace Deletion Fix (`0038_workspace_deletion_grants.sql`):** Clean transactional deletion preserving `core.audit_records` append-only immutability (`audit_no_update` trigger intact) and `REGISTRATION_MODE=open` (`HOSTED_MAX_ACCOUNTS=10`).
- **Vector PDFKit Reporting:** Executive overview, endpoint, project, and incident investigation PDFs separating observed facts from AI analysis.

## Distribution & Installation

**Primary free desktop distribution method: build locally from source.** No paid Apple Developer membership, App Store purchase, or paid license is required to build Sentinel AI Desktop for your own Mac. **No unsigned DMG is distributed as a production-ready installer.**

### 1. Download the Source
Clone this release or download the GitHub Release source archive (`v4.3.0`):
```bash
git clone https://github.com/Ritik0712-ai/sentinel-ai.git
cd sentinel-ai
git checkout v4.3.0
```

### 2. Sentinel Desktop Companion (macOS Apple Silicon — Free Source Build)
Free prerequisites: Xcode Command Line Tools (`xcode-select --install`), Homebrew, Node.js `>= 22`, pnpm, Python 3, and Rust (`rustup`).

```bash
cd apps/desktop
pnpm dlx @tauri-apps/cli@2 build --bundles app
open "src-tauri/target/release/bundle/macos/Sentinel AI.app"
```
- The default bundle path is `apps/desktop/src-tauri/target/release/bundle/macos/Sentinel AI.app` (if you customize `CARGO_TARGET_DIR`, find the `.app` under `<CARGO_TARGET_DIR>/release/bundle/macos/`).
- The build runs `scripts/sync-agent-resources.mjs` automatically to bundle the runtime Python agent.
- **Security warning:** Keep macOS Gatekeeper, System Integrity Protection (SIP), and Windows SmartScreen **enabled** at all times. Never disable OS security protections to run unsigned software.

### 3. Operating Modes
- **Mode A — Hosted HTTPS Beta (`₹0` Free Tier):** Connect Desktop or browser directly to https://sentinel-ai-beta-wheat.vercel.app (API: https://sentinel-ai-api-13do.onrender.com). No local Docker, PostgreSQL, or Ollama needed. Note: Render Free sleeps after 15m inactivity (~1–2m wake); `REGISTRATION_MODE=open` capped at `10` accounts; `RESPONSE_EXECUTION_ENABLED=false`.
- **Mode B — Fully Self-Hosted Local (`macOS` / `Linux`, loopback-only):** Run the complete stack locally with PostgreSQL 17 + `pgvector`, optional local Ollama (`qwen2.5:1.5b` + `all-minilm`), and isolated response execution:
  ```bash
  ./scripts/install-local.sh
  ```

## Platform Support & Known Limitations
- **Verified:** macOS Apple Silicon (M2). Minimum configured macOS version is `12.0`; other macOS releases and Intel Macs have not been independently verified.
- **Unverified native hosts (`B13`):** Ubuntu Linux and Windows 11 native host testing remain pending — see [`docs/PLATFORM_SUPPORT.md`](../../PLATFORM_SUPPORT.md).
- **Desktop binary signing (`B15`):** Public Developer ID signed/notarized macOS installers ($99/yr) are excluded under strict `₹0` spend. Source builds remain the supported free distribution path.
- **Commercial production (`M9`, `B05`/`B06`):** Not SOC 2 / ISO 27001 certified; independent external pen-testing and managed KMS remain out of scope at `₹0`.

## Security Advisories
Upgraded `vitest` from `2.1.9` to `4.1.12` across all 8 workspace packages (`apps/*`, `packages/*`), resolving all previously flagged dev-only test runner advisories (`vitest`, `vite`, `tinypool`):
- **`pnpm audit --prod --audit-level=high`:** **0** vulnerabilities.
- **`trivy fs` (`pnpm-lock.yaml`, all severities):** **0** vulnerabilities (down from 16: 4 Critical, 1 High, 10 Medium, 1 Low).
Verify repository checksums below.

## Attached Release Assets
- `manifest.json` — Deterministic release manifest & dependency inventory
- `SHA256SUMS.txt` — SHA-256 checksums for key repository files
- `CAPABILITIES_MATRIX.md` — Final implemented / locally verified / hosted-verified / unsupported matrix
- GitHub-generated `Source code (zip)` and `Source code (tar.gz)`
