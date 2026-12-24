# Sentinel AI v4.3.0 — Release Notes

**Release Date:** 2026-12-24 · **License:** Apache-2.0 · **Cloud Spend:** `₹0` (Free Tier) · **Status:** Maintenance Mode (feature development frozen)

Sentinel AI v4.3.0 completes the unified local-first & cloud AI-native cybersecurity platform covering **6 security domains** (Endpoints & Devices, Applications & APIs, Web Security, Repositories & Supply Chain, Containers, and Cloud Posture), the self-contained **Sentinel Desktop Companion (v3.4.0)**, deterministic **Security Doctor**, vector PDF reporting, and safe workspace deletion (`0038`) with immutable audit retention.

## Highlights
- **Sentinel Desktop Companion v3.4.0 (Tauri v2, Apple Silicon M2):** Bundles all 10 runtime Python agent files inside `Sentinel AI.app`, adds a 5-step guided onboarding wizard (zero Terminal commands), strictly isolates Hosted & Local OS Keychain credentials/queues, and ships a redesigned 7-section sidebar UI (`9/9` live hosted acceptance PASS).
- **Security Doctor Coverage Transparency:** Honest `Unassessed` / `Partial` / `Complete` statuses; letter grades suppressed below `75%` verified coverage.
- **Supply Chain, CSPM, Containers & Defensive Telemetry:** Lockfile SBOM extractor, approval-gated PR proposals (auto-merge off), read-only AWS/Azure CSPM (`--confirm-readonly`), env-value-stripped container risk checks, and optional on-demand `trivy`/`osqueryi`/`yara`/`clamscan` integration (zero background daemons).
- **Fleet Management & Unified 6-Domain Overview:** Device groups, policies, offline detection, and consolidated workspace posture card.
- **Workspace Deletion Fix (`0038_workspace_deletion_grants.sql`):** Clean transactional deletion preserving `core.audit_records` append-only immutability (`audit_no_update` trigger intact) and `REGISTRATION_MODE=open` (`HOSTED_MAX_ACCOUNTS=10`).
- **Vector PDFKit Reporting:** Executive overview, endpoint, project, and incident investigation PDFs separating observed facts from AI analysis.

## Installation
### Self-Hosted Local (`macOS` / `Linux`, loopback-only)
```bash
git clone https://github.com/Ritik0712-ai/sentinel-ai.git
cd sentinel-ai
git checkout v4.3.0
./scripts/install-local.sh
```

### Live Hosted Beta (`₹0` Free Tier)
- **Web Dashboard:** https://sentinel-ai-beta-wheat.vercel.app
- **API:** https://sentinel-ai-api-13do.onrender.com (Render Free sleeps after 15m inactivity; `REGISTRATION_MODE=open`, capped at `10` accounts; `RESPONSE_EXECUTION_ENABLED=false`).

### Sentinel Desktop (macOS Apple Silicon — **Unsigned Local Dev Artifact**)
```bash
open "/Volumes/RitikSSD 1/DeveloperCaches/sentinel-tauri-target/release/bundle/macos/Sentinel AI.app"
```
> **Important (`B15`):** `Sentinel AI_3.4.0_aarch64.dmg` is an **unsigned** local development build (Apple Developer Program \$99/yr is excluded under strict `₹0` spend). Never disable macOS Gatekeeper globally.

## Unverified Platforms & Known Disclosures
- **Unverified native hosts (`B13`):** Ubuntu Linux and Windows 11 native host testing remain unverified (`docs/PLATFORM_SUPPORT.md`).
- **Desktop binary signing (`B15`):** Unsigned Apple Silicon build only; no notarized macOS DMG or signed Windows installer.
- **Dev-only advisories:** `pnpm audit --prod --audit-level=high` reports **0** production vulnerabilities. Offline `trivy fs` on `pnpm-lock.yaml` reports `4 CRITICAL / 1 HIGH` in dev-only test runner packages (`vitest 2.1.9`, `vite 5.4.21`, `tinypool 1.1.1`) — queued for maintenance bump.
- **Commercial production (`M9`, `B05`/`B06`):** Not SOC 2 / ISO 27001 certified; independent external pen-testing and managed KMS remain out of scope at `₹0`.

## Checksums
See [`manifest.json`](manifest.json) and [`SHA256SUMS.txt`](SHA256SUMS.txt).
