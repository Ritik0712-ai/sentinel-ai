# Sentinel AI — Threat Model (Milestone 3.7)

| Threat | Mitigation | Verification |
|---|---|---|
| Cross-tenant data leak | PostgreSQL `ENABLE` + `FORCE ROW LEVEL SECURITY` (`core.current_org()`), restricted `sentinel_app` role, uniform `404` on foreign IDs | `identity.int.test.ts` + per-module `*.int.test.ts` |
| Revoked SDK key race (`B17`) | `reply.code(204).send()` moved outside `scoped(...)` so transaction `COMMIT` completes before HTTP `204` | `ingest.int.test.ts` rapid revoke stress test |
| Arbitrary command execution via AI or desktop webview | No shell plugin in Tauri (`apps/desktop`), allowlisted IPC subcommands, no arbitrary SQL/shell in `@sentinel/ai` | `validate-bridge.test.mjs`, code audit |
| SSRF in web auditing / webhooks | Blocks loopback, RFC 1918, link-local, CGNAT, cloud metadata, private IPv6; validates redirects | `web-security.int.test.ts` |
| Prompt injection & fabricated AI evidence | Retrieved telemetry fenced as untrusted data; citation validator checks real IDs & permissions; deterministic Security Doctor scores | `intelligence.int.test.ts`, `copilot.int.test.ts` |
| Secret leakage in scans / containers | Regex secret redaction (`sanitizeFindingText`); container inspector strips env var *values* keeping key names only | `supply-chain.int.test.ts`, `containers.int.test.ts` |
| Unauthorized host mutation | Security Doctor, CSPM, Container Security, and response workers are recommendation-only or MFA/approval-gated | `response.int.test.ts`, `doctor.int.test.ts` |
| Untrusted GitHub PR secret exposure | CI template uses `permissions: { contents: read }`, SHA-pinned actions, `persist-credentials: false`, no `pull_request_target` | `supply-chain.int.test.ts` |

## Residual Risks & Honest Disclosures
- Local single-operator setups share one machine; OS-level compromise defeats user-space monitoring.
- Non-root agents cannot inspect kernel `execve` events, root-owned sockets, or protected OS firewall state (explicitly listed as blind spots).
- Ubuntu Linux, Windows 11, and Intel macOS require native host testing (`B13`).
- Unsigned desktop builds and missing `rustc`/`cargo` remain documented (`B15`).
