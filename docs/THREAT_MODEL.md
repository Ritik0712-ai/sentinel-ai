# Sentinel AI 3.0 — Endpoint Threat Model

| Threat / Abuse Case | Trust Boundary | Implemented Mitigation |
|---|---|---|
| **Compromised endpoint spoofing another device or tenant** | Agent → `/api/v1/endpoint/ingest` | Device credentials (`snt_dev_*`) are isolated in `endpoint.device_credentials`, hold only `device:ingest`, and are bound 1:1 to a single `device_id` + `organisation_id` via PostgreSQL RLS. Mismatched `device_id` returns `403 device_scope_mismatch`. |
| **Malicious telemetry injecting prompt instructions into AI Analyst** | Endpoint payload → PostgreSQL → `packages/ai/src/copilot.ts` | All telemetry is fenced as untrusted data, validated via strict Zod schemas, and never grants the LLM write/exec tools or approval authority. |
| **Sensitive host secret exfiltration via telemetry** | Agent collectors & API `schema.ts` | Agent never collects raw command lines, environment variables, passwords, cookies, keystrokes, browser history, or file contents; API `sanitizeEndpointPayload()` recursively redacts forbidden keys before storage. |
| **Unauthorized host monitoring** | Enrollment API | `POST /endpoint/devices` requires privileged role + TOTP MFA + explicit `ownership_attested: true` and writes an immutable audit record. |
| **Unsafe or AI-triggered host modification** | Response Proposals (`endpoint.response_proposals`) | Default-deny allowlist only; no arbitrary shell execution; lab actions require `lab:` target prefix (`403 unsafe_target_blocked` otherwise); single-operator installs stay `recommendation_only` to preserve separation of duties. |
| **Disk exhaustion when API is offline** | Agent `queue_store.py` | Offline buffer is strictly capped at 2,000 events / 25 MB (`0600` permissions) with deduplication. |
| **Stale vulnerability feed creating false confidence** | `runDeviceOsvCheck` | Records `feed_updated_at`; when offline or unreachable, returns `feed_status: "offline_or_stale"` and never claims "0 vulnerabilities". |
