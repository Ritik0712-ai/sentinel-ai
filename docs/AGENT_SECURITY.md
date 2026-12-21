# Sentinel AI 3.0 — Endpoint Agent Security Model

## Least Privilege by Default
- The Sentinel Endpoint Agent (`agents/sentinel-agent/sentinel_agent.py`) runs as an **unprivileged user process** by default. It does **not** require `sudo` / `root` / Administrator privileges.
- Any data source unavailable without elevation (for example, other users' process details on macOS or kernel audit logs) is transparently reported in `blind_spots` rather than requesting blanket root access.

## Scoped, Revocable Device Credentials
- Enrollment requires explicit human ownership attestation (`ownership_attested: true`) and privileged workspace permissions (`application.manage` + `credential.manage` with TOTP MFA).
- Minted credentials use the `snt_dev_` prefix, hold only `device:ingest`, expire by default in 90 days, and are stored locally with `0600` file permissions (`~/.sentinel-agent/config.json`).
- Server-side authentication enforces a strict 1:1 binding between the credential and its `device_id`. Spoofing another `device_id` returns `403 device_scope_mismatch`.
- Revoking a device (`POST /endpoint/devices/:id/revoke`) immediately revokes all active credentials for that device.

## Transport & Input Safety
- The agent refuses non-loopback `http://` endpoints; remote servers must use `https://`.
- All telemetry is treated as untrusted input: validated via strict Zod schemas (`apps/api/src/endpoint/schema.ts`), bounded to 100 events/batch, and recursively scrubbed of forbidden keys (`password`, `token`, `secret`, `cookie`, `cmdline`, `env`, `file_content`, `private_key`, `keystroke`).
- Local offline buffering is bounded (`max 2000 events` / `25 MB` in `~/.sentinel-agent/queue.jsonl`, `0600`) with deduplication so an offline host cannot exhaust disk space.
