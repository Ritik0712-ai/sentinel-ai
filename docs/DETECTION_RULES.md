# Sentinel AI 3.0 — Endpoint Detection Rules

All endpoint rules execute **deterministically and offline** inside `apps/api/src/endpoint/service.ts` without requiring AI inference.

| Rule ID | Category | Trigger Condition | Severity | MITRE ATT&CK | False-Positive Controls |
|---|---|---|---|---|---|
| **EP-01** | `port` | Listening TCP/UDP port not present in `endpoint.port_baselines` | `high` (`all_interfaces`), `medium` (`specific_interface`), `low` (`loopback`) | `T1571` | Never classifies an open port alone as a vulnerability; 1-click **Approve Port to Baseline** auto-resolves; auto-resolves when listener closes. |
| **EP-02** | `process` | Periodic process snapshot executing from `/tmp/`, `/var/tmp/`, `/private/tmp/` or sustained extreme CPU (`>=95%`) / RAM (`>=85%`) | `high` (temp exec), `medium` (resource spike) | `T1059`, `T1496` | Tagged `collection_mode: periodic_snapshot`; triage status (`acknowledged`, `false_positive`, `resolved`). |
| **EP-03** | `fim` | SHA-256 hash or permission change (`fim.created`, `fim.modified`, `fim.deleted`, `fim.permission_changed`) in explicitly authorized directories | `high` (mod/del/perm), `medium` (create) | `T1565.001` | Monitors only user-authorized paths; respects `followlinks=False`, 500 files/dir & 50 MB caps; never reads/uploads file contents. |
| **EP-04** | `config` | Host Application Firewall disabled, full-disk encryption (FileVault/LUKS/BitLocker) disabled, or macOS Gatekeeper disabled | `high` | `T1562.004`, `T1553.001` | Auto-resolves on the next snapshot once the OS control is enabled. |
| **EP-05** | `availability` | Active device `last_heartbeat_at` exceeds stale threshold (default 15 minutes) | `medium` | `T1562.001` | Auto-resolves immediately when the device resumes heartbeats; paused devices are excluded. |
| **EP-06** | `vulnerability` | Installed packages in `endpoint.software_inventory` matched against free public OSV (`api.osv.dev`) advisories | `high` | — | Records `feed_updated_at`. If offline or unreachable, explicitly returns `offline_or_stale` and **never** reports "0 vulnerabilities". |
