# Sentinel AI 3.0 — Endpoint Security Architecture

## Overview

Sentinel AI 3.0 extends the existing application-security platform (Next.js + Fastify + PostgreSQL 17/`pgvector` + Better Auth + Ollama/Cloudflare Workers AI) with a dedicated **local-first endpoint security subsystem** (`endpoint.*` schema, `/api/v1/endpoint/*` routes, and native host agent `agents/sentinel-agent/`).

```
Host OS (macOS / Linux / Windows)
  └─ Native Python Agent (non-root, zero mandatory third-party deps)
       ├─ Collectors: Host/OS, Listening Ports, Periodic Processes, OS Security Config, Software Inventory, Authorized-Path FIM
       ├─ Local Bounded Queue (~/.sentinel-agent/queue.jsonl, 2000 events / 25 MB max, 0600)
       └─ HTTPS / Loopback HTTP POST /api/v1/endpoint/ingest (Bearer snt_dev_*)
            ↓
Fastify API (apps/api/src/endpoint/)
  ├─ Device Credential Auth (SHA-256 digest via RLS app.device_credential_digest, strictly 1 device_id)
  ├─ Schema Validation & Sensitive Field Redaction (schema.ts)
  ├─ Deterministic Offline Detection Engine (EP-01..EP-06)
  └─ PostgreSQL 17 (endpoint.* schema, FORCE ROW LEVEL SECURITY via core.current_org())
       ├─ endpoint.devices & endpoint.device_credentials (isolated from app SDK keys)
       ├─ endpoint.events, endpoint.port_baselines, endpoint.fim_baselines
       ├─ endpoint.software_inventory, endpoint.os_findings
       └─ endpoint.response_proposals (default-deny, dry-run preview, separation of duties)
            ↓
Unified UI (/app/[orgId]/endpoints) & AI Security Analyst (packages/ai/src/copilot.ts)
```

## Key Architectural Principles

1. **Native host execution:** The endpoint agent runs directly on the monitored OS (never solely inside Docker) so it can inspect real listening sockets, processes, OS security posture, and authorized FIM directories.
2. **Strict credential separation:** Endpoint credentials (`snt_dev_*`, capability `device:ingest`) are stored in `endpoint.device_credentials`, separate from application SDK keys (`core.credentials`), and bound to a single `device_id`.
3. **Deterministic core, optional AI:** All endpoint detection rules (`EP-01` through `EP-06`) execute deterministically inside PostgreSQL transactions without requiring Ollama or cloud AI.
4. **Honest visibility & blind spots:** Periodic process polling is explicitly tagged `periodic_snapshot` (never claiming kernel-level real-time process execution coverage), and non-root permission gaps are reported in `endpoint.devices.blind_spots`.
