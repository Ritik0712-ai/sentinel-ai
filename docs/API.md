# 06 | REST API contract baseline

Version `/api/v1`, JSON, UTC RFC3339, UUIDs for internal resource IDs; opaque stable cursor (created_at,id or appropriate ordered key), default page 50/max100, explicit filters and bounded time ranges. All private org endpoints under `/api/v1/organisations/{orgId}` (`O` below). Browser secure same-origin session; `/api/v1/ingest/*` scoped bearer key; `/api/auth/*` Better Auth; `/api/v1/platform/*` restricted operator; `/api/v1/webhooks/*` authenticated provider. Validate exact inputs, no mass assignment; response schema allows only documented fields. `request_id` every response, no secrets or stack traces. Mutation version or If-Match where concurrent updates matter. Standard error `{error:{code,message,request_id,details:[{field,reason}]}}`. 200 read/update, 201 created, 202 durably queued, 204 no body, 400 syntax, 401 unauthenticated, 403 forbidden, 404 scoped absence, 409 conflict, 413 oversized, 422 semantic invalid, 429 cap with Retry-After when applicable, 503 unavailable. Retry only transient errors with idempotency.

## Route catalogue and operation semantics
Each row's input is typed/validated; permission defined in PERMISSIONS. Create executable Zod schemas/OpenAPI for active route before UI consumes it. For each operation specify full field types, required/optional, bounds, response, exact error codes, effects and test IDs in generated OpenAPI; do not duplicate by hand. All writes require same-scope reference validation, audit when sensitive, atomic DB changes; reject stale version, forbidden, invalid and duplicate effects. GET collection uses stable cursor; GET detail returns only authorised fields.

| Method/path | Input -> result/effects |
|---|---|
| POST /api/v1/organisations; GET same | name/slug -> workspace + owner atomically; list memberships |
| GET/PATCH O/settings; POST O/transfer-owner; DELETE O | versioned settings, recipient -> updated scope; deletion request queued |
| GET O/members; POST O/invitations; PATCH/DELETE O/members/:id; POST O/invitations/:id/revoke | role/recipient/grants -> scoped membership/invite; audit, last owner protection |
| GET/POST O/applications; GET/PATCH/DELETE O/applications/:id | name/criticality/settings -> app; archive revokes integrations |
| GET/POST O/applications/:id/environments; PATCH O/environments/:id | name/type -> env, scoped update |
| GET/POST O/integrations; GET/PATCH O/integrations/:id; GET O/integrations/:id/health | env/type -> integration + health, safe diagnostics |
| POST O/integrations/:id/credentials; POST O/credentials/:id/rotate; POST O/credentials/:id/revoke | capabilities/expiry -> one-time key; rotation/revocation audit |
| GET/PUT O/applications/:id/context | versioned identity/resource/policy snapshot -> validated context + freshness |
| POST /api/v1/ingest/events; GET /api/v1/ingest/receipts/:id | event(s) -> durable acceptance or duplicate; machine scope only |
| GET O/events; GET O/events/:id | type/actor/app/env/time filters -> redacted records + provenance |
| GET O/rules; PATCH O/rule-configurations/:id; POST O/rule-configurations/:id/suppress | validated threshold/severity/version/expiry -> config and audit |
| GET O/alerts; GET O/alerts/:id | bounded filters -> alerts/evidence |
| GET/POST O/incidents; GET O/incidents/:id | filters or title/scope/evidence -> incident; manual creation audited |
| POST O/incidents/:id/{assign,comments,resolve,reopen,classify,merge,split} | action-specific data + version -> state/history, related same-scope refs, job if needed |
| GET O/investigations; POST O/incidents/:id/investigations; GET O/investigations/:id; POST O/investigations/:id/cancel | scoped run + budget reservation/queue; status/report; cancel safely |
| POST O/incidents/:id/copilot/messages | bounded question -> scoped answer with citations/unknowns or typed failure |
| GET O/copilot/bootstrap; GET/POST O/copilot/threads; GET/PATCH/DELETE O/copilot/threads/:threadId; POST O/copilot/threads/:threadId/messages; GET O/copilot/evidence/:kind/:id | persistent org/app/env/incident-scoped multi-turn copilot threads, SSE streaming, RBAC-revalidated citations & live evidence inspection |
| GET/POST O/policies; PATCH O/policies/:id | immutable validated version, audit and approval invalidation |
| GET/POST O/responses; GET O/responses/:id; POST O/responses/:id/{approve,reject,request-changes,cancel} | allowed target/action/params or digest/version/decision -> proposal/approval + audit/job; never direct execution |
| GET O/responses/:id/executions | outcome/verification/history, no credentials |
| POST O/automation/freeze; POST O/automation/unfreeze | scope + step-up/reason -> versioned control |
| GET/POST O/knowledge/documents; POST O/knowledge/documents/:id/{approve,revoke}; DELETE O/knowledge/documents/:id | upload grant/metadata/version -> quarantine/job/review; revoke retrieval immediately |
| GET O/reports; POST O/incidents/:id/reports; GET O/reports/:id/download | authorised report/export job, scoped download |
| GET O/audit; GET O/usage; GET O/dashboard | filtered scope, aggregate usage & coverage/freshness |
| GET O/notifications; PATCH O/notifications/:id; PUT O/notification-preferences | own recipient, read flags/preferences |
| GET/PUT O/retention; POST O/data-export; POST O/deletion-requests | policy validated vs obligations; audited jobs |
| GET O/stream | SSE session + scoped cursor; revalidate, small change IDs only |
| GET /api/v1/platform/{health,organisations,usage,jobs,audit,flags} | privileged metadata only; no implicit customer evidence |
| POST /api/v1/platform/{organisations/:id/suspend,flags/:id,jobs/:id/reconcile,response-freeze} | operator capability, validated transition, audit; no unrestricted requeue |
| GET /health/live; GET /health/ready | minimal public status, details only operator |

## Ingestion contract
POST body `{events:[{schema_version:"1.0",event_id:"source-stable-id",occurred_at:"2026-12-06T10:30:00Z",type:"authentication.failure",outcome:"failure",actor:{id:"demo-user",type:"user"},resource:{type:"authentication_endpoint",id:"login"},attributes:{reason:"invalid_credentials"}}]}`. Single event is batch of 1. Max 100 events, 16KiB per event, 1MiB uncompressed batch; max depth 5, bounded strings, schema version and type allowlists. Reject unknown ownership fields and prohibited secret fields; server derives org/app/env/integration, timestamp and canonical sanitised digest. Atomic batch: reject malformed/conflicting records before committing any new ones. Identical scoped event ID/content returns receipt; conflicting digest 409. New or mixed accepted batch -> 202 `{request_id,accepted,duplicates,receipts:[{id,event_id,status}]}` after durable transaction; all duplicates -> 200 existing receipts. No quota double charge. Receipt status distinguishes accepted/processed/failed. 429 or 503 before commit if capacity unavailable. See DETECTION_ENGINE.

SSE `id: <opaque cursor>`, `event: incident.updated`, `data: {incident_id,version}`; reauthorise, never broadcast cross-tenant, reconnect and full refresh if cursor expired. Exports private and short-lived. Webhook verify raw signed body, timestamp/replay where supported, provider ID dedup. SDK retries safe transport errors, stable event ID and bounded queue. OpenAPI contract and generated examples must match actual handlers; schema, auth and error tests in each slice. This catalogue is a baseline, not complete generated OpenAPI.

## Project and workspace data

Workspace owners can use the Reports page or the endpoints below after a fresh account step-up. Use existing application IDs as project IDs. Responses for downloads use private, no-store caching and attachment filenames.

| Method and path under `/api/v1/organisations/:orgId` | Request and behaviour |
| --- | --- |
| `POST /data-export/download` | `{ project_id?: uuid, format?: "json" \| "pdf" }`. JSON exports operational records for the selected project or workspace. A PDF provides counts and recent incidents. The API returns 413 for a JSON archive larger than 16 MiB. Export projects separately for large workspaces. |
| `GET /reports/:id/pdf` | Downloads a current, authorized incident report as PDF. The existing JSON endpoint remains available. |
| `POST /permanent-deletion` | `{ project_id?: uuid, confirmation: string }`. The confirmation must exactly match the selected project or workspace name. Deletes operational data in one transaction, including project-dependent records. Workspace deletion retains an audit tombstone and the append-only audit trail. Shared account records and separate backup copies follow their own lifecycles. |

Export contents exclude authentication material, token digests, private Copilot transcripts, individual notification deliveries, and saved report payload copies. Saved retention settings determine when new reports expire and how long processed raw telemetry is kept. While the API is awake, maintenance runs at startup and every 10 minutes, removes expired reports and eligible records in batches, and checks integrations for 24 hours of silence. Records whose event jobs are still pending are kept until processing finishes. Historical incident summaries and the audit trail have separate lifecycles. JSON export and deletion do not request actions from external integrations.

## Hosted account capacity

Hosted registration stays open for the first 10 account records, including accounts pending verification. Apply database migrations before starting a hosted API revision. The API configures the database signup limit from `HOSTED_MAX_ACCOUNTS` at startup, and the database commits seat usage in the same operation as account creation.
