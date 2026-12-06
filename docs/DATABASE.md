# 05 | Database and storage contract

PostgreSQL + pgvector; Drizzle and reviewed SQL migrations. Use `identity`, `core`, `telemetry`, `incidents`, `intelligence`, `governance`, `operations`, library-managed `pgboss` schemas where adapter supports. Exact identity DDL follows Better Auth, never hand-roll duplicate tables. UUID primary keys, UTC timestamptz, `snake_case`, explicit tenant IDs, constrained statuses, JSONB validated with versioned schemas, exact integer usage and monetary minor units where needed. Common tenant rows: id UUID, organisation_id UUID NOT NULL, created_at, updated_at as appropriate; unique (organisation_id,id), foreign keys composite wherever tenant-owned relationship exists. App/env scope enforced on associated records. Default NOT NULL except optional facts/closure/expiry as indicated. Add check constraints for positive limits, enums and state invariants. No unrestricted cascade from customer deletion: explicit lifecycle job and audit. Use optimistic versions on mutable security resources.

## Logical schema (physical migration generated per slice)
| Entity group | Required fields beyond common ownership / relations / invariants |
|---|---|
| Better Auth users/accounts/sessions/verifications/MFA | library-managed user/provider/session/expiry; secrets protected, unique identity; org/members/invites authoritative once |
| organisations/memberships/invitations | name/slug/status; user_id, role/status unique org+user; recipient-bound invite expiry, inviter; prevent last owner removal transactionally |
| application_grants/service_accounts | membership or service id, app scope, capabilities, status; unique grant and tenant FK |
| applications/environments | name, criticality, archive status; app FK, type/name unique within app |
| integrations/integration_credentials/integration_health | env FK, source type/status; key prefix + digest, expiry/revocation, purpose; last receipt/heartbeat/state; no raw key |
| application_identities/identity_roles/application_resources/context_snapshots | env and external reference unique; roles validity; resource type/classification; context version/source/effective_at/freshness |
| event_receipts | integration_id + external_event_id unique, canonical sanitised payload digest, event_id, received_at, expiry; authoritative dedup window |
| security_events | app/env/integration IDs, source ID, occurred_at, received_at, type/outcome, source severity nullable, actor/resource refs nullable, sanitised JSONB, schema/normalisation version; immutable except lifecycle |
| event_processing_state | event FK, state, attempt, version, last_error_code; unique event+processing version |
| detection_rules/versions/configurations/suppressions | rule identity, immutable definition/version, env config/thresholds/severity; suppression reason/expiry and actor |
| detection_matches/alert_evidence/alerts | rule version, match key unique per scope, evidence links, alert severity/status/correlation key, no duplicate business effect |
| incidents/incident_alerts/incident_evidence | app/env, title, severity, status, assignee nullable, version; joins unique, same tenant/scope; source evidence pointer or authorised snapshot |
| incident_status_history/comments/assignments/relationships/reviews | incident FK, actor, state/notes/time, classification/reason, linked incident(s); historical records append-oriented |
| investigations/steps/tool_calls | incident FK, model/prompt/version, status, deadline, budget counters, lease/version, evidence cutoff/context version; tool name/metadata/status, not private reasoning |
| investigation_findings/finding_evidence/investigation_reports | run FK, claim kind/text, evidence join, structured JSONB/version, freshness, review; new run never overwrites old |
| prompt_versions/model_configurations | immutable prompt ID/version/checksum; provider/model/limits/enable state; no credentials |
| knowledge_documents/versions/chunks/embeddings | explicit global-approved or tenant ownership, approval, storage ref, hash, version/freshness, chunk content + search metadata; vector dimension/model version consistent, reembed on migration |
| copilot_threads/messages/feedback | scoped incident, authorised owner, content/citations/status, reviewed feedback and timestamp; persistence for conversations P1, ephemeral R1 allowed |
| security_policies/policy_versions/policy_decisions | scope/type, immutable validated config/version, action/result/reason; deny default |
| response_proposals/approvals | incident, target, allowlisted action/params, digest, version, policy version, expiry/status; approver identity/step-up evidence/decision/time; immutable digest-bound approval |
| response_executions/verifications | proposal, unique execution key, fenced claim/attempt/status, external reference and safe result, verification method/time; outcome unknown explicit |
| response_adapters/automation_controls | integration capability and exact destination allowlist; freeze state and version, actor/time |
| audit_records | actor kind/id, target/action/result, request/trace ID, timestamp, safe metadata, integrity sequence/hash; separate protected checkpoint; tenant/global scope explicit |
| notifications/preferences/deliveries | recipient, type, read status; channel/severity prefs; dedup key, retry/delivery state |
| reports | incident/run, version/format, private object reference/hash, redaction policy, expiry |
| plans/entitlements/usage_ledger/counters/ai_usage_records | feature/quota limits, effective plan, exact quantities, period, unique usage operation ID, token counts and budget; atomically reserve/consume |
| retention_policies/deletion_requests | category, duration/hold, lifecycle state, actor/authority, effects; expiry of dependent derived records |
| worker_heartbeats/feature_flags/support_access_grants/domain_changes | worker health, targeted flag, support scope/expiry/consent, monotonically ordered change cursor per feed |

Global reference tables separate from tenant tables where practical; if shared, explicit ownership type and policy disallow arbitrary global writes. Avoid nullable tenant field as a wildcard. Verify data access for every table. Add non-owner runtime role grants and RLS (FORCE where appropriate), no BYPASSRLS/superuser. Tenant set with parameterised `set_config('app.organisation_id', id, true)` within authorised transaction; deny missing/invalid context. Restrict search_path, SECURITY DEFINER functions, views, sequence and schema privileges. Membership/resource policy enforced independently. Never accept scope from user payload or queue alone.

```mermaid
erDiagram
 USER ||--o{ MEMBERSHIP : joins
 ORGANISATION ||--o{ MEMBERSHIP : has
 ORGANISATION ||--o{ APPLICATION : owns
 APPLICATION ||--o{ ENVIRONMENT : has
 ENVIRONMENT ||--o{ INTEGRATION : has
 INTEGRATION ||--o{ EVENT : sends
 INTEGRATION ||--o{ RECEIPT : deduplicates
 EVENT ||--o{ ALERT_EVIDENCE : supports
 ALERT ||--o{ ALERT_EVIDENCE : cites
 INCIDENT ||--o{ INCIDENT_ALERT : groups
 ALERT ||--o{ INCIDENT_ALERT : links
 INCIDENT ||--o{ INVESTIGATION : has
 INVESTIGATION ||--o{ FINDING : yields
 FINDING ||--o{ FINDING_EVIDENCE : cites
 KNOWLEDGE_DOCUMENT ||--o{ KNOWLEDGE_VERSION : versions
 KNOWLEDGE_VERSION ||--o{ CHUNK : splits
 CHUNK ||--o{ EMBEDDING : indexes
 INCIDENT ||--o{ PROPOSAL : has
 PROPOSAL ||--o{ APPROVAL : binds
 PROPOSAL ||--o{ EXECUTION : attempts
 EXECUTION ||--o{ VERIFICATION : verifies
 POLICY ||--o{ POLICY_VERSION : versions
```

## Index and transactions
Index event (org, env, occurred_at DESC, id), (org,app,actor_ref,occurred_at), type/time as needed; receipt unique source/event; incidents org/status/severity/updated; audit org/time; proposals org/status/expiry; investigations incident/created; domain changes org/sequence. GIN on justified full-text/JSONB fields; exact vector search first, add ANN only after retrieval benchmark incl tenant filtering. Explain query plans on representative fixtures. Time partition when measured; partition uniqueness includes partition key, so receipt registry separate. Event+receipt+quota+job one commit; approval+audit+queue one commit; outcome recorded separately after external call. Idempotent handlers with unique effect IDs. Lock last-owner transfer and quota counters; short transactions.

## Storage/lifecycle
Local private filesystem outside webroot, random scoped object key; reject traversal/symlinks, validate upload and download authorisation, hash/size/type, quarantine and safe parser. Optional S3 adapter only if zero-spend verified. Default telemetry 30d local/7d demo; receipt window >= supported replay; reports/incident evidence policy separate; delete derived chunks/embeddings/cache and expired copies; backup expiration transparent. Legal retention overrides only with documented scope; no real regulated data until review. Encrypted independent backups, restore to separate DB and verify keys, tenant boundaries, reports and response freeze. Migrations: clean and previous-schema replay with 2 orgs and varied roles; expand/backfill/switch/contract; destructive changes need owner approval. Executable schema and constraints are generated, reviewed and tested at each slice; this logical spec is not DDL.
