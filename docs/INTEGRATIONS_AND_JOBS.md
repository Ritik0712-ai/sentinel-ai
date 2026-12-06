# 12 | SDK, external adapters, durable jobs and response execution

## Integration inventory
| Adapter | Auth / consumer | Failure / data boundary |
|---|---|---|
| TypeScript SDK + Express/Next server adapters | scoped one-way verified ingest key | stable source IDs, bounded memory buffer, retry transient errors/backoff/jitter, explicit delivery failure; no browser secret, no raw request bodies |
| PostgreSQL/pg-boss | restricted DB roles | event+job atomic or tested outbox; DB outage 503 before commit |
| Local Ollama | private host address, AI worker only | scoped redacted evidence, bounded requests, no public endpoint; failure explicit |
| Gemini optional | verified no-billing synthetic project | never customer data; free quota hard cap, no paid fallback |
| Private storage | filesystem scoped adapter or verified free S3 | authorise upload/read, size/type/hash, quarantine; no durable use of ephemeral hosting disk |
| Mailpit/optional free email | notification worker | dedup, retries and delivery state; no secrets/evidence in notifications; verified sender/SPF/DKIM/DMARC if external available |
| Demo session response | restricted worker, fixed authorised demo app endpoint | exact session ID, idempotency key, verification API; no arbitrary destination or credentials in AI |

SDK exports typed `send(event)`, `sendBatch(events)`, `flush`, heartbeat and diagnostic results; generate actual interface/tests and npm packaging once scope stable. No publish unless authorised; local workspace package works without npm account. Use standard HTTPS outside loopback. Retries on transport/503/429 within configured limits; never duplicate event IDs, surface permanent 4xx; no fake delivery guarantee if client buffer lost. Explicit test event and receipt lookup. Webhook raw-body signature, timestamp/replay where supported, provider event ID dedup, strict source scope.

## Queue contracts
| Job | Input reference / completion |
|---|---|
| event.process | event_id + version -> normalise, processing state |
| detection.evaluate | event_id + rule config snapshot -> unique match |
| incident.correlate | alert_id -> versioned scoped incident |
| investigation.run | run_id -> validated report/incomplete/failed |
| knowledge.process/embed | document version -> approved chunks/embedding status |
| response.execute/verify | proposal/execution ID -> dispatch/reconcile under separate identity |
| notification.deliver | delivery_id -> sent/failed/unknown status |
| report.generate | report_id -> scoped export artifact |
| integration.health | integration_id -> coverage state |
| retention.cleanup/usage.reconcile/system.reconcile | bounded scope/time -> audited reconciliation |

Job envelope version, trusted resource IDs, tenant hint (never authority), trace ID, deadline. Enqueue same commit as business obligation. Worker loads authoritative row, revalidates scope, claims versioned lease, idempotent unique effect. Queue roles limited, separate concurrency and tenant fairness; response worker separate. Default transient retries 3 with exponential backoff/jitter, bounded job age, DLQ and operator diagnosis; AI retries remaining budget only; unknown external outcome never blind retry. Graceful shutdown and heartbeat; queue age/failure metrics. Requeue validates current permissions and state.

## Response contract
Only R1 action `session.revoke` on authorised demo integration (real session invalidation). AI/human proposes immutable versioned target/action/parameters/digest/impact/evidence/policy version/expiry. Independent default-deny evaluation, explicit human approval + step-up, no human self-approval in team, single-user AI proposal allowed. Approval+audit+job atomic. Before external dispatch revalidate active org/app/integration, exact digest, policy/permissions/MFA/expiry, freeze, audit availability and executor lease. Bind target and destination, never arbitrary HTTP. Proposal states PROPOSED/PENDING_APPROVAL/APPROVED/REJECTED/EXPIRED/QUEUED/EXECUTING/VERIFYING/VERIFIED/FAILED/OUTCOME_UNKNOWN/CANCELLED. Request-changes makes new proposal version, invalidating prior approval. Default approval expiry 15min proposed; owner may tighten. Freeze blocks new dispatch, cannot recall already sent actions.
External adapter accepts idempotency key, revokes one exact synthetic session, returns safe execution reference; verifier proves session cannot access protected demo resource. If timeout/crash after dispatch, mark OUTCOME_UNKNOWN and reconcile read-only before any further action. Never mark success solely from HTTP 200. No arbitrary shell/SQL, deletion, account restriction or bulk response. Restore always disables executor and invalidates recovered approvals pending reconciliation. Test duplicate, stale approval, changed target, policy/role revocation, freeze, failure, timeout after successful external effect, recovery replay.
