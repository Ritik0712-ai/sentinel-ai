# 16 | Operations, caching, monitoring and recovery

Operator is project owner until assigned. No guaranteed 24/7 human monitoring, no SLA on free service. Local profiles persist DB/storage; hosted demo explicitly shows cold start/offline/degraded coverage. Public status only verified facts. Customer use blocked pending independent review, legal and reliable infrastructure. All runbooks apply only to authorised systems.

## Observability
Pino structured logs + OpenTelemetry and internal metrics; separate customer evidence. Fields UTC timestamp, severity, env, revision, request/trace/job ID, operation, outcome/error code, minimal scoped IDs. Redact secrets/PII, no full event payload, no model hidden reasoning; private source maps. Local bounded rotating logs, no paid external tracker; optional free sanitised tracker only after terms/caps. Liveness process-only, readiness checks critical DB/queue with timeout; detailed status operator only. Worker heartbeat and integration coverage independent. Safe synthetic core journey on staging manually or within legitimate free limits, never artificial keep-alive. Controlled alert exercise confirms recipient/runbook and redaction.

| Signal | Proposed initial trigger | Owner/action |
|---|---|---|
| API errors / p95 | >5% over 5min / >750ms under defined load | operator inspect trace, DB and revision |
| worker heartbeat / queue age | missing 3 intervals / oldest >60s | operator inspect jobs and lease; report delayed detection |
| source heartbeat | missing 3 configured intervals | app owner inspect SDK/key/network, mark degraded |
| AI failures / budget | repeated failures / 80% cap warning, 100% deny | operator check local model/free quota; deterministic monitoring continues |
| DB/storage quota | 50% warn, 75% optional block, 90% ingestion block | operator apply approved retention or pause; no billing upgrade |
| response unknown / unsafe | any unknown or suspected unapproved execution | freeze, verify state, reconcile, investigate |
| security denial/anomaly | repeated denied privileged operations | operator review scope/audit, contain suspected compromise |
| backup freshness | missed scheduled backup | operator check protected storage, run restore drill |

## Caching
Public content/assets only CDN cache; fingerprint static assets long TTL, public docs short version-aware TTL; private API/HTML no-store as appropriate, no shared CDN. TanStack Query scoped key includes org/user or permissions/app/env/filter/version; clear on logout/switch/revocation, SSE invalidate affected resource, poll fallback, show last refreshed. Context cache version-bound, authorisation authoritative not cached for sensitive operations. RAG cache keyed tenant+ACL+doc/model version, invalidate revocation/deletion. Never cache secrets/approvals in general cache. Test headers, stale updates and two-tenant access; introduce additional cache only after measured need.

## Runbooks (initial procedures, rehearse and replace with exact commands)
| Trigger | Containment / diagnosis | Recovery and proof |
|---|---|---|
| Deploy/migration failure | stop promotion, check revision/schema/error, freeze responses if impact | compatible previous image or reviewed roll-forward, verify smoke/health and data; no blind rollback |
| DB/queue outage | reject uncommitted ingestion, report gap, stop workers from unsafe claims | restore connection, inspect durable receipts/jobs, reconcile; verify no false ack/duplicate effects |
| AI/RAG unavailable | pause AI, deterministic rules continue, explicit incomplete | verify model config/permissions/budget, rerun eligible runs within cap |
| Credential compromise | revoke scope, freeze relevant integration/response, preserve audit | rotate in approved store, test old denied/new works, assess exposure |
| Cross-tenant exposure / admin compromise | stop affected access, freeze responses, revoke sessions/privileges, preserve evidence | identify affected tenants/time/records, fix root cause, independent regression, applicable notifications |
| Prompt injection/AI guardrail failure | pause affected AI/tools, freeze response if needed | inspect redacted evidence, correct scope/guard, run adversarial regression, review reports |
| Unknown external response | freeze relevant target, no blind repeat | authorised verifier checks state, reconcile outcome, require fresh approval if necessary |
| Dependency compromise | stop release/affected service, preserve build provenance | remove/upgrade verified dependency, rotate affected secrets, rebuild/scan/retest |
| Resource exhaustion | throttle before acceptance, mark coverage degraded | inspect quota/fairness, authorised retention or stop optional work; never upgrade paid |
| Storage/email failure | defer affected jobs, keep dashboard | restore adapter, reconcile object/delivery status, bounded retry |
| Backup/restoration failure | prevent customer launch, preserve existing copies | restore isolated DB/storage with compatible artifact, validate integrity/ACL/keys, measure RPO/RTO |

Backup local: encrypted PostgreSQL logical backup plus private objects, key recovery material separately protected, config/immutable image revision; use existing authorised independent disk, proposed daily backup and 7 rotating copies if capacity, actual schedule recorded. No assumption of point-in-time recovery free tier. Local initial RPO <=24h/RTO <=4h targets only after drills; earlier 15min RPO requires stronger proven setup, customer gate remains. Restore isolated environment, disable all consequential execution outside restored DB (runtime config), invalidate old approvals/leases, reconcile external effects before enabling, verify two tenants/core path/data/objects/keys, record measured point/time. No destructive restore to active DB without owner authorisation. Disaster drill before release and after material recovery changes. If independent disk unavailable, mark blocker, no claim of resilience.

Incident response: declare lead/impact/time, preserve minimal evidence, contain, investigate/root cause, eradicate, restore and verify, communicate to authorised users and authorities as applicable, record timeline and follow-ups. Owner determines legal notification obligations before customer launch; no automatic external reporting without authority. Review alerts/dependencies/quotas/backup regularly when operating. Final handoff URL or local address, exact revision, commands/evidence, monitoring ownership, recovery, gaps and limits. Cache, alerts, quota and operations design based on playbook pp.32–38.
