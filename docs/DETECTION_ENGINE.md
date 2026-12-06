# 11 | Telemetry, detection and incident logic

Security events OCSF-informed internal v1; not full OCSF compliance. Contract in API. Supported types: authentication.success/failure/mfa_challenge; authorization.denied/role_changed/permission_changed; account.created/suspended/recovered; session.created/expired/revoked; api.rate_limit_exceeded/access_denied; resource.accessed/modified/bulk_export; administration.configuration_changed/policy_changed; integration.heartbeat/delivery_failure. Source-reported facts distinguished from verified source identity and platform-derived findings. No customer event can impersonate authoritative platform approvals/audits. Required event_id/schema_version/occurred_at/type/outcome; optional validated actor/resource/context/attributes/source severity. Server derives scope, received_at, version and digest. Reject unknown fields or unsafe data per schema; redact credentials at SDK + API. Bound clock skew; preserve late events, do not silently rewrite times.

Pipeline: durable acceptance -> normalise/context enrich -> evaluate enabled immutable rule versions -> persist match with deterministic key -> dedup alert -> correlate incident in same tenant/app/env -> schedule eligible investigation. Preserve evidence references, threshold/context versions, occurrence/receipt timestamps. Use SQL aggregation/typed TypeScript rule predicates; no LLM in ingestion/detection path. No custom arbitrary executable rule text in R1. Rules can be enabled/disabled, threshold and severity edited (new version), time-limited suppression with reason/expiry and audit. Missing context = unknown, not hostile. Configuration changes do not rewrite old matches.

## Initial rule catalogue (proposed defaults, tune with fixtures)
| ID | Evidence condition | Severity / ambiguity |
|---|---|---|
| RULE-01 | >=5 auth failures for same identity in 10 min | medium; user mistakes |
| RULE-02 | success follows repeated failures within 15 min | high; account recovery possible |
| RULE-03 | success from context not in known approved baseline | medium; missing baseline => unknown, travel/VPN possible |
| RULE-04 | role assignment adds privileged role outside declared expected context | high; approved admin change possible |
| RULE-05 | sensitive permission changed | high; change approval context |
| RULE-06 | >=10 denials for same actor in 10 min | medium; client bug |
| RULE-07 | request counts exceed configured per-actor window | medium; legitimate load |
| RULE-08 | >=5 rate-limit events in 10 min | medium; retry loop |
| RULE-09 | sensitive resource access conflicts with declared expected role/context | high; stale permission unknown |
| RULE-10 | bulk export threshold exceeded or source reports export | high; scheduled export possible |
| RULE-11 | administrative action outside declared approved context | high; maintenance possible |
| RULE-12 | source-reported configuration weakening against versioned policy | high; verify source state |
| RULE-13 | correlated suspicious authentication + sensitive change signals for same actor within 30 min | critical candidate; not confirmed compromise |
| RULE-14 | correlated unexpected privileged assignment + sensitive access/denial | critical candidate; legitimate admin work possible |
| RULE-15 | expected heartbeat absent past configured grace (default 3 intervals) | medium; integration outage, not evidence of attack |

All thresholds adjustable within validated ranges. Create labelled positive, negative, exact boundary, duplicate, late/out-of-order and stale context cases per rule. Match uniqueness scoped by rule version + canonical evidence/window/actor; avoid duplicate incident creation via transactional correlation and unique keys. Correlate by actor/resource/rule family, bounded window (start 30min), app/env; concurrent processing serialise or lock group. Never merge across tenants/environments. Analyst merge/split records history; close/dismiss requires rationale, reopen on justified new evidence. Late records within replay window trigger bounded re-evaluation; mark old investigation stale if evidence changes. Suppression doesn't delete evidence or conceal coverage gaps.

Incident lifecycle detected -> triaged -> investigating -> response pending -> responding -> resolved; false-positive/benign closure with rationale, reopen permitted; investigation and response states independent. Auto AI trigger for eligible correlated incidents only; budget exhaustion surfaces pending/no AI. Dashboard measures event/alert/incident counts separately. Tests compare labelled expected matches, evidence and false positives; evaluate recall/precision on held-out scenarios, not general threat coverage.
