# 01 | Product requirements
Status: baseline specification. Owner: project owner. Applies to R1 local flagship unless profile specified.

## Problem, value and target
Small SaaS teams and developers receive fragmented application logs, lack SOC staff and struggle to connect events to business impact. Existing SIEM/SOAR, log dashboards and general AI copilots are alternatives; Sentinel AI differentiates through application-aware evidence, bounded investigations and approved verified actions, not a claim of unique global capability. Universal scalable product direction; initial users are developers, startups and SaaS teams. Cloud SaaS remains a long-term distribution goal; zero additional expenditure makes local-first implementation and optional bounded cloud demo the R1 delivery profiles. Self-hosting for owner/demo is supported first; supported commercial self-hosted packaging is later. No paid billing, commercial customer promises, or unapproved collection of real telemetry.

Primary outcome: a developer connects an authorised application; a suspicious event sequence becomes an incident, AI retrieves scoped evidence and explains uncertainty, a qualified human approves a specific session revocation, the restricted executor performs and verifies it, and the audit/report survives refresh. No feature is considered complete with static sample UI only. Demo may use labelled synthetic events; the workflow itself must be real.

Personas: owner (workspaces, policies, quotas); admin (members/integrations); security manager (rules, policy and approval); analyst (triage and evidence); developer (assigned app integration and monitoring); auditor (scoped read/export); viewer (dashboard only); platform operator (service health, no implicit customer access); service identity (machine capabilities only). See PERMISSIONS for authoritative matrix.

## Feature baseline by module
P0 = local release mandatory, P1 = enhancement after mandatory scope, P2+ deferred. Previous Stage 5 identifiers are retained as groups; implement active IDs incrementally. The zero-cost profile changes delivery eligibility, not underlying controls. Every P0 group has observable outcome + failure requirement below.

| Module / prior IDs | P0 local acceptance | Later or constrained |
|---|---|---|
| WEB-01–07 | Home, product/solutions, synthetic demo, SDK/API docs, privacy/terms/security disclosure, support route; demo contains no customer data, docs match real SDK | WEB-08–10 pricing/status/blog later |
| AUTH-01–10 | Verified signup, login/logout, Google OAuth where authorised, reset, active sessions/revoke, TOTP/recovery, reauth, account settings and suspicious-login notices; expired/revoked session denied | AUTH-11–13 passkeys/SSO/SCIM; external delivery/OAuth blocked until free access |
| ORG-01–10 | Create/switch org, invite/manage, roles and app grants, transfer owner, tenant isolation, scoped service identities, deletion; last owner and cross-tenant writes denied | ORG-11–13 custom roles/departments/MSSP |
| APP-01–12 | Register/archive app, environments, scoped keys/rotation/revoke, TS SDK, Express/Next adapters, REST/webhook, test event, heartbeat and diagnostics; invalid credential cannot ingest | APP-13–17 Java/import/AWS/Wazuh/marketplace later |
| EVT-01–14 | Single/batch ingest, schema/version/redaction/idempotency, dual timestamps, durable jobs/retries/dead letters, quotas, indexed explorer, provenance and retention; ack only after commit | EVT-15–16 replay/streaming later |
| CTX-01–09 | Identities, roles, resources, criticality and policy context, versioned enrichment and freshness; missing context marked unknown | CTX-10–12 baselines/discovery/graph |
| DET-01–11 | Built-in rules, thresholds/windows/sequences/context, config/version/evidence/suppression; works without AI | DET-12–16 custom rules/simulation/advanced analytics |
| INC-01–14 | Alert dedup/correlation; auto/manual incident, severity, evidence timeline, ownership/comments/state, merge/split, false positive, closure/reopen; evidence and history preserved | INC-15–16 escalation/cross-app correlation |
| AI-01–19 | Provider adapter, auto/manual bounded investigation, restricted tools, context/RAG, structured evidence/alternatives/impact/recommendations/unknowns, cancellation, budgets, injection defence, prompt versions and review; real local inference verified separately | AI-20–22 broader models/agents; local inference promoted to P0 due budget |
| COP-01–04 | Incident-scoped copilot explanations, evidence questions and guidance; cannot grant rights | COP-05–09 persistent history/workspace search/advanced |
| POL-01–11 | Org/app restrictions, capability allowlist, risk and default-deny authorisation, mandatory approval, prohibition, version, separation of duties, audit, freeze | POL-12–14 simulation/builder/autonomous actions |
| RES-01–13 | Proposal/impact, approve/reject/changes/expiry, recheck, restricted adapter, real demo session revoke, idempotency/verify/failure/history/recovery guidance; no unapproved or stale action executes | RES-14–17 other adapters/playbooks/autonomous containment |
| THR-01–05 | Curated versioned security guidance, MITRE references, approved playbooks, provenance/freshness | THR-06–10 reputation/CVE/feeds/hunting |
| DASH-01–12 | Org/app overview, event trend, severity, open/resolved, rules, source health, investigations, approvals, filters/drilldown/response time; reconciles with scoped records | DASH-13–15 advanced dashboard/scoring |
| NOT-01–09 | In-app/email, critical/investigation/approval/health notices, preferences, dedup/retries/delivery | NOT-10–13 digests/chat/on-call; real external email conditional |
| REP-01–09 | Structured timeline and versioned report, notes/resolution, PDF/JSON export, access, integrity, redaction; missing evidence disclosed | REP-10–13 scheduled/branded/compliance/forensics |
| AUD-01–13 | Identity/member/key/rule/AI/policy/response audit, tamper evidence, retention/export/delete, provider sharing and support audit | AUD-14–15 compliance mappings/residency/legal hold expansion; applicable law mandatory |
| BILL-01–07 | Usage ledger, event/AI/storage limits, warnings, plan assignment; concurrent requests cannot bypass caps | BILL-08–12 paid checkout/usage billing excluded under ₹0 |
| ADM-01–11 | Separate privileged portal, org lifecycle/suspension, usage/health/jobs, flags, abuse controls, scoped support, audit, model availability | ADM-12–13 subscription/support ticket expansion |
| OPS-01–16 | CI/CD, isolated environments, secrets, migrations, health/logs/tracing, backups/restore/rollback, scanning/security/load/AI evals, runbooks/alerts | OPS-17–19 broader IaC/customer self-host distribution/multi-region |

For each implementation task expand only relevant IDs into Given/When/Then acceptance cases (permitted, denied, invalid, retry/failure), API and UI paths, data effects and evidence. Do not count P0 as done without its corresponding cases. No paid feature should be silently replaced with fake success.

## Scope and release
Not a complete enterprise SIEM, EDR, antivirus, network scanner, attack platform or unrestricted AI administrator. No production actions beyond allowlisted session revocation. No custom LLM training, Kubernetes, Kafka, payment processing or enterprise SSO in R1. Public demo: synthetic data, bounded access, no public unauthenticated response execution. Full local R1 uses real auth/database/queue/inference and authorised synthetic demo app. Third-party production telemetry blocked until security, operational, legal and hosting controls verified.

## Metrics (targets not results)
Local functional acceptance: zero cross-tenant data exposures and zero unauthorised consequential executions in release tests; 100% required consequential audit coverage. Proposed evaluation: detection recall >=95%, precision >=90%, claim grounding >=95%, valid output >=99% on labelled held-out fixtures; report sample counts and uncertainty. Prior SaaS 99.9% uptime, p95 500ms ingest/10s detect/60s AI and RPO 15min/RTO 4h remain aspirational customer profile, not free-demo claims. M0 measures local performance and M7 records reproducible bounded load. Prior 50 orgs/200 apps/5M events per month are scale research targets only. Start with 2 tenants, 2 apps each and small synthetic workloads.

Definition of done: acceptance tests passed, real UI/API/data linkage, error states, access and audit, target device checks, documentation updated, exact evidence. Customer launch additionally requires independent review, relevant privacy/regulatory assessment, capacity and recovery proof. Owner approves material scope changes; agent chooses reversible defaults.
