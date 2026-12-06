# Sentinel AI | Antigravity specification pack

Version 0.1 • 6 December 2026 • Specification baseline, not implemented software.

AI-native application security operations for developers and small SaaS teams, with an eventual universal platform. Detect. Understand. Respond. Zero additional spend overrides earlier paid infrastructure selections. Full local flagship and conditional free cloud demo are distinct deliverables; production customer availability is not guaranteed.

## Start
1. Extract this archive into an empty project folder or merge these files into an authorised existing repo without overwriting existing work.
2. Open the repository root in Antigravity. Confirm AGENTS.md is discovered. Select Gemini or Claude using existing free/included allowance; never enable additional paid usage.
3. Paste MASTER_BUILD_PROMPT.md. The agent starts M0, using the checkpoint to resume later. Do not attach all docs to each chat.
4. After M0, use actual scripts recorded by the agent. There is no application code or executable setup command yet. The desired command names are in CODE_STYLE.md.

## Authoritative documents (generation/dependency order)
| File under docs/ | Owner of | Reads first |
|---|---|---|
| PRD.md | scope/requirements | AGENTS |
| UX_FLOWS.md | navigation/journeys | PRD, PERMISSIONS |
| DESIGN_SYSTEM.md | visual system | UX |
| ARCHITECTURE.md | boundaries | PRD, budget |
| DATABASE.md | data invariants | architecture, permissions |
| API.md | transport contract | architecture, database, permissions |
| AUTHENTICATION.md | identity lifecycle | architecture |
| PERMISSIONS.md | permission decisions | PRD, authentication |
| SECURITY.md | security controls | architecture, permissions |
| AI_ENGINEERING.md | model/retrieval/tools | security, database |
| DETECTION_ENGINE.md | telemetry/detection | database, API |
| INTEGRATIONS_AND_JOBS.md | adapters/async | API, detection, AI |
| HOSTING_AND_BUDGET.md | cost/deployment | PRD, architecture |
| CODE_STYLE.md | conventions | architecture |
| TESTING_AND_EVALUATION.md | checks/evidence | relevant domain spec |
| OPERATIONS.md | runbooks/monitoring | hosting, security |
| DECISIONS_AND_TRACEABILITY.md | decisions and coverage | all as needed |
| IMPLEMENTATION_PLAN.md | milestone order | relevant specs |

All 18 are project-specific baseline specs. Detailed executable DDL, OpenAPI and rule fixtures are produced and reviewed per slice, not duplicated by hand before code. Exact dependencies, model size, hosting eligibility and hardware capacity are M0 checks. No implementation, deployment or security tests have been performed by this document pack. See BLOCKERS.md.
