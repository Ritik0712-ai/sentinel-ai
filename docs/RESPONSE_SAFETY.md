# Sentinel AI 3.0 — Endpoint Response Safety & Governance

## Default-Deny & Allowlisted Actions Only
Sentinel AI 3.0 **never** executes arbitrary shell commands, arbitrary scripts, or unapproved host modifications. Endpoint response proposals (`endpoint.response_proposals`) are restricted to a strict typed allowlist:

- **Guided Recommendations (no host mutation):** `review_service`, `review_process`, `review_firewall`, `update_package`, `review_file`, `restore_baseline`.
- **Synthetic Lab Actions Only:** `lab_stop_test_process`, `lab_quarantine_test_file` — permitted **only** when `execution_mode = 'synthetic_lab'` AND `target_ref` starts with `lab:`. Any attempt to target a real PID or filesystem path is rejected with `403 unsafe_target_blocked`.

## Mandatory Safeguards
1. **Dry-Run Preview:** Every proposal generates an immutable `dry_run_preview` explaining the exact scope before approval.
2. **Expiring Approvals:** Proposals expire automatically after 15 minutes (`expires_at`).
3. **Human-Derived Provenance:** Human-facing API endpoints always derive `proposer_kind = 'human'` and `proposer_id` from the authenticated session; AI recommendations cannot self-approve or execute.
4. **Separation of Duties:** Approval requires `response.approve` (`owner` or `security_manager` with TOTP MFA) from a **different** user than `proposer_id`. In single-operator local installations where no second approver exists, proposals automatically remain in `recommendation_only` mode rather than weakening separation of duties.
5. **Audit Trail:** Every proposal, approval, denial, and rejection is appended to the hash-chained `core.audit_records` ledger.
