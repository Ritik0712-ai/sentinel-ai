-- Fix workspace/project deletion (HTTP 500 / 42501 insufficient_privilege) while preserving
-- core.audit_records append-only immutability. All 3 tables enforce FORCE ROW LEVEL SECURITY.

grant delete on
  incidents.behaviour_baselines,
  operations.integration_usage_daily,
  security.posture_snapshots
to sentinel_app;
