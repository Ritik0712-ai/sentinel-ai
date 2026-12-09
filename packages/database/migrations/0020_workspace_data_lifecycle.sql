-- Owner-only deletion context. Normal API work retains its existing row-level policies.
CREATE FUNCTION core.workspace_deletion_allowed(org_id uuid) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT org_id = core.current_org() AND current_setting('app.workspace_deletion', true) = '1'
    AND EXISTS (
      SELECT 1 FROM core.memberships m
      WHERE m.organisation_id = org_id AND m.user_id = core.current_user_id()
        AND m.role = 'owner' AND m.status = 'active'
    )
$$;
REVOKE ALL ON FUNCTION core.workspace_deletion_allowed(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION core.workspace_deletion_allowed(uuid) TO sentinel_app;

DO $$
DECLARE relation text;
BEGIN
  FOREACH relation IN ARRAY ARRAY[
    'core.application_grants','core.context_snapshots','core.integration_credentials','core.integration_health',
    'core.integrations','core.environments','core.applications','core.invitations','core.memberships',
    'telemetry.event_processing_state','telemetry.event_receipts','telemetry.security_events',
    'incidents.rule_configurations','incidents.rule_suppressions','incidents.detection_matches','incidents.alerts',
    'incidents.incident_alerts','incidents.incident_comments','incidents.incident_relationships',
    'incidents.incident_status_history','incidents.incidents',
    'intelligence.investigation_tool_calls','intelligence.investigation_reports','intelligence.investigations',
    'intelligence.copilot_messages','intelligence.copilot_threads','intelligence.knowledge_documents',
    'governance.response_approvals','governance.response_executions','governance.response_proposals',
    'governance.automation_freezes','governance.policy_versions','governance.security_policies','governance.retention_policies',
    'operations.job_outbox','operations.domain_changes','operations.reports','operations.notifications',
    'operations.email_deliveries','operations.usage_quotas'
  ]
  LOOP
    EXECUTE format('GRANT DELETE ON %s TO sentinel_app', relation);
    EXECUTE format('CREATE POLICY workspace_delete ON %s FOR DELETE TO sentinel_app USING (core.workspace_deletion_allowed(organisation_id))', relation);
  END LOOP;
END $$;

-- These records are normally private to the recipient, conversation owner or dispatcher.
CREATE POLICY workspace_delete_read ON operations.notifications FOR SELECT TO sentinel_app
  USING (core.workspace_deletion_allowed(organisation_id));
CREATE POLICY workspace_delete_read ON operations.email_deliveries FOR SELECT TO sentinel_app
  USING (core.workspace_deletion_allowed(organisation_id));
CREATE POLICY workspace_delete_read ON intelligence.copilot_threads FOR SELECT TO sentinel_app
  USING (core.workspace_deletion_allowed(organisation_id));
CREATE POLICY workspace_delete_read ON intelligence.copilot_messages FOR SELECT TO sentinel_app
  USING (core.workspace_deletion_allowed(organisation_id));

-- Accounts are shared across workspaces; retain the workspace ID for the immutable audit ledger.
ALTER TABLE core.organisations DROP CONSTRAINT organisations_status_check;
ALTER TABLE core.organisations ADD CONSTRAINT organisations_status_check
  CHECK (status IN ('active','suspended','deletion_requested','deleted'));
