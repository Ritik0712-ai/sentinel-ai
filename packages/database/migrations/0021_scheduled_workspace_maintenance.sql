CREATE POLICY maintenance_workspace_scan ON core.organisations FOR SELECT
  USING (status = 'active' AND current_setting('app.maintenance_scan', true) = '1');

-- Set the custom parameter in the function body for managed PostgreSQL roles
-- that cannot declare it as a CREATE FUNCTION option.
CREATE FUNCTION core.maintenance_workspaces() RETURNS TABLE (id uuid)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE previous_scan text := coalesce(current_setting('app.maintenance_scan', true), '');
BEGIN
  PERFORM set_config('app.maintenance_scan', '1', true);
  RETURN QUERY SELECT o.id FROM core.organisations o WHERE o.status = 'active' ORDER BY o.id;
  PERFORM set_config('app.maintenance_scan', previous_scan, true);
END
$$;
REVOKE ALL ON FUNCTION core.maintenance_workspaces() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION core.maintenance_workspaces() TO sentinel_app;

CREATE POLICY maintenance_expired_events ON telemetry.security_events FOR DELETE TO sentinel_app
  USING (organisation_id = core.current_org() AND current_setting('app.retention_maintenance', true) = '1'
    AND EXISTS (SELECT 1 FROM governance.retention_policies p WHERE p.organisation_id = security_events.organisation_id
      AND security_events.received_at < now() - make_interval(days => p.telemetry_days)));

CREATE POLICY maintenance_expired_reports ON operations.reports FOR DELETE TO sentinel_app
  USING (organisation_id = core.current_org() AND current_setting('app.retention_maintenance', true) = '1'
    AND expires_at <= now());

CREATE INDEX events_org_received_at_idx ON telemetry.security_events (organisation_id, received_at, id);
CREATE INDEX reports_org_expires_at_idx ON operations.reports (organisation_id, expires_at, id);
CREATE INDEX receipts_org_expires_at_idx ON telemetry.event_receipts (organisation_id, expires_at, id);

-- Earlier FOR ALL policies cover reads and writes. A hard-delete grant must
-- not turn those policies into additional deletion paths.
DO $$
DECLARE relation text;
BEGIN
  FOREACH relation IN ARRAY ARRAY[
    'core.application_grants','core.context_snapshots','core.integration_credentials','core.integration_health',
    'core.integrations','core.environments','core.applications','core.invitations','core.memberships',
    'incidents.rule_configurations','incidents.rule_suppressions','incidents.detection_matches','incidents.alerts',
    'incidents.incident_alerts','incidents.incident_comments','incidents.incident_relationships',
    'incidents.incident_status_history','incidents.incidents',
    'intelligence.investigation_tool_calls','intelligence.investigation_reports','intelligence.investigations',
    'governance.response_approvals','governance.response_executions','governance.response_proposals',
    'governance.automation_freezes','governance.policy_versions','governance.security_policies','governance.retention_policies',
    'operations.job_outbox','operations.domain_changes','operations.notifications','operations.email_deliveries',
    'operations.usage_quotas'
  ]
  LOOP
    EXECUTE format('CREATE POLICY hard_delete_boundary ON %s AS RESTRICTIVE FOR DELETE TO sentinel_app USING (core.workspace_deletion_allowed(organisation_id))', relation);
  END LOOP;
END $$;

CREATE POLICY receipts_delete_boundary ON telemetry.event_receipts AS RESTRICTIVE FOR DELETE TO sentinel_app
  USING (core.workspace_deletion_allowed(organisation_id) OR (
    organisation_id = core.current_org() AND current_setting('app.retention_maintenance', true) = '1'
    AND expires_at <= now() AND status IN ('processed','failed')
  ));

CREATE POLICY event_state_delete_boundary ON telemetry.event_processing_state AS RESTRICTIVE FOR DELETE TO sentinel_app
  USING (core.workspace_deletion_allowed(organisation_id) OR (
    organisation_id = core.current_org() AND current_setting('app.retention_maintenance', true) = '1'
    AND EXISTS (
      SELECT 1 FROM telemetry.security_events e JOIN governance.retention_policies p ON p.organisation_id = e.organisation_id
      WHERE e.organisation_id = event_processing_state.organisation_id AND e.id = event_processing_state.event_id
        AND e.received_at < now() - make_interval(days => p.telemetry_days)
    )
  ));

CREATE POLICY report_delete_boundary ON operations.reports AS RESTRICTIVE FOR DELETE TO sentinel_app
  USING (core.workspace_deletion_allowed(organisation_id) OR (
    organisation_id = core.current_org() AND current_setting('app.retention_maintenance', true) = '1' AND expires_at <= now()
  ));
