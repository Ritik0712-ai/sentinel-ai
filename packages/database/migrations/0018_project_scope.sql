-- Browser workspace requests get a second scope inside the tenant boundary.
-- Workers and machine receivers keep their separately checked tenant/credential contexts.
CREATE FUNCTION core.project_permitted(org_id uuid, project_id uuid) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE current_setting('app.project_scope', true)
    WHEN 'none' THEN false
    WHEN 'grants' THEN EXISTS (
      SELECT 1
      FROM core.application_grants g
      JOIN core.memberships m ON m.organisation_id = g.organisation_id AND m.id = g.membership_id
      WHERE g.organisation_id = org_id AND g.application_id = project_id AND g.status = 'active'
        AND m.user_id = core.current_user_id() AND m.status = 'active'
    )
    ELSE true
  END
$$;
REVOKE ALL ON FUNCTION core.project_permitted(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION core.project_permitted(uuid, uuid) TO sentinel_app;

CREATE FUNCTION core.project_scope_limited() RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(current_setting('app.project_scope', true), '') IN ('grants', 'none')
$$;
REVOKE ALL ON FUNCTION core.project_scope_limited() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION core.project_scope_limited() TO sentinel_app;

-- Intentionally use restrictive policies so the existing tenant predicates also apply.
DO $$
DECLARE r record;
BEGIN
  FOR r IN SELECT * FROM (VALUES
    ('core.environments', 'core.project_permitted(organisation_id, application_id)'),
    ('core.context_snapshots', 'core.project_permitted(organisation_id, application_id)'),
    ('core.integrations', 'core.project_permitted(organisation_id, application_id)'),
    ('telemetry.security_events', 'core.project_permitted(organisation_id, application_id)'),
    ('incidents.detection_matches', 'core.project_permitted(organisation_id, application_id)'),
    ('incidents.alerts', 'core.project_permitted(organisation_id, application_id)'),
    ('incidents.incidents', 'core.project_permitted(organisation_id, application_id)'),
    ('core.integration_health', 'NOT core.project_scope_limited() OR EXISTS (SELECT 1 FROM core.integrations i WHERE i.organisation_id = integration_health.organisation_id AND i.id = integration_health.integration_id)'),
    ('core.integration_credentials', 'NOT core.project_scope_limited() OR EXISTS (SELECT 1 FROM core.integrations i WHERE i.organisation_id = integration_credentials.organisation_id AND i.id = integration_credentials.integration_id)'),
    ('telemetry.event_receipts', 'NOT core.project_scope_limited() OR EXISTS (SELECT 1 FROM core.integrations i WHERE i.organisation_id = event_receipts.organisation_id AND i.id = event_receipts.integration_id)'),
    ('incidents.incident_alerts', 'NOT core.project_scope_limited() OR (EXISTS (SELECT 1 FROM incidents.incidents i WHERE i.organisation_id = incident_alerts.organisation_id AND i.id = incident_alerts.incident_id) AND EXISTS (SELECT 1 FROM incidents.alerts a WHERE a.organisation_id = incident_alerts.organisation_id AND a.id = incident_alerts.alert_id))'),
    ('incidents.incident_status_history', 'NOT core.project_scope_limited() OR EXISTS (SELECT 1 FROM incidents.incidents i WHERE i.organisation_id = incident_status_history.organisation_id AND i.id = incident_status_history.incident_id)'),
    ('incidents.incident_comments', 'NOT core.project_scope_limited() OR EXISTS (SELECT 1 FROM incidents.incidents i WHERE i.organisation_id = incident_comments.organisation_id AND i.id = incident_comments.incident_id)'),
    ('incidents.incident_relationships', 'NOT core.project_scope_limited() OR (EXISTS (SELECT 1 FROM incidents.incidents i WHERE i.organisation_id = incident_relationships.organisation_id AND i.id = incident_relationships.source_incident_id) AND EXISTS (SELECT 1 FROM incidents.incidents i WHERE i.organisation_id = incident_relationships.organisation_id AND i.id = incident_relationships.target_incident_id))'),
    ('intelligence.investigations', 'NOT core.project_scope_limited() OR EXISTS (SELECT 1 FROM incidents.incidents i WHERE i.organisation_id = investigations.organisation_id AND i.id = investigations.incident_id)'),
    ('intelligence.investigation_reports', 'NOT core.project_scope_limited() OR EXISTS (SELECT 1 FROM incidents.incidents i WHERE i.organisation_id = investigation_reports.organisation_id AND i.id = investigation_reports.incident_id)'),
    ('intelligence.investigation_tool_calls', 'NOT core.project_scope_limited() OR EXISTS (SELECT 1 FROM intelligence.investigations i WHERE i.organisation_id = investigation_tool_calls.organisation_id AND i.id = investigation_tool_calls.investigation_id)'),
    ('governance.response_proposals', 'NOT core.project_scope_limited() OR EXISTS (SELECT 1 FROM incidents.incidents i WHERE i.organisation_id = response_proposals.organisation_id AND i.id = response_proposals.incident_id)'),
    ('governance.response_approvals', 'NOT core.project_scope_limited() OR EXISTS (SELECT 1 FROM governance.response_proposals p WHERE p.organisation_id = response_approvals.organisation_id AND p.id = response_approvals.proposal_id)'),
    ('governance.response_executions', 'NOT core.project_scope_limited() OR EXISTS (SELECT 1 FROM governance.response_proposals p WHERE p.organisation_id = response_executions.organisation_id AND p.id = response_executions.proposal_id)'),
    ('operations.reports', 'NOT core.project_scope_limited() OR EXISTS (SELECT 1 FROM incidents.incidents i WHERE i.organisation_id = reports.organisation_id AND i.id = reports.incident_id)'),
    ('operations.domain_changes', 'NOT core.project_scope_limited()'),
    ('operations.job_outbox', 'NOT core.project_scope_limited() OR (job_type = ''investigation.run'' AND EXISTS (SELECT 1 FROM intelligence.investigations i WHERE i.organisation_id = job_outbox.organisation_id AND i.id::text = job_outbox.payload->>''investigation_id''))')
  ) AS policies(relation, predicate)
  LOOP
    EXECUTE format('CREATE POLICY application_boundary ON %s AS RESTRICTIVE TO sentinel_app USING (%s) WITH CHECK (%s)', r.relation, r.predicate, r.predicate);
  END LOOP;
END $$;

CREATE POLICY rule_configuration_project_boundary ON incidents.rule_configurations AS RESTRICTIVE TO sentinel_app
  USING (NOT core.project_scope_limited() OR EXISTS (
    SELECT 1 FROM core.environments e WHERE e.organisation_id = rule_configurations.organisation_id
      AND e.id = rule_configurations.environment_id
  ));
