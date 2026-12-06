-- M6/M7: notifications, reports/exports, retention policies, domain_changes SSE cursor log.
CREATE TABLE operations.notifications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  user_id text NOT NULL REFERENCES identity."user"(id) ON DELETE CASCADE,
  kind text NOT NULL,
  title text NOT NULL,
  read_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE operations.notification_preferences (
  user_id text PRIMARY KEY REFERENCES identity."user"(id) ON DELETE CASCADE,
  email_enabled boolean NOT NULL DEFAULT true,
  in_app_enabled boolean NOT NULL DEFAULT true,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE operations.reports (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  incident_id uuid,
  kind text NOT NULL CHECK (kind IN ('incident_summary','audit_export','org_data_export')),
  status text NOT NULL DEFAULT 'ready' CHECK (status IN ('pending','ready','expired')),
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_by text NOT NULL,
  expires_at timestamptz NOT NULL DEFAULT (now() + interval '7 days'),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE governance.retention_policies (
  organisation_id uuid PRIMARY KEY REFERENCES core.organisations(id),
  telemetry_days integer NOT NULL DEFAULT 30 CHECK (telemetry_days BETWEEN 1 AND 365),
  report_days integer NOT NULL DEFAULT 90 CHECK (report_days BETWEEN 7 AND 730),
  updated_by text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE operations.domain_changes (
  seq bigserial PRIMARY KEY,
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  event_type text NOT NULL,
  resource_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX domain_changes_org_seq_idx ON operations.domain_changes (organisation_id, seq);

ALTER TABLE operations.notifications ENABLE ROW LEVEL SECURITY; ALTER TABLE operations.notifications FORCE ROW LEVEL SECURITY;
ALTER TABLE operations.notification_preferences ENABLE ROW LEVEL SECURITY; ALTER TABLE operations.notification_preferences FORCE ROW LEVEL SECURITY;
ALTER TABLE operations.reports ENABLE ROW LEVEL SECURITY; ALTER TABLE operations.reports FORCE ROW LEVEL SECURITY;
ALTER TABLE governance.retention_policies ENABLE ROW LEVEL SECURITY; ALTER TABLE governance.retention_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE operations.domain_changes ENABLE ROW LEVEL SECURITY; ALTER TABLE operations.domain_changes FORCE ROW LEVEL SECURITY;

CREATE POLICY notif_all ON operations.notifications FOR ALL USING (user_id = core.current_user_id()) WITH CHECK (user_id = core.current_user_id());
CREATE POLICY np_all ON operations.notification_preferences FOR ALL USING (user_id = core.current_user_id()) WITH CHECK (user_id = core.current_user_id());
CREATE POLICY rep_all ON operations.reports FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY ret_all ON governance.retention_policies FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY dc_all ON operations.domain_changes FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());

GRANT SELECT, INSERT, UPDATE ON operations.notifications, operations.notification_preferences, operations.reports, governance.retention_policies, operations.domain_changes TO sentinel_app;
GRANT USAGE, SELECT ON SEQUENCE operations.domain_changes_seq_seq TO sentinel_app;
