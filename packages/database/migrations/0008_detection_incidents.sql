-- M3: context snapshots, deterministic detection rules/configs/suppressions, matches, alerts, incidents.
CREATE SCHEMA IF NOT EXISTS incidents;
GRANT USAGE ON SCHEMA incidents TO sentinel_app;

CREATE TABLE core.context_snapshots (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL,
  application_id uuid NOT NULL,
  environment_id uuid NOT NULL,
  version integer NOT NULL CHECK (version > 0),
  known_actors jsonb NOT NULL DEFAULT '[]'::jsonb,
  sensitive_resources jsonb NOT NULL DEFAULT '[]'::jsonb,
  approved_ips jsonb NOT NULL DEFAULT '[]'::jsonb,
  expected_policies jsonb NOT NULL DEFAULT '{}'::jsonb,
  effective_at timestamptz NOT NULL DEFAULT now(),
  created_by text NOT NULL REFERENCES identity."user"(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, application_id, environment_id, version),
  FOREIGN KEY (organisation_id, application_id) REFERENCES core.applications (organisation_id, id),
  FOREIGN KEY (organisation_id, environment_id) REFERENCES core.environments (organisation_id, id)
);

-- Global read-only rule catalogue (seeded below)
CREATE TABLE incidents.detection_rules (
  id text PRIMARY KEY,
  version integer NOT NULL DEFAULT 1,
  name text NOT NULL,
  description text NOT NULL,
  default_severity text NOT NULL CHECK (default_severity IN ('low','medium','high','critical')),
  default_threshold integer NOT NULL CHECK (default_threshold >= 1),
  window_minutes integer NOT NULL CHECK (window_minutes >= 1)
);

INSERT INTO incidents.detection_rules (id, name, description, default_severity, default_threshold, window_minutes) VALUES
  ('RULE-01', 'Repeated auth failures', '>= threshold authentication failures for same identity in window', 'medium', 5, 10),
  ('RULE-02', 'Success after repeated failures', 'authentication success follows repeated failures within 15 min', 'high', 3, 15),
  ('RULE-03', 'Auth from unapproved context', 'authentication success from IP/context not in approved baseline', 'medium', 1, 10),
  ('RULE-04', 'Unexpected privileged role assignment', 'role assignment adds privileged role outside expected context', 'high', 1, 10),
  ('RULE-05', 'Sensitive permission changed', 'authorization permission changed', 'high', 1, 10),
  ('RULE-06', 'Repeated authorization denials', '>= threshold denials for same actor in window', 'medium', 10, 10),
  ('RULE-07', 'Request burst', 'request/event counts exceed per-actor window threshold', 'medium', 50, 5),
  ('RULE-08', 'Repeated rate-limit exceeded', '>= threshold rate-limit events in window', 'medium', 5, 10),
  ('RULE-09', 'Sensitive resource access conflict', 'sensitive resource access conflicts with expected role/context', 'high', 1, 10),
  ('RULE-10', 'Bulk export detected', 'resource.bulk_export or export threshold exceeded', 'high', 1, 15),
  ('RULE-11', 'Unapproved administrative action', 'administrative change outside declared approved context', 'high', 1, 10),
  ('RULE-12', 'Source policy weakening', 'source-reported configuration/policy weakening', 'high', 1, 10),
  ('RULE-13', 'Correlated auth + sensitive change', 'suspicious auth + sensitive change for same actor in 30 min', 'critical', 1, 30),
  ('RULE-14', 'Correlated privilege + access/denial', 'unexpected privileged assignment + sensitive access/denial', 'critical', 1, 30),
  ('RULE-15', 'Integration heartbeat absent', 'expected heartbeat absent past configured grace', 'medium', 3, 15);

CREATE TABLE incidents.rule_configurations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  environment_id uuid NOT NULL,
  rule_id text NOT NULL REFERENCES incidents.detection_rules(id),
  enabled boolean NOT NULL DEFAULT true,
  severity text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  threshold integer NOT NULL CHECK (threshold >= 1),
  window_minutes integer NOT NULL CHECK (window_minutes >= 1),
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, id),
  UNIQUE (organisation_id, environment_id, rule_id),
  FOREIGN KEY (organisation_id, environment_id) REFERENCES core.environments (organisation_id, id)
);

CREATE TABLE incidents.rule_suppressions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL,
  rule_configuration_id uuid NOT NULL,
  actor_id text,
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 3 AND 500),
  expires_at timestamptz NOT NULL,
  created_by text NOT NULL REFERENCES identity."user"(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organisation_id, rule_configuration_id) REFERENCES incidents.rule_configurations (organisation_id, id)
);

CREATE TABLE incidents.detection_matches (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  application_id uuid NOT NULL,
  environment_id uuid NOT NULL,
  rule_id text NOT NULL REFERENCES incidents.detection_rules(id),
  rule_version integer NOT NULL,
  match_key text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  actor_id text,
  evidence_event_ids uuid[] NOT NULL,
  context_version integer,
  suppressed boolean NOT NULL DEFAULT false,
  matched_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, id),
  UNIQUE (organisation_id, rule_id, rule_version, match_key)
);

CREATE TABLE incidents.alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  application_id uuid NOT NULL,
  environment_id uuid NOT NULL,
  rule_id text NOT NULL,
  match_id uuid NOT NULL,
  correlation_key text NOT NULL,
  title text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','correlated','suppressed','closed')),
  actor_id text,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, id),
  UNIQUE (organisation_id, match_id),
  FOREIGN KEY (organisation_id, match_id) REFERENCES incidents.detection_matches (organisation_id, id)
);

CREATE TABLE incidents.incidents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  application_id uuid NOT NULL,
  environment_id uuid NOT NULL,
  correlation_key text,
  title text NOT NULL CHECK (char_length(title) BETWEEN 2 AND 200),
  severity text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  status text NOT NULL DEFAULT 'detected' CHECK (status IN ('detected','triaged','investigating','response_pending','responding','resolved','false_positive','benign')),
  classification text,
  closure_rationale text,
  assignee_id text REFERENCES identity."user"(id),
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, id)
);
CREATE UNIQUE INDEX incidents_open_corr_idx ON incidents.incidents (organisation_id, environment_id, correlation_key)
  WHERE correlation_key IS NOT NULL AND status NOT IN ('resolved','false_positive','benign');
CREATE INDEX incidents_org_status_idx ON incidents.incidents (organisation_id, status, severity, updated_at DESC);

CREATE TABLE incidents.incident_alerts (
  organisation_id uuid NOT NULL,
  incident_id uuid NOT NULL,
  alert_id uuid NOT NULL,
  PRIMARY KEY (incident_id, alert_id),
  FOREIGN KEY (organisation_id, incident_id) REFERENCES incidents.incidents (organisation_id, id),
  FOREIGN KEY (organisation_id, alert_id) REFERENCES incidents.alerts (organisation_id, id)
);

CREATE TABLE incidents.incident_status_history (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL,
  incident_id uuid NOT NULL,
  actor_id text NOT NULL,
  from_status text,
  to_status text NOT NULL,
  note text,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organisation_id, incident_id) REFERENCES incidents.incidents (organisation_id, id)
);

CREATE TABLE incidents.incident_comments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL,
  incident_id uuid NOT NULL,
  author_id text NOT NULL REFERENCES identity."user"(id),
  body text NOT NULL CHECK (char_length(body) BETWEEN 1 AND 4000),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organisation_id, incident_id) REFERENCES incidents.incidents (organisation_id, id)
);

CREATE TABLE incidents.incident_relationships (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL,
  source_incident_id uuid NOT NULL,
  target_incident_id uuid NOT NULL,
  relation text NOT NULL CHECK (relation IN ('merged_into','split_from')),
  created_by text NOT NULL REFERENCES identity."user"(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organisation_id, source_incident_id) REFERENCES incidents.incidents (organisation_id, id),
  FOREIGN KEY (organisation_id, target_incident_id) REFERENCES incidents.incidents (organisation_id, id)
);

-- RLS on all tenant-owned M3 tables
ALTER TABLE core.context_snapshots ENABLE ROW LEVEL SECURITY; ALTER TABLE core.context_snapshots FORCE ROW LEVEL SECURITY;
ALTER TABLE incidents.rule_configurations ENABLE ROW LEVEL SECURITY; ALTER TABLE incidents.rule_configurations FORCE ROW LEVEL SECURITY;
ALTER TABLE incidents.rule_suppressions ENABLE ROW LEVEL SECURITY; ALTER TABLE incidents.rule_suppressions FORCE ROW LEVEL SECURITY;
ALTER TABLE incidents.detection_matches ENABLE ROW LEVEL SECURITY; ALTER TABLE incidents.detection_matches FORCE ROW LEVEL SECURITY;
ALTER TABLE incidents.alerts ENABLE ROW LEVEL SECURITY; ALTER TABLE incidents.alerts FORCE ROW LEVEL SECURITY;
ALTER TABLE incidents.incidents ENABLE ROW LEVEL SECURITY; ALTER TABLE incidents.incidents FORCE ROW LEVEL SECURITY;
ALTER TABLE incidents.incident_alerts ENABLE ROW LEVEL SECURITY; ALTER TABLE incidents.incident_alerts FORCE ROW LEVEL SECURITY;
ALTER TABLE incidents.incident_status_history ENABLE ROW LEVEL SECURITY; ALTER TABLE incidents.incident_status_history FORCE ROW LEVEL SECURITY;
ALTER TABLE incidents.incident_comments ENABLE ROW LEVEL SECURITY; ALTER TABLE incidents.incident_comments FORCE ROW LEVEL SECURITY;
ALTER TABLE incidents.incident_relationships ENABLE ROW LEVEL SECURITY; ALTER TABLE incidents.incident_relationships FORCE ROW LEVEL SECURITY;

CREATE POLICY ctx_all ON core.context_snapshots FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY rc_all ON incidents.rule_configurations FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY rs_all ON incidents.rule_suppressions FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY dm_all ON incidents.detection_matches FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY al_all ON incidents.alerts FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY inc_all ON incidents.incidents FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY ia_all ON incidents.incident_alerts FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY ish_all ON incidents.incident_status_history FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY ic_all ON incidents.incident_comments FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY ir_all ON incidents.incident_relationships FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());

GRANT SELECT ON incidents.detection_rules TO sentinel_app;
GRANT SELECT, INSERT, UPDATE ON core.context_snapshots, incidents.rule_configurations, incidents.rule_suppressions,
  incidents.detection_matches, incidents.alerts, incidents.incidents, incidents.incident_alerts,
  incidents.incident_status_history, incidents.incident_comments, incidents.incident_relationships TO sentinel_app;
