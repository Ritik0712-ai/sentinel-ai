-- Step-up evidence, session activity (privileged idle timeout), applications/environments, per-app grants.
CREATE TABLE core.step_ups (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id text NOT NULL REFERENCES identity."user"(id) ON DELETE CASCADE,
  session_id text NOT NULL,
  method text NOT NULL CHECK (method IN ('totp','password')),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL
);
CREATE INDEX step_ups_lookup ON core.step_ups (user_id, session_id, expires_at DESC);

CREATE TABLE core.session_activity (
  session_id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES identity."user"(id) ON DELETE CASCADE,
  last_seen timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE core.applications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  name text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 80),
  criticality text NOT NULL DEFAULT 'medium' CHECK (criticality IN ('low','medium','high','critical')),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived')),
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_by text NOT NULL REFERENCES identity."user"(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, id),
  UNIQUE (organisation_id, name)
);
CREATE TABLE core.environments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL,
  application_id uuid NOT NULL,
  name text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 60),
  type text NOT NULL CHECK (type IN ('production','staging','development','test')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, id),
  UNIQUE (application_id, name),
  FOREIGN KEY (organisation_id, application_id) REFERENCES core.applications (organisation_id, id)
);
CREATE TABLE core.application_grants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL,
  application_id uuid NOT NULL,
  membership_id uuid NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
  granted_by text NOT NULL REFERENCES identity."user"(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (application_id, membership_id),
  FOREIGN KEY (organisation_id, application_id) REFERENCES core.applications (organisation_id, id),
  FOREIGN KEY (organisation_id, membership_id) REFERENCES core.memberships (organisation_id, id)
);

ALTER TABLE core.step_ups ENABLE ROW LEVEL SECURITY; ALTER TABLE core.step_ups FORCE ROW LEVEL SECURITY;
ALTER TABLE core.session_activity ENABLE ROW LEVEL SECURITY; ALTER TABLE core.session_activity FORCE ROW LEVEL SECURITY;
ALTER TABLE core.applications ENABLE ROW LEVEL SECURITY; ALTER TABLE core.applications FORCE ROW LEVEL SECURITY;
ALTER TABLE core.environments ENABLE ROW LEVEL SECURITY; ALTER TABLE core.environments FORCE ROW LEVEL SECURITY;
ALTER TABLE core.application_grants ENABLE ROW LEVEL SECURITY; ALTER TABLE core.application_grants FORCE ROW LEVEL SECURITY;

CREATE POLICY su_all ON core.step_ups FOR ALL USING (user_id = core.current_user_id()) WITH CHECK (user_id = core.current_user_id());
CREATE POLICY sa_all ON core.session_activity FOR ALL USING (user_id = core.current_user_id()) WITH CHECK (user_id = core.current_user_id());
CREATE POLICY app_sel ON core.applications FOR SELECT USING (organisation_id = core.current_org());
CREATE POLICY app_ins ON core.applications FOR INSERT WITH CHECK (organisation_id = core.current_org());
CREATE POLICY app_upd ON core.applications FOR UPDATE USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY env_sel ON core.environments FOR SELECT USING (organisation_id = core.current_org());
CREATE POLICY env_ins ON core.environments FOR INSERT WITH CHECK (organisation_id = core.current_org());
CREATE POLICY gr_sel ON core.application_grants FOR SELECT USING (organisation_id = core.current_org());
CREATE POLICY gr_ins ON core.application_grants FOR INSERT WITH CHECK (organisation_id = core.current_org());
CREATE POLICY gr_upd ON core.application_grants FOR UPDATE USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());

GRANT SELECT, INSERT, DELETE ON core.step_ups TO sentinel_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON core.session_activity TO sentinel_app;
GRANT SELECT, INSERT, UPDATE ON core.applications, core.application_grants TO sentinel_app;
GRANT SELECT, INSERT ON core.environments TO sentinel_app;
