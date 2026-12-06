-- M2: integrations, scoped credentials, health, telemetry receipts/events, usage quotas, durable job outbox.
CREATE SCHEMA IF NOT EXISTS telemetry;
CREATE SCHEMA IF NOT EXISTS operations;
GRANT USAGE ON SCHEMA telemetry, operations TO sentinel_app;

CREATE FUNCTION core.current_credential_digest() RETURNS text LANGUAGE sql STABLE AS
$$ SELECT NULLIF(current_setting('app.credential_digest', true), '') $$;

CREATE TABLE core.integrations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL,
  application_id uuid NOT NULL,
  environment_id uuid NOT NULL,
  name text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 80),
  source_type text NOT NULL CHECK (source_type IN ('typescript_sdk','express','nextjs','rest_api','webhook')),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','paused','revoked')),
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_by text NOT NULL REFERENCES identity."user"(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, id),
  FOREIGN KEY (organisation_id, application_id) REFERENCES core.applications (organisation_id, id),
  FOREIGN KEY (organisation_id, environment_id) REFERENCES core.environments (organisation_id, id)
);

CREATE TABLE core.integration_credentials (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL,
  integration_id uuid NOT NULL,
  key_prefix text NOT NULL,
  key_digest text NOT NULL UNIQUE,
  capabilities text[] NOT NULL DEFAULT ARRAY['ingest:events'],
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
  expires_at timestamptz,
  revoked_at timestamptz,
  created_by text NOT NULL REFERENCES identity."user"(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organisation_id, integration_id) REFERENCES core.integrations (organisation_id, id)
);

CREATE TABLE core.integration_health (
  integration_id uuid PRIMARY KEY,
  organisation_id uuid NOT NULL,
  last_receipt_at timestamptz,
  last_heartbeat_at timestamptz,
  state text NOT NULL DEFAULT 'awaiting_events' CHECK (state IN ('awaiting_events','healthy','degraded','stale')),
  events_accepted bigint NOT NULL DEFAULT 0 CHECK (events_accepted >= 0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organisation_id, integration_id) REFERENCES core.integrations (organisation_id, id)
);

CREATE TABLE telemetry.event_receipts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  integration_id uuid NOT NULL,
  external_event_id text NOT NULL,
  payload_digest text NOT NULL,
  event_id uuid NOT NULL,
  status text NOT NULL DEFAULT 'accepted' CHECK (status IN ('accepted','processed','failed')),
  received_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  UNIQUE (integration_id, external_event_id),
  UNIQUE (organisation_id, id),
  FOREIGN KEY (organisation_id, integration_id) REFERENCES core.integrations (organisation_id, id)
);

CREATE TABLE telemetry.security_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  application_id uuid NOT NULL,
  environment_id uuid NOT NULL,
  integration_id uuid NOT NULL,
  external_event_id text NOT NULL,
  schema_version text NOT NULL,
  occurred_at timestamptz NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  event_type text NOT NULL,
  outcome text NOT NULL CHECK (outcome IN ('success','failure','unknown')),
  source_severity text CHECK (source_severity IS NULL OR source_severity IN ('low','medium','high','critical')),
  actor_id text,
  actor_type text,
  resource_type text,
  resource_id text,
  attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
  normalisation_version integer NOT NULL DEFAULT 1,
  UNIQUE (organisation_id, id),
  FOREIGN KEY (organisation_id, integration_id) REFERENCES core.integrations (organisation_id, id)
);
CREATE INDEX events_org_env_time_idx ON telemetry.security_events (organisation_id, environment_id, occurred_at DESC, id);

CREATE TABLE telemetry.event_processing_state (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL,
  event_id uuid NOT NULL,
  state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','processing','processed','failed')),
  attempt integer NOT NULL DEFAULT 0 CHECK (attempt >= 0),
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  last_error_code text,
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (event_id),
  FOREIGN KEY (organisation_id, event_id) REFERENCES telemetry.security_events (organisation_id, id)
);

CREATE TABLE operations.usage_quotas (
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  period_start date NOT NULL DEFAULT (now() AT TIME ZONE 'UTC')::date,
  events_accepted integer NOT NULL DEFAULT 0 CHECK (events_accepted >= 0),
  daily_limit integer NOT NULL DEFAULT 10000 CHECK (daily_limit > 0),
  PRIMARY KEY (organisation_id, period_start)
);

CREATE TABLE operations.job_outbox (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  job_type text NOT NULL,
  payload jsonb NOT NULL,
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','processing','completed','dead_letter')),
  attempt integer NOT NULL DEFAULT 0 CHECK (attempt >= 0),
  max_attempts integer NOT NULL DEFAULT 3 CHECK (max_attempts > 0),
  fencing_token bigint NOT NULL DEFAULT 0,
  available_at timestamptz NOT NULL DEFAULT now(),
  lease_until timestamptz,
  last_error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX outbox_due_idx ON operations.job_outbox (available_at, id) WHERE status IN ('queued','processing');

-- RLS on all new tables
ALTER TABLE core.integrations ENABLE ROW LEVEL SECURITY; ALTER TABLE core.integrations FORCE ROW LEVEL SECURITY;
ALTER TABLE core.integration_credentials ENABLE ROW LEVEL SECURITY; ALTER TABLE core.integration_credentials FORCE ROW LEVEL SECURITY;
ALTER TABLE core.integration_health ENABLE ROW LEVEL SECURITY; ALTER TABLE core.integration_health FORCE ROW LEVEL SECURITY;
ALTER TABLE telemetry.event_receipts ENABLE ROW LEVEL SECURITY; ALTER TABLE telemetry.event_receipts FORCE ROW LEVEL SECURITY;
ALTER TABLE telemetry.security_events ENABLE ROW LEVEL SECURITY; ALTER TABLE telemetry.security_events FORCE ROW LEVEL SECURITY;
ALTER TABLE telemetry.event_processing_state ENABLE ROW LEVEL SECURITY; ALTER TABLE telemetry.event_processing_state FORCE ROW LEVEL SECURITY;
ALTER TABLE operations.usage_quotas ENABLE ROW LEVEL SECURITY; ALTER TABLE operations.usage_quotas FORCE ROW LEVEL SECURITY;
ALTER TABLE operations.job_outbox ENABLE ROW LEVEL SECURITY; ALTER TABLE operations.job_outbox FORCE ROW LEVEL SECURITY;

CREATE POLICY int_sel ON core.integrations FOR SELECT USING (organisation_id = core.current_org());
CREATE POLICY int_ins ON core.integrations FOR INSERT WITH CHECK (organisation_id = core.current_org());
CREATE POLICY int_upd ON core.integrations FOR UPDATE USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());

CREATE POLICY cred_sel ON core.integration_credentials FOR SELECT
  USING (organisation_id = core.current_org() OR key_digest = core.current_credential_digest());
CREATE POLICY cred_ins ON core.integration_credentials FOR INSERT WITH CHECK (organisation_id = core.current_org());
CREATE POLICY cred_upd ON core.integration_credentials FOR UPDATE USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());

CREATE POLICY hlth_all ON core.integration_health FOR ALL
  USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());

CREATE POLICY rcpt_all ON telemetry.event_receipts FOR ALL
  USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());

CREATE POLICY ev_sel ON telemetry.security_events FOR SELECT USING (organisation_id = core.current_org());
CREATE POLICY ev_ins ON telemetry.security_events FOR INSERT WITH CHECK (organisation_id = core.current_org());

CREATE POLICY eps_all ON telemetry.event_processing_state FOR ALL
  USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());

CREATE POLICY uq_all ON operations.usage_quotas FOR ALL
  USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());

CREATE POLICY ob_all ON operations.job_outbox FOR ALL
  USING (organisation_id = core.current_org() OR current_setting('app.worker_claim', true) = '1')
  WITH CHECK (organisation_id = core.current_org());

GRANT SELECT, INSERT, UPDATE ON core.integrations, core.integration_credentials, core.integration_health TO sentinel_app;
GRANT SELECT, INSERT, UPDATE ON telemetry.event_receipts, telemetry.event_processing_state TO sentinel_app;
GRANT SELECT, INSERT ON telemetry.security_events TO sentinel_app;
GRANT SELECT, INSERT, UPDATE ON operations.usage_quotas, operations.job_outbox TO sentinel_app;
GRANT EXECUTE ON FUNCTION core.current_credential_digest() TO sentinel_app;
