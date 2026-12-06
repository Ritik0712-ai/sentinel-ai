-- M5: governance schema, independent policies, freezes, proposals, digest-bound approvals, executions, isolated response role.
CREATE SCHEMA IF NOT EXISTS governance;
GRANT USAGE ON SCHEMA governance TO sentinel_app;

DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'sentinel_response') THEN
    CREATE ROLE sentinel_response LOGIN PASSWORD 'sentinel_response_dev_only' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
END $$;
GRANT USAGE ON SCHEMA core, governance, operations TO sentinel_response;
ALTER ROLE sentinel_response SET search_path = governance, core, operations, public;

CREATE TABLE governance.security_policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  name text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 100),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  current_version integer NOT NULL DEFAULT 1 CHECK (current_version > 0),
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, id)
);

CREATE TABLE governance.policy_versions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL,
  policy_id uuid NOT NULL,
  version integer NOT NULL CHECK (version > 0),
  allowed_actions text[] NOT NULL DEFAULT ARRAY['session.revoke'],
  require_two_person boolean NOT NULL DEFAULT false,
  approval_ttl_seconds integer NOT NULL DEFAULT 900 CHECK (approval_ttl_seconds BETWEEN 60 AND 86400),
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (policy_id, version),
  FOREIGN KEY (organisation_id, policy_id) REFERENCES governance.security_policies (organisation_id, id)
);

CREATE TABLE governance.automation_freezes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  active boolean NOT NULL DEFAULT true,
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 3 AND 500),
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  lifted_at timestamptz,
  lifted_by text
);

CREATE TABLE governance.response_proposals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  incident_id uuid NOT NULL,
  proposer_kind text NOT NULL CHECK (proposer_kind IN ('human','ai')),
  proposer_id text NOT NULL,
  action text NOT NULL CHECK (action IN ('session.revoke')),
  target_type text NOT NULL CHECK (target_type IN ('demo_session')),
  target_id text NOT NULL CHECK (char_length(target_id) BETWEEN 1 AND 256),
  parameters jsonb NOT NULL DEFAULT '{}'::jsonb,
  digest text NOT NULL,
  policy_id uuid,
  policy_version integer,
  status text NOT NULL DEFAULT 'pending_approval' CHECK (status IN ('proposed','pending_approval','approved','rejected','expired','queued','executing','verifying','verified','failed','outcome_unknown','cancelled')),
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, id),
  FOREIGN KEY (organisation_id, incident_id) REFERENCES incidents.incidents (organisation_id, id)
);

CREATE TABLE governance.response_approvals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL,
  proposal_id uuid NOT NULL,
  proposal_version integer NOT NULL,
  proposal_digest text NOT NULL,
  approver_id text NOT NULL,
  decision text NOT NULL CHECK (decision IN ('approved','rejected','changes_requested')),
  reason text,
  step_up_verified boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organisation_id, proposal_id) REFERENCES governance.response_proposals (organisation_id, id)
);

CREATE TABLE governance.response_executions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL,
  proposal_id uuid NOT NULL,
  execution_key text NOT NULL UNIQUE,
  attempt integer NOT NULL DEFAULT 1,
  status text NOT NULL CHECK (status IN ('dispatching','verifying','verified','failed','outcome_unknown')),
  external_ref text,
  verification_result text,
  error_code text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organisation_id, proposal_id) REFERENCES governance.response_proposals (organisation_id, id)
);

ALTER TABLE governance.security_policies ENABLE ROW LEVEL SECURITY; ALTER TABLE governance.security_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE governance.policy_versions ENABLE ROW LEVEL SECURITY; ALTER TABLE governance.policy_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE governance.automation_freezes ENABLE ROW LEVEL SECURITY; ALTER TABLE governance.automation_freezes FORCE ROW LEVEL SECURITY;
ALTER TABLE governance.response_proposals ENABLE ROW LEVEL SECURITY; ALTER TABLE governance.response_proposals FORCE ROW LEVEL SECURITY;
ALTER TABLE governance.response_approvals ENABLE ROW LEVEL SECURITY; ALTER TABLE governance.response_approvals FORCE ROW LEVEL SECURITY;
ALTER TABLE governance.response_executions ENABLE ROW LEVEL SECURITY; ALTER TABLE governance.response_executions FORCE ROW LEVEL SECURITY;

CREATE POLICY sp_all ON governance.security_policies FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY pv_all ON governance.policy_versions FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY af_all ON governance.automation_freezes FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY rp_all ON governance.response_proposals FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY ra_all ON governance.response_approvals FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());
CREATE POLICY re_all ON governance.response_executions FOR ALL USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());

GRANT SELECT, INSERT, UPDATE ON governance.security_policies, governance.policy_versions, governance.automation_freezes,
  governance.response_proposals, governance.response_approvals, governance.response_executions TO sentinel_app;

-- Restricted response worker grants: ONLY governance + outbox + audit + org/memberships read (for revalidation)
GRANT SELECT ON core.organisations, core.memberships, governance.security_policies, governance.policy_versions, governance.automation_freezes, governance.response_approvals TO sentinel_response;
GRANT SELECT, UPDATE ON governance.response_proposals, operations.job_outbox TO sentinel_response;
GRANT SELECT, INSERT, UPDATE ON governance.response_executions TO sentinel_response;
GRANT SELECT, INSERT ON core.audit_records TO sentinel_response;
GRANT EXECUTE ON FUNCTION core.current_org(), core.current_user_id() TO sentinel_response;
