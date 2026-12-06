-- Tenancy, membership, invitations, audit. RLS forced; runtime role is non-owner.
CREATE TABLE core.organisations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 80),
  slug text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$'),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','deletion_requested')),
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_by text NOT NULL REFERENCES identity."user"(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE core.memberships (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  user_id text NOT NULL REFERENCES identity."user"(id),
  role text NOT NULL CHECK (role IN ('owner','admin','security_manager','analyst','developer','auditor','viewer')),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','removed')),
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, user_id),
  UNIQUE (organisation_id, id)
);
CREATE INDEX memberships_user_idx ON core.memberships (user_id) WHERE status = 'active';

CREATE TABLE core.invitations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  email text NOT NULL CHECK (email = lower(email)),
  role text NOT NULL CHECK (role IN ('admin','security_manager','analyst','developer','auditor','viewer')),
  token_digest text NOT NULL UNIQUE,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','accepted','revoked')),
  invited_by text NOT NULL REFERENCES identity."user"(id),
  expires_at timestamptz NOT NULL,
  accepted_by text REFERENCES identity."user"(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, id)
);
CREATE UNIQUE INDEX invitations_one_pending ON core.invitations (organisation_id, email) WHERE status = 'pending';

CREATE TABLE core.audit_records (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid NOT NULL REFERENCES core.organisations(id),
  seq bigint NOT NULL,
  actor_kind text NOT NULL CHECK (actor_kind IN ('user','service','system')),
  actor_id text NOT NULL,
  action text NOT NULL,
  target_type text NOT NULL,
  target_id text,
  result text NOT NULL CHECK (result IN ('success','denied','failure')),
  request_id text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  prev_hash text NOT NULL,
  hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organisation_id, seq)
);
CREATE INDEX audit_org_time_idx ON core.audit_records (organisation_id, created_at DESC);

-- Context helpers: missing/invalid context yields NULL => policies deny.
CREATE FUNCTION core.current_org() RETURNS uuid LANGUAGE sql STABLE AS
$$ SELECT NULLIF(current_setting('app.organisation_id', true), '')::uuid $$;
CREATE FUNCTION core.current_user_id() RETURNS text LANGUAGE sql STABLE AS
$$ SELECT NULLIF(current_setting('app.user_id', true), '') $$;
CREATE FUNCTION core.current_invite_digest() RETURNS text LANGUAGE sql STABLE AS
$$ SELECT NULLIF(current_setting('app.invite_digest', true), '') $$;

ALTER TABLE core.organisations ENABLE ROW LEVEL SECURITY;  ALTER TABLE core.organisations FORCE ROW LEVEL SECURITY;
ALTER TABLE core.memberships   ENABLE ROW LEVEL SECURITY;  ALTER TABLE core.memberships   FORCE ROW LEVEL SECURITY;
ALTER TABLE core.invitations   ENABLE ROW LEVEL SECURITY;  ALTER TABLE core.invitations   FORCE ROW LEVEL SECURITY;
ALTER TABLE core.audit_records ENABLE ROW LEVEL SECURITY;  ALTER TABLE core.audit_records FORCE ROW LEVEL SECURITY;

-- organisations: visible in current scope, or when the caller has an active membership (workspace list).
CREATE POLICY org_select ON core.organisations FOR SELECT USING (
  id = core.current_org()
  OR EXISTS (SELECT 1 FROM core.memberships m WHERE m.organisation_id = organisations.id
             AND m.user_id = core.current_user_id() AND m.status = 'active'));
CREATE POLICY org_insert ON core.organisations FOR INSERT
  WITH CHECK (id = core.current_org() AND created_by = core.current_user_id());
CREATE POLICY org_update ON core.organisations FOR UPDATE
  USING (id = core.current_org()) WITH CHECK (id = core.current_org());

CREATE POLICY mem_select ON core.memberships FOR SELECT
  USING (organisation_id = core.current_org() OR user_id = core.current_user_id());
CREATE POLICY mem_insert ON core.memberships FOR INSERT WITH CHECK (organisation_id = core.current_org());
CREATE POLICY mem_update ON core.memberships FOR UPDATE
  USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());

CREATE POLICY inv_select ON core.invitations FOR SELECT
  USING (organisation_id = core.current_org() OR token_digest = core.current_invite_digest());
CREATE POLICY inv_insert ON core.invitations FOR INSERT WITH CHECK (organisation_id = core.current_org());
CREATE POLICY inv_update ON core.invitations FOR UPDATE
  USING (organisation_id = core.current_org()) WITH CHECK (organisation_id = core.current_org());

CREATE POLICY audit_select ON core.audit_records FOR SELECT USING (organisation_id = core.current_org());
CREATE POLICY audit_insert ON core.audit_records FOR INSERT WITH CHECK (organisation_id = core.current_org());

-- Grants: no DELETE anywhere; audit is append-only.
GRANT SELECT, INSERT, UPDATE ON core.organisations, core.memberships, core.invitations TO sentinel_app;
GRANT SELECT, INSERT ON core.audit_records TO sentinel_app;
GRANT EXECUTE ON FUNCTION core.current_org(), core.current_user_id(), core.current_invite_digest() TO sentinel_app;

-- Last-owner protection (serialised via organisation row lock; SECURITY DEFINER with pinned search_path).
CREATE FUNCTION core.protect_last_owner() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = core, pg_temp AS $$
DECLARE remaining integer;
BEGIN
  IF OLD.role = 'owner' AND OLD.status = 'active'
     AND (NEW.role <> 'owner' OR NEW.status <> 'active') THEN
    PERFORM 1 FROM core.organisations WHERE id = OLD.organisation_id FOR UPDATE;
    SELECT count(*) INTO remaining FROM core.memberships
      WHERE organisation_id = OLD.organisation_id AND role = 'owner' AND status = 'active' AND id <> OLD.id;
    IF remaining = 0 THEN
      RAISE EXCEPTION 'last_owner' USING ERRCODE = 'P0001';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER memberships_last_owner BEFORE UPDATE ON core.memberships
  FOR EACH ROW EXECUTE FUNCTION core.protect_last_owner();

-- Audit immutability backstop even for owner-role mistakes through the app role.
CREATE FUNCTION core.audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'audit_records are append-only'; END $$;
CREATE TRIGGER audit_no_update BEFORE UPDATE OR DELETE ON core.audit_records
  FOR EACH ROW EXECUTE FUNCTION core.audit_immutable();
