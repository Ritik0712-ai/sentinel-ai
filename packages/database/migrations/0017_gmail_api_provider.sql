-- 0017: Add gmail_api HTTPS provider to operations.email_deliveries and minimal invite-existence helper for invite-only beta signup.
ALTER TABLE operations.email_deliveries DROP CONSTRAINT IF EXISTS email_deliveries_provider_check;
ALTER TABLE operations.email_deliveries ADD CONSTRAINT email_deliveries_provider_check
  CHECK (provider IN ('smtp','gmail_api','mailpit'));

CREATE OR REPLACE FUNCTION core.has_pending_invitation(target_email text)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = core, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM core.invitations
    WHERE email = lower(trim(target_email))
      AND status = 'pending'
      AND expires_at > now()
  );
$$;

REVOKE ALL ON FUNCTION core.has_pending_invitation(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION core.has_pending_invitation(text) TO sentinel_app;
