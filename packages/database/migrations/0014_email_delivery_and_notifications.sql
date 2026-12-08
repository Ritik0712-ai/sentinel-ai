-- 0014: Email delivery ledger (quotas, rate limits, bounded retries, deduplication) and org-scoped notification RLS.

ALTER TABLE operations.notifications ADD COLUMN IF NOT EXISTS dedupe_key text;
CREATE UNIQUE INDEX IF NOT EXISTS notifications_dedupe_idx
  ON operations.notifications (dedupe_key) WHERE dedupe_key IS NOT NULL;

DROP POLICY IF EXISTS notif_all ON operations.notifications;
CREATE POLICY notif_sel ON operations.notifications FOR SELECT
  USING (
    user_id = core.current_user_id()
    OR (organisation_id = core.current_org() AND current_setting('app.mail_dispatch', true) = '1')
  );
CREATE POLICY notif_upd ON operations.notifications FOR UPDATE
  USING (user_id = core.current_user_id())
  WITH CHECK (user_id = core.current_user_id());
CREATE POLICY notif_ins ON operations.notifications FOR INSERT
  WITH CHECK (
    user_id = core.current_user_id()
    OR (
      organisation_id = core.current_org()
      AND EXISTS (
        SELECT 1 FROM core.memberships m
        WHERE m.organisation_id = notifications.organisation_id
          AND m.user_id = notifications.user_id
          AND m.status = 'active'
      )
    )
  );

DROP POLICY IF EXISTS np_all ON operations.notification_preferences;
CREATE POLICY np_sel ON operations.notification_preferences FOR SELECT
  USING (
    user_id = core.current_user_id()
    OR EXISTS (
      SELECT 1 FROM core.memberships m
      WHERE m.organisation_id = core.current_org()
        AND m.user_id = notification_preferences.user_id
        AND m.status = 'active'
    )
  );
CREATE POLICY np_ins ON operations.notification_preferences FOR INSERT
  WITH CHECK (user_id = core.current_user_id());
CREATE POLICY np_upd ON operations.notification_preferences FOR UPDATE
  USING (user_id = core.current_user_id())
  WITH CHECK (user_id = core.current_user_id());

CREATE TABLE operations.email_deliveries (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id uuid REFERENCES core.organisations(id),
  recipient_email text NOT NULL CHECK (recipient_email = lower(recipient_email)),
  category text NOT NULL CHECK (category IN (
    'account_verification',
    'verification_resend',
    'password_reset',
    'workspace_invitation',
    'security_notification',
    'critical_incident',
    'response_approval',
    'integration_health'
  )),
  dedupe_key text,
  subject text NOT NULL,
  template_payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  provider text NOT NULL CHECK (provider IN ('smtp','mailpit')),
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','processing','sent','failed','skipped')),
  attempt integer NOT NULL DEFAULT 0 CHECK (attempt >= 0),
  max_attempts integer NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 5),
  available_at timestamptz NOT NULL DEFAULT now(),
  lease_until timestamptz,
  error_code text,
  sent_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX email_deliveries_dedupe_idx
  ON operations.email_deliveries (dedupe_key) WHERE dedupe_key IS NOT NULL;
CREATE INDEX email_deliveries_due_idx
  ON operations.email_deliveries (available_at, id) WHERE status IN ('queued','processing');
CREATE INDEX email_deliveries_recipient_time_idx
  ON operations.email_deliveries (recipient_email, created_at DESC);
CREATE INDEX email_deliveries_created_idx
  ON operations.email_deliveries (created_at DESC);

ALTER TABLE operations.email_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE operations.email_deliveries FORCE ROW LEVEL SECURITY;

CREATE POLICY ed_sel ON operations.email_deliveries FOR SELECT
  USING (
    (organisation_id IS NOT NULL AND organisation_id = core.current_org())
    OR current_setting('app.mail_dispatch', true) = '1'
  );
CREATE POLICY ed_ins ON operations.email_deliveries FOR INSERT
  WITH CHECK (
    (organisation_id IS NOT NULL AND organisation_id = core.current_org())
    OR current_setting('app.mail_dispatch', true) = '1'
  );
CREATE POLICY ed_upd ON operations.email_deliveries FOR UPDATE
  USING (
    (organisation_id IS NOT NULL AND organisation_id = core.current_org())
    OR current_setting('app.mail_dispatch', true) = '1'
  )
  WITH CHECK (
    (organisation_id IS NOT NULL AND organisation_id = core.current_org())
    OR current_setting('app.mail_dispatch', true) = '1'
  );

GRANT SELECT, INSERT, UPDATE ON operations.email_deliveries TO sentinel_app;
