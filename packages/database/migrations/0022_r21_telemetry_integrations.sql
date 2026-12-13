-- R2.1: Expand integration framework types and add delivery diagnostics to integration_health.
ALTER TABLE core.integrations DROP CONSTRAINT IF EXISTS integrations_source_type_check;
ALTER TABLE core.integrations ADD CONSTRAINT integrations_source_type_check
  CHECK (source_type IN ('typescript_sdk','express','nextjs','spring_boot','fastapi','django','rest_api','webhook'));

ALTER TABLE core.integration_health
  ADD COLUMN IF NOT EXISTS events_rejected bigint NOT NULL DEFAULT 0 CHECK (events_rejected >= 0),
  ADD COLUMN IF NOT EXISTS last_rejected_at timestamptz,
  ADD COLUMN IF NOT EXISTS last_rejection_reason text,
  ADD COLUMN IF NOT EXISTS last_event_type text;
