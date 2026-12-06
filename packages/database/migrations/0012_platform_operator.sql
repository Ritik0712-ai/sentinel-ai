-- M7/M8: Platform operator separation & feature flags.
CREATE TABLE operations.platform_operators (
  user_id text PRIMARY KEY REFERENCES identity."user"(id) ON DELETE CASCADE,
  granted_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE operations.feature_flags (
  id text PRIMARY KEY,
  enabled boolean NOT NULL DEFAULT false,
  description text NOT NULL,
  updated_by text,
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO operations.feature_flags (id, enabled, description) VALUES
  ('ai_auto_investigate', true, 'Allow automatic AI investigation scheduling for eligible correlated incidents'),
  ('global_response_freeze', false, 'Global emergency freeze on all response execution');

GRANT SELECT ON operations.platform_operators TO sentinel_app;
GRANT SELECT, INSERT, UPDATE ON operations.feature_flags TO sentinel_app;
