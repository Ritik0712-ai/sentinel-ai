-- 0016: Cloud AI embedding space provenance, Copilot historical access-scope fingerprint, and daily AI usage budget ledger.

ALTER TABLE intelligence.knowledge_chunks ADD COLUMN IF NOT EXISTS embedding_provider text;
ALTER TABLE intelligence.knowledge_chunks ADD COLUMN IF NOT EXISTS embedding_model text;

UPDATE intelligence.knowledge_chunks
SET embedding_provider = 'ollama',
    embedding_model = 'all-minilm'
WHERE embedding IS NOT NULL AND embedding_provider IS NULL;

CREATE INDEX IF NOT EXISTS knowledge_chunks_embed_ident_idx
  ON intelligence.knowledge_chunks (embedding_provider, embedding_model)
  WHERE embedding IS NOT NULL;

ALTER TABLE intelligence.copilot_messages
  ADD COLUMN IF NOT EXISTS access_scope jsonb NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS operations.ai_usage_daily (
  usage_date date NOT NULL DEFAULT (now() AT TIME ZONE 'UTC')::date,
  provider text NOT NULL,
  requests_used integer NOT NULL DEFAULT 0 CHECK (requests_used >= 0),
  embeddings_used integer NOT NULL DEFAULT 0 CHECK (embeddings_used >= 0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (usage_date, provider)
);

ALTER TABLE operations.ai_usage_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE operations.ai_usage_daily FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS ai_usage_all ON operations.ai_usage_daily;
CREATE POLICY ai_usage_all ON operations.ai_usage_daily FOR ALL
  USING (current_setting('app.ai_budget', true) = '1' OR core.current_org() IS NOT NULL)
  WITH CHECK (current_setting('app.ai_budget', true) = '1' OR core.current_org() IS NOT NULL);

GRANT SELECT, INSERT, UPDATE ON operations.ai_usage_daily TO sentinel_app;
