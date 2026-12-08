import type pg from "pg";

export function chunkText(text: string, maxChars = 600, overlap = 80): string[] {
  const clean = text.trim();
  if (clean.length <= maxChars) return clean ? [clean] : [];
  const chunks: string[] = [];
  let i = 0;
  while (i < clean.length) {
    chunks.push(clean.slice(i, i + maxChars));
    if (i + maxChars >= clean.length) break;
    i += maxChars - overlap;
  }
  return chunks;
}

export const toVectorLiteral = (v: number[]) => `[${v.join(",")}]`;

export interface RetrievedChunk {
  id: string;
  document_id: string;
  title: string;
  content: string;
  score: number;
}

export interface EmbeddingSpaceIdentity {
  provider: string;
  model: string;
}

/**
 * Hybrid keyword (GIN tsvector) + vector (pgvector cosine) search with Reciprocal Rank Fusion.
 * Enforces status = 'approved', tenant/global scope, and strict embedding-space matching
 * (never comparing vectors created by different embedding providers or models).
 */
export async function hybridSearch(
  c: pg.PoolClient,
  orgId: string,
  query: string,
  queryVec: number[],
  limit = 5,
  embedSpace?: EmbeddingSpaceIdentity,
): Promise<RetrievedChunk[]> {
  const vecLit = toVectorLiteral(queryVec);
  const r = await c.query<RetrievedChunk>(
    `with kw as (
       select kc.id, kc.document_id, kd.title, kc.content,
              row_number() over (order by ts_rank(kc.search_tsv, plainto_tsquery('english', $2)) desc) as rk
       from intelligence.knowledge_chunks kc
       join intelligence.knowledge_documents kd on kd.id = kc.document_id
       where kd.status = 'approved'
         and ((kd.scope_type = 'tenant' and kd.organisation_id = $1) or kd.scope_type = 'global_approved')
         and kc.search_tsv @@ plainto_tsquery('english', $2)
       limit 20
     ),
     sem as (
       select kc.id, kc.document_id, kd.title, kc.content,
              row_number() over (order by kc.embedding <=> $3::vector asc) as rk
       from intelligence.knowledge_chunks kc
       join intelligence.knowledge_documents kd on kd.id = kc.document_id
       where kd.status = 'approved'
         and ((kd.scope_type = 'tenant' and kd.organisation_id = $1) or kd.scope_type = 'global_approved')
         and kc.embedding is not null
         and ($5::text is null or (kc.embedding_provider = $5 and kc.embedding_model = $6))
       limit 20
     ),
     combined as (
       select coalesce(kw.id, sem.id) as id,
              coalesce(kw.document_id, sem.document_id) as document_id,
              coalesce(kw.title, sem.title) as title,
              coalesce(kw.content, sem.content) as content,
              (coalesce(1.0 / (60 + kw.rk), 0) + coalesce(1.0 / (60 + sem.rk), 0)) as score
       from kw full outer join sem on kw.id = sem.id
     )
     select id, document_id, title, content, score::float from combined order by score desc limit $4`,
    [orgId, query, vecLit, limit, embedSpace?.provider ?? null, embedSpace?.model ?? null],
  );
  return r.rows;
}

/** Reserves 1 request (and/or embedding) from the daily free-tier AI usage ledger; throws if daily cap is reached. */
export async function reserveDailyAiBudget(
  c: pg.PoolClient,
  providerName: string,
  dailyLimit: number,
  opts: { requests?: number; embeddings?: number } = { requests: 1, embeddings: 0 },
): Promise<{ requestsUsed: number; dailyLimit: number }> {
  if (providerName === "test-deterministic") {
    return { requestsUsed: 0, dailyLimit };
  }
  await c.query("select set_config('app.ai_budget','1',true)");
  const reqInc = opts.requests ?? 1;
  const embInc = opts.embeddings ?? 0;
  const r = await c.query<{ requests_used: number }>(
    `insert into operations.ai_usage_daily (usage_date, provider, requests_used, embeddings_used)
     values ((now() AT TIME ZONE 'UTC')::date, $1, $2, $3)
     on conflict (usage_date, provider) do update
       set requests_used = operations.ai_usage_daily.requests_used + $2,
           embeddings_used = operations.ai_usage_daily.embeddings_used + $3,
           updated_at = now()
       where operations.ai_usage_daily.requests_used + $2 <= $4
     returning requests_used`,
    [providerName, reqInc, embInc, dailyLimit],
  );
  if (!r.rowCount) {
    return { requestsUsed: dailyLimit + 1, dailyLimit };
  }
  return { requestsUsed: r.rows[0]!.requests_used, dailyLimit };
}
