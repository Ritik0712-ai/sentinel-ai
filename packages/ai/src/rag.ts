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

export interface RetrievedChunk { id: string; document_id: string; title: string; content: string; score: number }

/**
 * Hybrid keyword (GIN tsvector) + vector (pgvector cosine) search with Reciprocal Rank Fusion.
 * Enforces status = 'approved' and tenant/global scope before retrieval.
 */
export async function hybridSearch(c: pg.PoolClient, orgId: string, query: string, queryVec: number[], limit = 5): Promise<RetrievedChunk[]> {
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
    [orgId, query, vecLit, limit]);
  return r.rows;
}
