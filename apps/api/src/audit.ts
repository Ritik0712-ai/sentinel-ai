import { createHash } from "node:crypto";
import type pg from "pg";

export interface AuditInput {
  orgId: string; actorKind?: "user" | "service" | "system"; actorId: string; action: string;
  targetType: string; targetId?: string; result: "success" | "denied" | "failure";
  requestId?: string; metadata?: Record<string, unknown>;
}

/** Hash-chained, append-only. Caller must be inside a tenant transaction for input.orgId. */
export async function writeAudit(c: pg.PoolClient, a: AuditInput): Promise<void> {
  await c.query("select pg_advisory_xact_lock(hashtextextended($1,7))", [a.orgId]);
  const last = await c.query<{ seq: string; hash: string }>(
    "select seq, hash from core.audit_records where organisation_id=$1 order by seq desc limit 1", [a.orgId]);
  const seq = last.rows[0] ? Number(last.rows[0].seq) + 1 : 1;
  const prev = last.rows[0]?.hash ?? "genesis";
  const meta = JSON.stringify(a.metadata ?? {});
  const hash = createHash("sha256")
    .update([prev, seq, a.actorKind ?? "user", a.actorId, a.action, a.targetType, a.targetId ?? "", a.result, meta].join("|"))
    .digest("hex");
  await c.query(
    `insert into core.audit_records (organisation_id,seq,actor_kind,actor_id,action,target_type,target_id,result,request_id,metadata,prev_hash,hash)
     values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12)`,
    [a.orgId, seq, a.actorKind ?? "user", a.actorId, a.action, a.targetType, a.targetId ?? null, a.result, a.requestId ?? null, meta, prev, hash]);
}
