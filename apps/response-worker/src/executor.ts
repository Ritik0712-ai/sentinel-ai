import { createHash, randomUUID } from "node:crypto";
import type pg from "pg";

export function proposalDigest(a: { action: string; targetType: string; targetId: string; parameters: Record<string, unknown> }): string {
  return createHash("sha256").update(JSON.stringify([a.action, a.targetType, a.targetId, a.parameters])).digest("hex");
}

export interface DemoAdapter {
  revokeSession(targetId: string, idempotencyKey: string): Promise<{ ref: string }>;
  verifySessionRevoked(targetId: string): Promise<boolean>;
}

/**
 * Isolated response executor: revalidates org, freeze, policy version, expiry, digest, and approver role
 * before dispatching to the fixed authorised demo adapter. Never blind-retries unknown outcomes.
 */
export async function executeResponseJob(pool: pg.Pool, orgId: string, proposalId: string, adapter: DemoAdapter): Promise<string> {
  const execKey = `exec-${proposalId}-${randomUUID().slice(0, 8)}`;
  const c = await pool.connect();
  let targetId = "";
  let execId = "";
  try {
    await c.query("begin");
    await c.query("select set_config('app.organisation_id',$1,true)", [orgId]);

    const org = await c.query("select status from core.organisations where id=$1", [orgId]);
    if (org.rows[0]?.status !== "active") throw new Error("org_inactive");

    const freeze = await c.query("select 1 from governance.automation_freezes where organisation_id=$1 and active=true limit 1", [orgId]);
    if (freeze.rowCount) {
      await c.query("update governance.response_proposals set status='cancelled', updated_at=now() where id=$1", [proposalId]);
      await c.query("commit");
      return "blocked_by_freeze";
    }

    const pr = await c.query(
      "select * from governance.response_proposals where organisation_id=$1 and id=$2 for update",
      [orgId, proposalId]);
    const prop = pr.rows[0];
    if (!prop || prop.status !== "queued") { await c.query("commit"); return "skipped_not_queued"; }
    if (new Date(prop.expires_at) <= new Date()) {
      await c.query("update governance.response_proposals set status='expired', updated_at=now() where id=$1", [proposalId]);
      await c.query("commit");
      return "expired";
    }
    const expectedDigest = proposalDigest({ action: prop.action, targetType: prop.target_type, targetId: prop.target_id, parameters: prop.parameters ?? {} });
    if (prop.digest !== expectedDigest) throw new Error("digest_mismatch");

    if (!prop.policy_id) {
      await c.query("update governance.response_proposals set status='cancelled', updated_at=now() where id=$1", [proposalId]);
      await c.query("commit");
      return "missing_policy";
    }
    const pol = await c.query(
      "select p.status, p.current_version, v.allowed_actions from governance.security_policies p join governance.policy_versions v on v.policy_id=p.id and v.version=p.current_version where p.organisation_id=$1 and p.id=$2",
      [orgId, prop.policy_id]);
    if (!pol.rows[0] || pol.rows[0].status !== "active" || pol.rows[0].current_version !== prop.policy_version || !(pol.rows[0].allowed_actions as string[]).includes(prop.action)) {
      await c.query("update governance.response_proposals set status='cancelled', updated_at=now() where id=$1", [proposalId]);
      await c.query("commit");
      return "invalidated_by_policy_change";
    }

    const appR = await c.query(
      `select a.approver_id from governance.response_approvals a
       join core.memberships m on m.organisation_id=a.organisation_id and m.user_id=a.approver_id and m.status='active'
       where a.organisation_id=$1 and a.proposal_id=$2 and a.proposal_version=$3 and a.proposal_digest=$4
         and a.decision='approved' and a.step_up_verified=true and m.role in ('owner','security_manager')
       limit 1`,
      [orgId, proposalId, prop.version, prop.digest]);
    if (!appR.rowCount) {
      await c.query("update governance.response_proposals set status='cancelled', updated_at=now() where id=$1", [proposalId]);
      await c.query("commit");
      return "approver_invalidated";
    }

    targetId = prop.target_id;
    await c.query("update governance.response_proposals set status='executing', updated_at=now() where id=$1", [proposalId]);
    execId = (await c.query(
      "insert into governance.response_executions (organisation_id,proposal_id,execution_key,status) values ($1,$2,$3,'dispatching') returning id",
      [orgId, proposalId, execKey])).rows[0].id;
    await c.query("commit");
  } catch (e) {
    await c.query("rollback").catch(() => {});
    throw e;
  } finally {
    c.release();
  }

  // External HTTP call outside DB transaction
  let outcome: "verified" | "failed" | "outcome_unknown" = "failed";
  let extRef: string | null = null;
  let errCode: string | null = null;
  try {
    const res = await adapter.revokeSession(targetId, execKey);
    extRef = res.ref;
    const verified = await adapter.verifySessionRevoked(targetId);
    outcome = verified ? "verified" : "failed";
    if (!verified) errCode = "verification_failed";
  } catch (e) {
    // Timeout / unknown network outcome -> NEVER blind retry; mark outcome_unknown
    outcome = "outcome_unknown";
    errCode = e instanceof Error ? e.message.slice(0, 100) : "dispatch_error";
  }

  const c2 = await pool.connect();
  try {
    await c2.query("begin");
    await c2.query("select set_config('app.organisation_id',$1,true)", [orgId]);
    await c2.query(
      "update governance.response_executions set status=$2, external_ref=$3, verification_result=$4, error_code=$5, updated_at=now() where id=$1",
      [execId, outcome, extRef, outcome === "verified" ? "session_inactive" : null, errCode]);
    await c2.query("update governance.response_proposals set status=$2, updated_at=now() where id=$1", [proposalId, outcome]);
    await c2.query("commit");
  } finally {
    c2.release();
  }
  return outcome;
}

/** Read-only reconciliation for outcome_unknown executions. */
export async function reconcileExecution(pool: pg.Pool, orgId: string, executionId: string, adapter: DemoAdapter): Promise<string> {
  const c = await pool.connect();
  try {
    await c.query("begin");
    await c.query("select set_config('app.organisation_id',$1,true)", [orgId]);
    const r = await c.query(
      `select e.id, e.proposal_id, e.status, p.target_id from governance.response_executions e
       join governance.response_proposals p on p.id=e.proposal_id
       where e.organisation_id=$1 and e.id=$2`, [orgId, executionId]);
    const row = r.rows[0];
    if (!row || row.status !== "outcome_unknown") { await c.query("commit"); return "not_unknown"; }
    const revoked = await adapter.verifySessionRevoked(row.target_id);
    const next = revoked ? "verified" : "failed";
    await c.query("update governance.response_executions set status=$2, verification_result=$3, updated_at=now() where id=$1", [row.id, next, revoked ? "reconciled_inactive" : "reconciled_still_active"]);
    await c.query("update governance.response_proposals set status=$2, updated_at=now() where id=$1", [row.proposal_id, next]);
    await c.query("commit");
    return next;
  } finally {
    c.release();
  }
}
