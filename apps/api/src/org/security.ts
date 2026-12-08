import type pg from "pg";
import { AppError } from "../errors.js";
import type { Role } from "../permissions.js";

export interface SecurityPolicy { privilegedIdleMs: number; privilegedMaxMs: number; stepUpMs: number }
export const DEFAULT_POLICY: SecurityPolicy = { privilegedIdleMs: 30 * 60_000, privilegedMaxMs: 12 * 3600_000, stepUpMs: 5 * 60_000 };
export const PRIVILEGED: ReadonlySet<Role> = new Set(["owner", "admin", "security_manager"]);

/**
 * Server-side privileged session limits. Returns normally and records activity, or throws 401 (session must be revoked by caller).
 * Caller runs inside a tenant tx with app.user_id set.
 */
export async function enforcePrivilegedSession(c: pg.PoolClient, a: { userId: string; sessionId: string; sessionCreatedAt: Date; role: Role }, pol: SecurityPolicy): Promise<"ok" | "idle" | "max"> {
  if (!PRIVILEGED.has(a.role)) return "ok";
  if (Date.now() - a.sessionCreatedAt.getTime() > pol.privilegedMaxMs) return "max";
  const r = await c.query("select last_seen from core.session_activity where session_id=$1 and user_id=$2", [a.sessionId, a.userId]);
  if (r.rows[0] && Date.now() - new Date(r.rows[0].last_seen).getTime() > pol.privilegedIdleMs) return "idle";
  await c.query(
    `insert into core.session_activity (session_id,user_id,last_seen) values ($1,$2,now())
     on conflict (session_id) do update set last_seen=now()`, [a.sessionId, a.userId]);
  return "ok";
}

export async function recordStepUp(c: pg.PoolClient, userId: string, sessionId: string, method: "totp" | "backup_code" | "password", pol: SecurityPolicy) {
  await c.query("insert into core.step_ups (user_id,session_id,method,expires_at) values ($1,$2,$3, now() + ($4 || ' milliseconds')::interval)", [userId, sessionId, method, String(pol.stepUpMs)]);
}

/** Fresh step-up bound to this session, else 403 step_up_required. */
export async function requireStepUp(c: pg.PoolClient, userId: string, sessionId: string): Promise<void> {
  const r = await c.query("select 1 from core.step_ups where user_id=$1 and session_id=$2 and expires_at > now() limit 1", [userId, sessionId]);
  if (!r.rowCount) throw new AppError(403, "step_up_required", "Recent re-authentication is required for this action");
}

export interface SessionInfo { id: string; created_at: string; expires_at: string; ip: string | null; user_agent: string | null; current: boolean }
export async function listSessions(c: pg.PoolClient, userId: string, currentId: string): Promise<SessionInfo[]> {
  const r = await c.query(
    `select id, "createdAt" created_at, "expiresAt" expires_at, "ipAddress" ip, "userAgent" user_agent from identity.session
     where "userId"=$1 and "expiresAt" > now() order by "createdAt" desc`, [userId]);
  return r.rows.map((x) => ({ ...x, current: x.id === currentId }));
}
export async function revokeSession(c: pg.PoolClient, userId: string, id: string): Promise<boolean> {
  const r = await c.query('delete from identity.session where id=$1 and "userId"=$2', [id, userId]);
  await c.query("delete from core.session_activity where session_id=$1 and user_id=$2", [id, userId]);
  return !!r.rowCount;
}
export async function revokeOthers(c: pg.PoolClient, userId: string, keepId: string): Promise<number> {
  const r = await c.query('delete from identity.session where "userId"=$1 and id<>$2', [userId, keepId]);
  await c.query("delete from core.session_activity where user_id=$1 and session_id<>$2", [userId, keepId]);
  return r.rowCount ?? 0;
}
