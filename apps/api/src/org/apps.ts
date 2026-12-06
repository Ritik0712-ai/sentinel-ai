import type pg from "pg";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import type { Role } from "../permissions.js";

/** Org-wide roles see every app; developer/analyst/auditor need an active grant; viewer has no app-level access (aggregate only). */
export const ORG_WIDE: ReadonlySet<Role> = new Set(["owner", "admin", "security_manager"]);
export const GRANT_SCOPED: ReadonlySet<Role> = new Set(["developer", "analyst", "auditor"]);

export async function hasAppAccess(c: pg.PoolClient, p: { orgId: string; userId: string; role: Role }, appId: string): Promise<boolean> {
  if (ORG_WIDE.has(p.role)) {
    const r = await c.query("select 1 from core.applications where organisation_id=$1 and id=$2", [p.orgId, appId]);
    return !!r.rowCount;
  }
  if (!GRANT_SCOPED.has(p.role)) return false;
  const r = await c.query(
    `select 1 from core.application_grants g join core.memberships m on m.id=g.membership_id
     where g.organisation_id=$1 and g.application_id=$2 and g.status='active' and m.user_id=$3 and m.status='active'`, [p.orgId, appId, p.userId]);
  return !!r.rowCount;
}

export async function listApps(c: pg.PoolClient, p: { orgId: string; userId: string; role: Role }) {
  if (ORG_WIDE.has(p.role)) return (await c.query("select id,name,criticality,status,version from core.applications where organisation_id=$1 order by name", [p.orgId])).rows;
  if (!GRANT_SCOPED.has(p.role)) return [];
  return (await c.query(
    `select a.id,a.name,a.criticality,a.status,a.version from core.applications a
     join core.application_grants g on g.application_id=a.id and g.status='active'
     join core.memberships m on m.id=g.membership_id and m.user_id=$2 and m.status='active'
     where a.organisation_id=$1 order by a.name`, [p.orgId, p.userId])).rows;
}

export async function createApp(c: pg.PoolClient, a: { orgId: string; userId: string; name: string; criticality: string; requestId?: string }) {
  try {
    const r = await c.query("insert into core.applications (organisation_id,name,criticality,created_by) values ($1,$2,$3,$4) returning id", [a.orgId, a.name, a.criticality, a.userId]);
    const id = r.rows[0].id as string;
    await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: "application.create", targetType: "application", targetId: id, result: "success", requestId: a.requestId });
    return { id, name: a.name, criticality: a.criticality };
  } catch (e) {
    if ((e as { code?: string }).code === "23505") throw new AppError(409, "name_taken", "Application name already used");
    throw e;
  }
}

export async function updateApp(c: pg.PoolClient, a: { orgId: string; userId: string; id: string; version: number; name?: string; criticality?: string; archive?: boolean; requestId?: string }) {
  const r = await c.query(
    `update core.applications set name=coalesce($4,name), criticality=coalesce($5,criticality), status=case when $6 then 'archived' else status end,
       version=version+1, updated_at=now() where organisation_id=$1 and id=$2 and version=$3 returning id`,
    [a.orgId, a.id, a.version, a.name ?? null, a.criticality ?? null, !!a.archive]);
  if (!r.rowCount) {
    const e = await c.query("select 1 from core.applications where organisation_id=$1 and id=$2", [a.orgId, a.id]);
    throw e.rowCount ? new AppError(409, "version_conflict", "Stale version") : notFound();
  }
  await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: a.archive ? "application.archive" : "application.update", targetType: "application", targetId: a.id, result: "success", requestId: a.requestId });
}

export async function createEnv(c: pg.PoolClient, a: { orgId: string; userId: string; appId: string; name: string; type: string; requestId?: string }) {
  try {
    const r = await c.query("insert into core.environments (organisation_id,application_id,name,type) values ($1,$2,$3,$4) returning id", [a.orgId, a.appId, a.name, a.type]);
    await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: "environment.create", targetType: "environment", targetId: r.rows[0].id, result: "success", requestId: a.requestId });
    return { id: r.rows[0].id as string, name: a.name, type: a.type };
  } catch (e) {
    if ((e as { code?: string }).code === "23505") throw new AppError(409, "name_taken", "Environment name already used");
    throw e;
  }
}
export async function listEnvs(c: pg.PoolClient, orgId: string, appId: string) {
  return (await c.query("select id,name,type from core.environments where organisation_id=$1 and application_id=$2 order by name", [orgId, appId])).rows;
}

export async function setGrant(c: pg.PoolClient, a: { orgId: string; userId: string; appId: string; membershipId: string; grant: boolean; requestId?: string }) {
  const m = await c.query("select role from core.memberships where organisation_id=$1 and id=$2 and status='active'", [a.orgId, a.membershipId]);
  if (!m.rows[0]) throw notFound();
  if (!GRANT_SCOPED.has(m.rows[0].role)) throw new AppError(400, "grant_not_applicable", "Grants apply to developer, analyst and auditor roles only");
  await c.query(
    `insert into core.application_grants (organisation_id,application_id,membership_id,granted_by,status) values ($1,$2,$3,$4,$5)
     on conflict (application_id, membership_id) do update set status=excluded.status, granted_by=excluded.granted_by`,
    [a.orgId, a.appId, a.membershipId, a.userId, a.grant ? "active" : "revoked"]);
  await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: a.grant ? "grant.add" : "grant.revoke", targetType: "application", targetId: a.appId, result: "success", requestId: a.requestId, metadata: { membership_id: a.membershipId } });
}
export async function listGrants(c: pg.PoolClient, orgId: string, appId: string) {
  return (await c.query("select membership_id, status from core.application_grants where organisation_id=$1 and application_id=$2", [orgId, appId])).rows;
}
