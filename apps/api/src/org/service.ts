import { createHash, randomBytes, randomUUID } from "node:crypto";
import type pg from "pg";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import { assignableRoles, canModifyMember, type Role } from "../permissions.js";

export const digest = (t: string) => createHash("sha256").update(t).digest("hex");

export async function createOrganisation(c: pg.PoolClient, userId: string, name: string, slug: string, requestId?: string) {
  const id = randomUUID();
  // Policies require app.organisation_id = new id; set it in this tx.
  await c.query("select set_config('app.organisation_id',$1,true)", [id]);
  try {
    await c.query("insert into core.organisations (id,name,slug,created_by) values ($1,$2,$3,$4)", [id, name, slug, userId]);
  } catch (e) {
    if ((e as { code?: string }).code === "23505") throw new AppError(409, "slug_taken", "Slug already in use");
    throw e;
  }
  await c.query("insert into core.memberships (organisation_id,user_id,role) values ($1,$2,'owner')", [id, userId]);
  await writeAudit(c, { orgId: id, actorId: userId, action: "organisation.create", targetType: "organisation", targetId: id, result: "success", requestId });
  return { id, name, slug, role: "owner" as Role };
}

export async function listOrganisations(c: pg.PoolClient, userId: string) {
  const r = await c.query(
    `select o.id, o.name, o.slug, m.role from core.memberships m join core.organisations o on o.id = m.organisation_id
     where m.user_id=$1 and m.status='active' and o.status <> 'deleted' order by o.name`, [userId]);
  return r.rows;
}

export async function getMembership(c: pg.PoolClient, orgId: string, userId: string, allowDeletion = false): Promise<{ id: string; role: Role } | null> {
  const r = await c.query(
    `select m.id, m.role from core.memberships m join core.organisations o on o.id=m.organisation_id
     where m.organisation_id=$1 and m.user_id=$2 and m.status='active'
       and (o.status not in ('deleted','deletion_requested') or ($3 and o.status='deletion_requested'))`,
    [orgId, userId, allowDeletion],
  );
  return r.rows[0] ?? null;
}

export async function listMembers(c: pg.PoolClient, orgId: string) {
  const r = await c.query(
    `select m.id, m.user_id, u.email, u.name, m.role, m.status, m.version from core.memberships m
     join identity."user" u on u.id = m.user_id where m.organisation_id=$1 and m.status='active' order by u.email`, [orgId]);
  return r.rows;
}

async function loadMember(c: pg.PoolClient, orgId: string, memberId: string) {
  const r = await c.query("select id, user_id, role, version from core.memberships where organisation_id=$1 and id=$2 and status='active'", [orgId, memberId]);
  if (!r.rows[0]) throw notFound();
  return r.rows[0] as { id: string; user_id: string; role: Role; version: number };
}

export async function changeRole(c: pg.PoolClient, a: { orgId: string; actor: { userId: string; role: Role }; memberId: string; role: Role; version: number; requestId?: string }) {
  const t = await loadMember(c, a.orgId, a.memberId);
  if (!assignableRoles(a.actor.role).includes(a.role) || !canModifyMember(a.actor.role, t.role)) throw new AppError(403, "forbidden", "Role change not permitted");
  if (t.version !== a.version) throw new AppError(409, "version_conflict", "Stale version");
  try {
    await c.query("update core.memberships set role=$1, version=version+1, updated_at=now() where id=$2", [a.role, t.id]);
  } catch (e) { mapLastOwner(e); }
  await writeAudit(c, { orgId: a.orgId, actorId: a.actor.userId, action: "membership.role_change", targetType: "membership", targetId: t.id, result: "success", requestId: a.requestId, metadata: { from: t.role, to: a.role } });
}

export async function removeMember(c: pg.PoolClient, a: { orgId: string; actor: { userId: string; role: Role }; memberId: string; requestId?: string }) {
  const t = await loadMember(c, a.orgId, a.memberId);
  if (!canModifyMember(a.actor.role, t.role)) throw new AppError(403, "forbidden", "Removal not permitted");
  try {
    await c.query("update core.memberships set status='removed', version=version+1, updated_at=now() where id=$1", [t.id]);
  } catch (e) { mapLastOwner(e); }
  await writeAudit(c, { orgId: a.orgId, actorId: a.actor.userId, action: "membership.remove", targetType: "membership", targetId: t.id, result: "success", requestId: a.requestId, metadata: { role: t.role } });
}

function mapLastOwner(e: unknown): never {
  if ((e as { message?: string }).message === "last_owner") throw new AppError(409, "last_owner", "An organisation must keep at least one active owner");
  throw e;
}

export async function createInvitation(c: pg.PoolClient, a: { orgId: string; actor: { userId: string; role: Role }; email: string; role: Role; requestId?: string }) {
  if (!assignableRoles(a.actor.role).includes(a.role)) throw new AppError(403, "forbidden", "Role not delegable");
  const email = a.email.toLowerCase();
  const exists = await c.query(
    `select 1 from core.memberships m join identity."user" u on u.id=m.user_id where m.organisation_id=$1 and lower(u.email)=$2 and m.status='active'`, [a.orgId, email]);
  if (exists.rowCount) throw new AppError(409, "already_member", "Already a member");
  const token = randomBytes(32).toString("base64url");
  const expires = new Date(Date.now() + 7 * 24 * 3600 * 1000);
  let id: string;
  try {
    const r = await c.query(
      "insert into core.invitations (organisation_id,email,role,token_digest,invited_by,expires_at) values ($1,$2,$3,$4,$5,$6) returning id",
      [a.orgId, email, a.role, digest(token), a.actor.userId, expires]);
    id = r.rows[0].id;
  } catch (e) {
    if ((e as { code?: string }).code === "23505") throw new AppError(409, "invitation_pending", "Invitation already pending");
    throw e;
  }
  await writeAudit(c, { orgId: a.orgId, actorId: a.actor.userId, action: "invitation.create", targetType: "invitation", targetId: id, result: "success", requestId: a.requestId, metadata: { role: a.role } });
  return { id, token, email, expires };
}

export async function revokeInvitation(c: pg.PoolClient, a: { orgId: string; actorId: string; id: string; requestId?: string }) {
  const r = await c.query("update core.invitations set status='revoked' where organisation_id=$1 and id=$2 and status='pending' returning id", [a.orgId, a.id]);
  if (!r.rowCount) throw notFound();
  await writeAudit(c, { orgId: a.orgId, actorId: a.actorId, action: "invitation.revoke", targetType: "invitation", targetId: a.id, result: "success", requestId: a.requestId });
}

export async function listInvitations(c: pg.PoolClient, orgId: string) {
  const r = await c.query("select id,email,role,status,expires_at from core.invitations where organisation_id=$1 order by created_at desc limit 100", [orgId]);
  return r.rows;
}

/** Caller already set app.invite_digest + app.user_id. Recipient-bound, idempotent. */
export async function acceptInvitation(c: pg.PoolClient, user: { id: string; email: string }, token: string, requestId?: string) {
  const r = await c.query("select id, organisation_id, email, role, status, expires_at from core.invitations where token_digest=$1", [digest(token)]);
  const inv = r.rows[0];
  if (!inv || inv.email !== user.email.toLowerCase()) throw notFound();
  await c.query("select set_config('app.organisation_id',$1,true)", [inv.organisation_id]);
  const existing = await c.query("select status from core.memberships where organisation_id=$1 and user_id=$2", [inv.organisation_id, user.id]);
  if (inv.status === "accepted" && existing.rows[0]?.status === "active") return { organisationId: inv.organisation_id, role: inv.role as Role };
  if (inv.status !== "pending" || new Date(inv.expires_at) < new Date()) throw new AppError(410, "invitation_unavailable", "Invitation is expired or no longer valid");
  await c.query(
    `insert into core.memberships (organisation_id,user_id,role) values ($1,$2,$3)
     on conflict (organisation_id,user_id) do update set role=excluded.role, status='active', version=core.memberships.version+1, updated_at=now()`,
    [inv.organisation_id, user.id, inv.role]);
  await c.query("update core.invitations set status='accepted', accepted_by=$1 where id=$2", [user.id, inv.id]);
  await writeAudit(c, { orgId: inv.organisation_id, actorId: user.id, action: "invitation.accept", targetType: "invitation", targetId: inv.id, result: "success", requestId, metadata: { role: inv.role } });
  return { organisationId: inv.organisation_id as string, role: inv.role as Role };
}

export async function listAudit(c: pg.PoolClient, orgId: string, limit: number) {
  const r = await c.query(
    `select seq, actor_id, action, target_type, target_id, result, created_at, metadata
     from core.audit_records a where a.organisation_id=$1 and (not core.project_scope_limited()
       or (a.target_type='application' and exists (
         select 1 from core.applications p where p.organisation_id=a.organisation_id
           and p.id::text=a.target_id and core.project_permitted(p.organisation_id,p.id)))
       or (a.target_type='incident' and exists (
         select 1 from incidents.incidents i where i.organisation_id=a.organisation_id and i.id::text=a.target_id))
       or (a.target_type='integration' and exists (
         select 1 from core.integrations i where i.organisation_id=a.organisation_id and i.id::text=a.target_id))
       or (a.target_type='environment' and exists (
         select 1 from core.environments e where e.organisation_id=a.organisation_id and e.id::text=a.target_id)))
     order by seq desc limit $2`, [orgId, limit]);
  return r.rows;
}

export async function updateOrganisation(c: pg.PoolClient, a: { orgId: string; actorId: string; name: string; version: number; requestId?: string }) {
  const r = await c.query(
    "update core.organisations set name=$1, version=version+1, updated_at=now() where id=$2 and version=$3 returning id, name, slug, status, version",
    [a.name, a.orgId, a.version]);
  if (!r.rowCount) {
    const e = await c.query("select 1 from core.organisations where id=$1", [a.orgId]);
    throw e.rowCount ? new AppError(409, "version_conflict", "Stale version") : notFound();
  }
  await writeAudit(c, { orgId: a.orgId, actorId: a.actorId, action: "organisation.update", targetType: "organisation", targetId: a.orgId, result: "success", requestId: a.requestId, metadata: { name: a.name } });
  return r.rows[0];
}

export async function transferOwnership(c: pg.PoolClient, a: { orgId: string; actorId: string; targetMemberId: string; version: number; requestId?: string }) {
  const org = await c.query("select version from core.organisations where id=$1 for update", [a.orgId]);
  if (!org.rows[0]) throw notFound();
  if (org.rows[0].version !== a.version) throw new AppError(409, "version_conflict", "Stale version");
  const actor = await c.query("select id, role from core.memberships where organisation_id=$1 and user_id=$2 and status='active'", [a.orgId, a.actorId]);
  if (!actor.rows[0] || actor.rows[0].role !== "owner") throw new AppError(403, "forbidden", "Owner only");
  const target = await loadMember(c, a.orgId, a.targetMemberId);
  if (target.user_id === a.actorId || target.role === "owner") throw new AppError(409, "invalid_transfer_target", "Target must be another active non-owner member");
  // Promote target first so last-owner trigger sees >= 2 owners, then demote actor to admin.
  await c.query("update core.memberships set role='owner', version=version+1, updated_at=now() where id=$1", [target.id]);
  await c.query("update core.memberships set role='admin', version=version+1, updated_at=now() where id=$1", [actor.rows[0].id]);
  await c.query("update core.organisations set version=version+1, updated_at=now() where id=$1", [a.orgId]);
  await writeAudit(c, { orgId: a.orgId, actorId: a.actorId, action: "organisation.transfer_owner", targetType: "membership", targetId: target.id, result: "success", requestId: a.requestId, metadata: { new_owner_user_id: target.user_id } });
}
