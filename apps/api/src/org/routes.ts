import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import type pg from "pg";
import { withTenant } from "../db.js";
import { AppError, notFound } from "../errors.js";
import { can, ROLES, type Capability, type Principal } from "../permissions.js";
import { writeAudit } from "../audit.js";
import { getSessionUser, type SessionUser } from "../auth/plugin.js";
import type { Auth } from "../auth/auth.js";
import type { Mailer } from "../auth/mailer.js";
import * as svc from "./service.js";

export interface Ctx { pool: pg.Pool; auth: Auth; mailer: Mailer; baseUrl: string }

const uuid = z.string().uuid();
const roleEnum = z.enum(ROLES as [string, ...string[]]);
const origin = (c: Ctx, req: FastifyRequest) => {
  // CSRF: cookie-authenticated mutations must come from our own origin.
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return;
  if (req.headers.origin !== new URL(c.baseUrl).origin) throw new AppError(403, "csrf", "Origin not allowed");
};

async function requireUser(c: Ctx, req: FastifyRequest): Promise<SessionUser> {
  origin(c, req);
  const u = await getSessionUser(c.auth, req);
  if (!u) throw new AppError(401, "unauthenticated", "Authentication required");
  return u;
}

/** Resolve principal in scope, enforce capability, run fn in the tenant transaction. */
async function scoped<T>(c: Ctx, req: FastifyRequest, cap: Capability, fn: (cl: pg.PoolClient, p: Principal) => Promise<T>): Promise<T> {
  const user = await requireUser(c, req);
  const orgId = uuid.safeParse((req.params as { orgId?: string }).orgId);
  if (!orgId.success) throw notFound();
  const decision = await withTenant(c.pool, { userId: user.id, orgId: orgId.data }, async (cl) => {
    const m = await svc.getMembership(cl, orgId.data, user.id);
    if (!m) return null; // uniform 404 for non-members
    const principal: Principal = { userId: user.id, orgId: orgId.data, role: m.role, mfaEnabled: user.twoFactorEnabled };
    const d = can(principal, cap);
    if (!d.ok) await writeAudit(cl, { orgId: orgId.data, actorId: user.id, action: cap, targetType: "capability", result: "denied", requestId: req.id, metadata: { code: d.code } });
    return { principal, d };
  });
  if (!decision) throw notFound();
  if (!decision.d.ok) throw new AppError(403, decision.d.code, decision.d.code === "mfa_required" ? "Enrol TOTP before using this capability" : "Forbidden");
  return withTenant(c.pool, { userId: user.id, orgId: orgId.data }, async (cl) => {
    // Re-verify membership inside the mutating transaction (revocation is immediate).
    const m = await svc.getMembership(cl, orgId.data, user.id);
    if (!m || m.role !== decision.principal.role) throw notFound();
    return fn(cl, decision.principal);
  });
}

export function registerOrgRoutes(app: FastifyInstance, c: Ctx) {
  const O = "/api/v1/organisations";

  app.route({ method: "POST", url: O, config: { access: "session" }, handler: async (req, reply) => {
    const u = await requireUser(c, req);
    const body = z.object({ name: z.string().min(2).max(80), slug: z.string().regex(/^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$/) }).strict().safeParse(req.body);
    if (!body.success) throw new AppError(400, "invalid_body", "Invalid body", body.error.issues.map((i) => ({ field: i.path.join("."), reason: i.message })));
    const org = await withTenant(c.pool, { userId: u.id }, (cl) => svc.createOrganisation(cl, u.id, body.data.name, body.data.slug, req.id));
    return reply.code(201).send(org);
  } });

  app.route({ method: "GET", url: O, config: { access: "session" }, handler: async (req) => {
    const u = await requireUser(c, req);
    return { organisations: await withTenant(c.pool, { userId: u.id }, (cl) => svc.listOrganisations(cl, u.id)) };
  } });

  app.route({ method: "GET", url: `${O}/:orgId`, config: { access: "organisation.read" }, handler: async (req) =>
    scoped(c, req, "organisation.read", async (cl, p) => {
      const r = await cl.query("select id,name,slug,status,version from core.organisations where id=$1", [p.orgId]);
      return { ...r.rows[0], role: p.role };
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/members`, config: { access: "organisation.read" }, handler: async (req) =>
    scoped(c, req, "organisation.read", async (cl, p) => ({ members: await svc.listMembers(cl, p.orgId) })) });

  app.route({ method: "PATCH", url: `${O}/:orgId/members/:memberId`, config: { access: "membership.manage" }, handler: async (req) =>
    scoped(c, req, "membership.manage", async (cl, p) => {
      const b = z.object({ role: roleEnum, version: z.number().int().positive() }).strict().safeParse(req.body);
      const mid = uuid.safeParse((req.params as { memberId: string }).memberId);
      if (!b.success || !mid.success) throw new AppError(400, "invalid_body", "Invalid input");
      await svc.changeRole(cl, { orgId: p.orgId, actor: p, memberId: mid.data, role: b.data.role as never, version: b.data.version, requestId: req.id });
      return { ok: true };
    }) });

  app.route({ method: "DELETE", url: `${O}/:orgId/members/:memberId`, config: { access: "membership.manage" }, handler: async (req, reply) =>
    scoped(c, req, "membership.manage", async (cl, p) => {
      const mid = uuid.safeParse((req.params as { memberId: string }).memberId);
      if (!mid.success) throw notFound();
      await svc.removeMember(cl, { orgId: p.orgId, actor: p, memberId: mid.data, requestId: req.id });
      return reply.code(204).send();
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/invitations`, config: { access: "membership.manage" }, handler: async (req) =>
    scoped(c, req, "membership.manage", async (cl, p) => ({ invitations: await svc.listInvitations(cl, p.orgId) })) });

  app.route({ method: "POST", url: `${O}/:orgId/invitations`, config: { access: "membership.manage" }, handler: async (req, reply) => {
    const inv = await scoped(c, req, "membership.manage", async (cl, p) => {
      const b = z.object({ email: z.string().email().max(254), role: roleEnum }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input", b.error.issues.map((i) => ({ field: i.path.join("."), reason: i.message })));
      return svc.createInvitation(cl, { orgId: p.orgId, actor: p, email: b.data.email, role: b.data.role as never, requestId: req.id });
    });
    await c.mailer.send(inv.email, "You're invited to Sentinel AI", `Accept (expires ${inv.expires.toISOString()}): ${c.baseUrl}/invite/${inv.token}`);
    return reply.code(201).send({ id: inv.id, email: inv.email, expires_at: inv.expires });
  } });

  app.route({ method: "POST", url: `${O}/:orgId/invitations/:id/revoke`, config: { access: "membership.manage" }, handler: async (req, reply) =>
    scoped(c, req, "membership.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      await svc.revokeInvitation(cl, { orgId: p.orgId, actorId: p.userId, id: id.data, requestId: req.id });
      return reply.code(204).send();
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/audit`, config: { access: "audit.read" }, handler: async (req) =>
    scoped(c, req, "audit.read", async (cl, p) => ({ records: await svc.listAudit(cl, p.orgId, 100) })) });

  app.route({ method: "POST", url: "/api/v1/invitations/accept", config: { access: "session" }, handler: async (req) => {
    const u = await requireUser(c, req);
    const b = z.object({ token: z.string().min(20).max(200) }).strict().safeParse(req.body);
    if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
    return withTenant(c.pool, { userId: u.id, inviteDigest: svc.digest(b.data.token) }, (cl) => svc.acceptInvitation(cl, u, b.data.token, req.id));
  } });
}
