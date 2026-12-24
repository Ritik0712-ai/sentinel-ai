import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import type pg from "pg";
import { withTenant } from "../db.js";
import { AppError, notFound } from "../errors.js";
import { can, ROLES, type Capability, type Principal } from "../permissions.js";
import { writeAudit } from "../audit.js";
import { getSessionUser, toHeaders, type SessionUser } from "../auth/plugin.js";
import { resolveTrustedOrigins, type Auth } from "../auth/auth.js";
import type { Env } from "@sentinel/config";
import { MailDeliveryError, type Mailer } from "../auth/mailer.js";
import { dispatchEmailBatch, prepareWorkspaceNotifications, sendAccountSecurityEmail } from "../mail/notifications.js";
import * as svc from "./service.js";
import * as sec from "./security.js";
import * as apps from "./apps.js";
import { registerIngestRoutes } from "../ingest/routes.js";
import { registerDetectionRoutes } from "../detection/routes.js";
import { registerIntelligenceRoutes } from "../intelligence/routes.js";
import { registerGovernanceRoutes } from "../governance/routes.js";
import { registerOperationsRoutes } from "../operations/routes.js";
import { registerPlatformRoutes } from "../platform/routes.js";
import { registerVulnerabilityRoutes } from "../security/vulnerabilities.js";
import { registerWebSecurityRoutes } from "../security/web-security.js";
import { registerDlpRoutes } from "../security/dlp.js";
import { registerThreatIntelRoutes } from "../intelligence/threat-intel.js";
import { registerPostureRoutes } from "../security/posture.js";
import { registerDetectionStudioRoutes } from "../detection/studio.js";
import { registerWebhookChannelRoutes } from "../operations/webhooks.js";
import { registerCopilotToolRoutes } from "../intelligence/copilot-tools.js";
import { registerActorSearchComplianceRoutes } from "../security/actors.js";
import { registerEndpointRoutes } from "../endpoint/routes.js";
import { registerSecurityDoctorRoutes } from "../security/doctor.js";
import { registerSupplyChainRoutes } from "../security/supply-chain.js";
import { registerCspmRoutes } from "../security/cspm.js";
import { registerContainerSecurityRoutes } from "../security/containers.js";
import { registerAdvancedDefensiveRoutes } from "../security/advanced-defensive.js";
import { registerFleetRoutes } from "../endpoint/fleet.js";

export interface Ctx {
  pool: pg.Pool;
  auth: Auth;
  mailer: Mailer;
  baseUrl: string;
  env?: Env;
  onWorkQueued?: () => void;
  getWorkerStatus?: () => { enabled: boolean; state: string; processedTotal: number };
  policy?: sec.SecurityPolicy;
}
export type ScopedFn = <T>(c: Ctx, req: FastifyRequest, cap: Capability, fn: (cl: pg.PoolClient, p: Principal, u: SessionUser) => Promise<T>) => Promise<T>;

const uuid = z.string().uuid();
const roleEnum = z.enum(ROLES as [string, ...string[]]);
export const origin = (c: Ctx, req: FastifyRequest) => {
  // CSRF: cookie-authenticated mutations must come from an explicitly trusted web origin.
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return;
  const allowed = c.env
    ? resolveTrustedOrigins(c.env)
    : [new URL(c.baseUrl).origin];
  if (!req.headers.origin || !allowed.includes(req.headers.origin)) {
    throw new AppError(403, "csrf", "Origin not allowed");
  }
};

async function requireUser(c: Ctx, req: FastifyRequest): Promise<SessionUser> {
  origin(c, req);
  const u = await getSessionUser(c.auth, req);
  if (!u) throw new AppError(401, "unauthenticated", "Authentication required");
  return u;
}

/** Resolve principal in scope, enforce privileged session limits & capability, run fn in the tenant transaction. */
async function scoped<T>(c: Ctx, req: FastifyRequest, cap: Capability, fn: (cl: pg.PoolClient, p: Principal, u: SessionUser) => Promise<T>): Promise<T> {
  const user = await requireUser(c, req);
  const orgId = uuid.safeParse((req.params as { orgId?: string }).orgId);
  if (!orgId.success) throw notFound();
  const pol = c.policy ?? sec.DEFAULT_POLICY;
  const decision = await withTenant(c.pool, { userId: user.id, orgId: orgId.data }, async (cl) => {
    const m = await svc.getMembership(cl, orgId.data, user.id, cap === "organisation.delete");
    if (!m) return null; // uniform 404 for non-members
    const ses = await sec.enforcePrivilegedSession(cl, { userId: user.id, sessionId: user.sessionId, sessionCreatedAt: user.sessionCreatedAt, role: m.role }, pol);
    if (ses !== "ok") {
      await sec.revokeSession(cl, user.id, user.sessionId);
      await writeAudit(cl, { orgId: orgId.data, actorId: user.id, action: "session.expired", targetType: "session", targetId: user.sessionId, result: "denied", requestId: req.id, metadata: { reason: ses } });
      return { expired: ses } as const;
    }
    const principal: Principal = { userId: user.id, orgId: orgId.data, role: m.role, mfaEnabled: user.twoFactorEnabled };
    const d = can(principal, cap);
    if (!d.ok) await writeAudit(cl, { orgId: orgId.data, actorId: user.id, action: cap, targetType: "capability", result: "denied", requestId: req.id, metadata: { code: d.code } });
    return { principal, d } as const;
  });
  if (!decision) throw notFound();
  if ("expired" in decision) throw new AppError(401, "session_expired", "Privileged session expired; please sign in again");
  if (!decision.d.ok) throw new AppError(403, decision.d.code, decision.d.code === "mfa_required" ? "Enrol TOTP before using this capability" : "Forbidden");
  return withTenant(c.pool, { userId: user.id, orgId: orgId.data, exclusiveWorkspace: cap === "organisation.delete" }, async (cl) => {
    // Re-verify membership inside the mutating transaction (revocation is immediate).
    const m = await svc.getMembership(cl, orgId.data, user.id, cap === "organisation.delete");
    if (!m || m.role !== decision.principal.role) throw notFound();
    const scope = apps.ORG_WIDE.has(m.role) ? "" : apps.GRANT_SCOPED.has(m.role) ? "grants" : "none";
    await cl.query("select set_config('app.project_scope',$1,true)", [scope]);
    return fn(cl, decision.principal, user);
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
    const inv = await scoped(c, req, "membership.manage", async (cl, p, u) => {
      const b = z.object({ email: z.string().email().max(254), role: roleEnum }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input", b.error.issues.map((i) => ({ field: i.path.join("."), reason: i.message })));
      const orgRow = (await cl.query<{ name: string }>("select name from core.organisations where id=$1", [p.orgId])).rows[0];
      const created = await svc.createInvitation(cl, { orgId: p.orgId, actor: p, email: b.data.email, role: b.data.role as never, requestId: req.id });
      return { ...created, orgId: p.orgId, orgName: orgRow?.name, role: b.data.role, inviterEmail: u.email };
    });
    try {
      await c.mailer.sendTemplate(
        inv.email,
        {
          category: "workspace_invitation",
          orgName: inv.orgName,
          role: inv.role,
          inviterEmail: inv.inviterEmail,
          expiresIso: inv.expires.toISOString(),
          url: `${c.baseUrl}/invite/${inv.token}`,
        },
        { orgId: inv.orgId, dedupeKey: `invite:${inv.id}` },
      );
    } catch (err) {
      if (err instanceof MailDeliveryError) throw new AppError(503, err.code, err.safeMessage);
      throw new AppError(503, "email_delivery_failed", "Failed to deliver workspace invitation email.");
    }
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

  app.route({ method: "PATCH", url: `${O}/:orgId/settings`, config: { access: "organisation.manage" }, handler: async (req) =>
    scoped(c, req, "organisation.manage", async (cl, p) => {
      const b = z.object({ name: z.string().min(2).max(80), version: z.number().int().positive() }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
      return svc.updateOrganisation(cl, { orgId: p.orgId, actorId: p.userId, name: b.data.name, version: b.data.version, requestId: req.id });
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/transfer-owner`, config: { access: "organisation.transfer" }, handler: async (req) => {
    const res = await scoped(c, req, "organisation.transfer", async (cl, p, u) => {
      await sec.requireStepUp(cl, u.id, u.sessionId);
      const b = z.object({ memberId: uuid, version: z.number().int().positive() }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
      await svc.transferOwnership(cl, { orgId: p.orgId, actorId: p.userId, targetMemberId: b.data.memberId, version: b.data.version, requestId: req.id });
      const dedupePrefix = `sec:owner_transfer:${p.orgId}:${b.data.version}`;
      const notif = await prepareWorkspaceNotifications(cl, {
        orgId: p.orgId,
        roles: ["owner", "admin"],
        kind: "security_notification",
        title: "Workspace ownership was transferred",
        dedupePrefix,
      });
      return { orgId: p.orgId, actorEmail: u.email, dedupePrefix, ...notif };
    });
    await dispatchEmailBatch(
      c.mailer,
      res.emailRecipients,
      () => ({
        category: "security_notification",
        orgName: res.orgName,
        eventTitle: "Workspace Ownership Transferred",
        summary: `Primary ownership of workspace '${res.orgName}' was transferred following step-up verification.`,
        actorEmail: res.actorEmail,
        url: `${c.baseUrl}/app/${res.orgId}`,
      }),
      { orgId: res.orgId, dedupePrefix: res.dedupePrefix },
    );
    return { ok: true };
  } });

  app.route({ method: "POST", url: "/api/v1/account/step-up", config: { access: "session" }, handler: async (req) => {
    const u = await requireUser(c, req);
    const pol = c.policy ?? sec.DEFAULT_POLICY;
    const b = z.discriminatedUnion("method", [
      z.object({ method: z.literal("totp"), code: z.string().trim().regex(/^\d{6}$/) }).strict(),
      z.object({ method: z.literal("backup_code"), code: z.string().trim().min(5).max(32) }).strict(),
      z.object({ method: z.literal("password"), password: z.string().min(1).max(128) }).strict(),
    ]).safeParse(req.body);
    if (!b.success) throw new AppError(400, "invalid_body", "Invalid verification code format");
    if (u.twoFactorEnabled && b.data.method === "password") {
      throw new AppError(403, "totp_required", "Second-factor verification (authenticator code or recovery code) is required");
    }
    if (!u.twoFactorEnabled && (b.data.method === "totp" || b.data.method === "backup_code")) {
      throw new AppError(400, "two_factor_not_enabled", "Two-factor authentication is not enabled on this account");
    }
    try {
      if (b.data.method === "totp") {
        await c.auth.api.verifyTOTP({ body: { code: b.data.code }, headers: toHeaders(req) });
      } else if (b.data.method === "backup_code") {
        await c.auth.api.verifyBackupCode({ body: { code: b.data.code }, headers: toHeaders(req) });
      } else {
        await c.auth.api.verifyPassword({ body: { password: b.data.password }, headers: toHeaders(req) });
      }
    } catch {
      throw new AppError(
        403,
        "step_up_failed",
        b.data.method === "backup_code"
          ? "Invalid or already-used recovery code."
          : b.data.method === "totp"
            ? "Invalid 6-digit authenticator code."
            : "Password verification failed.",
      );
    }
    await withTenant(c.pool, { userId: u.id }, (cl) => sec.recordStepUp(cl, u.id, u.sessionId, b.data.method, pol));
    return { ok: true, method: b.data.method, expires_in_seconds: Math.floor(pol.stepUpMs / 1000) };
  } });

  app.route({ method: "GET", url: "/api/v1/account/mfa/status", config: { access: "session" }, handler: async (req, reply) => {
    const u = await requireUser(c, req);
    reply.header("cache-control", "no-store");
    const tf = await withTenant(c.pool, { userId: u.id }, async (cl) => {
      const r = await cl.query<{
        verified: boolean | null;
        failed_count: number | null;
        locked_until: string | null;
      }>(
        `select verified, "failedVerificationCount" as failed_count, "lockedUntil"::text as locked_until
         from identity."twoFactor" where "userId" = $1 limit 1`,
        [u.id],
      );
      return r.rows[0] ?? null;
    });

    let remainingRecoveryCodes: number | null = null;
    if (u.twoFactorEnabled && tf) {
      try {
        const viewed = (await (c.auth.api as unknown as {
          viewBackupCodes: (a: { body: { userId: string } }) => Promise<{ backupCodes?: string[] }>;
        }).viewBackupCodes({ body: { userId: u.id } })) as { backupCodes?: string[] };
        if (Array.isArray(viewed?.backupCodes)) {
          remainingRecoveryCodes = viewed.backupCodes.length;
        }
      } catch {
        remainingRecoveryCodes = null;
      }
    }

    return {
      email: u.email,
      enabled: u.twoFactorEnabled,
      pending_enrolment: Boolean(!u.twoFactorEnabled && tf && tf.verified === false),
      remaining_recovery_codes: remainingRecoveryCodes,
      locked_until: tf?.locked_until ?? null,
      server_unix_ms: Date.now(),
    };
  } });

  app.route({ method: "DELETE", url: "/api/v1/account/mfa/pending", config: { access: "session" }, handler: async (req) => {
    const u = await requireUser(c, req);
    if (u.twoFactorEnabled) throw new AppError(409, "mfa_already_enabled", "Two-factor authentication is already active");
    await withTenant(c.pool, { userId: u.id }, (cl) =>
      cl.query('delete from identity."twoFactor" where "userId"=$1 and coalesce(verified,false)=false', [u.id]),
    );
    return { ok: true };
  } });

  app.route({ method: "GET", url: "/api/v1/account/sessions", config: { access: "session" }, handler: async (req) => {
    const u = await requireUser(c, req);
    return { sessions: await withTenant(c.pool, { userId: u.id }, (cl) => sec.listSessions(cl, u.id, u.sessionId)) };
  } });

  app.route({ method: "DELETE", url: "/api/v1/account/sessions/:id", config: { access: "session" }, handler: async (req, reply) => {
    const u = await requireUser(c, req);
    const id = z.string().min(1).max(128).safeParse((req.params as { id: string }).id);
    if (!id.success) throw notFound();
    const ok = await withTenant(c.pool, { userId: u.id }, (cl) => sec.revokeSession(cl, u.id, id.data));
    if (!ok) throw notFound();
    return reply.code(204).send();
  } });

  app.route({ method: "POST", url: "/api/v1/account/sessions/revoke-others", config: { access: "session" }, handler: async (req) => {
    const u = await requireUser(c, req);
    const revoked = await withTenant(c.pool, { userId: u.id }, (cl) => sec.revokeOthers(cl, u.id, u.sessionId));
    if (revoked > 0) {
      const bucket = new Date().toISOString().slice(0, 16);
      await sendAccountSecurityEmail(c.pool, c.mailer, {
        userId: u.id,
        email: u.email,
        eventTitle: "Active Sessions Revoked",
        summary: `${revoked} other active session(s) on your Sentinel AI account were signed out.`,
        url: `${c.baseUrl}/account/security`,
        dedupeKey: `sec:revoke_others:${u.id}:${bucket}`,
      });
    }
    return { revoked };
  } });

  // Applications, environments & per-app grants
  app.route({ method: "GET", url: `${O}/:orgId/applications`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => ({ applications: await apps.listApps(cl, p) })) });

  app.route({ method: "POST", url: `${O}/:orgId/applications`, config: { access: "application.manage" }, handler: async (req, reply) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      if (p.role === "developer") throw new AppError(403, "forbidden", "Only org-wide roles may create applications");
      const b = z.object({ name: z.string().min(2).max(80), criticality: z.enum(["low", "medium", "high", "critical"]).default("medium") }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
      return reply.code(201).send(await apps.createApp(cl, { orgId: p.orgId, userId: p.userId, name: b.data.name, criticality: b.data.criticality, requestId: req.id }));
    }) });

  app.route({ method: "PATCH", url: `${O}/:orgId/applications/:appId`, config: { access: "application.manage" }, handler: async (req) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const appId = uuid.safeParse((req.params as { appId: string }).appId);
      const b = z.object({ version: z.number().int().positive(), name: z.string().min(2).max(80).optional(), criticality: z.enum(["low", "medium", "high", "critical"]).optional(), archive: z.boolean().optional() }).strict().safeParse(req.body);
      if (!appId.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      if (!(await apps.hasAppAccess(cl, p, appId.data))) throw notFound();
      await apps.updateApp(cl, { orgId: p.orgId, userId: p.userId, id: appId.data, ...b.data, requestId: req.id });
      return { ok: true };
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/applications/:appId/environments`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const appId = uuid.safeParse((req.params as { appId: string }).appId);
      if (!appId.success || !(await apps.hasAppAccess(cl, p, appId.data))) throw notFound();
      return { environments: await apps.listEnvs(cl, p.orgId, appId.data) };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/applications/:appId/environments`, config: { access: "application.manage" }, handler: async (req, reply) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const appId = uuid.safeParse((req.params as { appId: string }).appId);
      const b = z.object({ name: z.string().min(2).max(60), type: z.enum(["production", "staging", "development", "test"]) }).strict().safeParse(req.body);
      if (!appId.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      if (!(await apps.hasAppAccess(cl, p, appId.data))) throw notFound();
      return reply.code(201).send(await apps.createEnv(cl, { orgId: p.orgId, userId: p.userId, appId: appId.data, name: b.data.name, type: b.data.type, requestId: req.id }));
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/applications/:appId/grants`, config: { access: "membership.manage" }, handler: async (req) =>
    scoped(c, req, "membership.manage", async (cl, p) => {
      const appId = uuid.safeParse((req.params as { appId: string }).appId);
      if (!appId.success || !(await apps.hasAppAccess(cl, p, appId.data))) throw notFound();
      return { grants: await apps.listGrants(cl, p.orgId, appId.data) };
    }) });

  app.route({ method: "PUT", url: `${O}/:orgId/applications/:appId/grants`, config: { access: "membership.manage" }, handler: async (req) =>
    scoped(c, req, "membership.manage", async (cl, p) => {
      const appId = uuid.safeParse((req.params as { appId: string }).appId);
      const b = z.object({ membershipId: uuid, grant: z.boolean() }).strict().safeParse(req.body);
      if (!appId.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      if (!(await apps.hasAppAccess(cl, p, appId.data))) throw notFound();
      await apps.setGrant(cl, { orgId: p.orgId, userId: p.userId, appId: appId.data, membershipId: b.data.membershipId, grant: b.data.grant, requestId: req.id });
      return { ok: true };
    }) });

  registerIngestRoutes(app, c, scoped);
  registerDetectionRoutes(app, c, scoped);
  registerIntelligenceRoutes(app, c, scoped);
  registerGovernanceRoutes(app, c, scoped);
  registerOperationsRoutes(app, c, scoped, requireUser);
  registerPlatformRoutes(app, c, requireUser);
  registerVulnerabilityRoutes(app, c, scoped);
  registerWebSecurityRoutes(app, c, scoped);
  registerDlpRoutes(app, c, scoped);
  registerThreatIntelRoutes(app, c, scoped);
  registerPostureRoutes(app, c, scoped);
  registerDetectionStudioRoutes(app, c, scoped);
  registerWebhookChannelRoutes(app, c, scoped);
  registerCopilotToolRoutes(app, c, scoped);
  registerActorSearchComplianceRoutes(app, c, scoped);
  registerEndpointRoutes(app, c, scoped);
  registerSecurityDoctorRoutes(app, c, scoped);
  registerSupplyChainRoutes(app, c, scoped);
  registerCspmRoutes(app, c, scoped);
  registerContainerSecurityRoutes(app, c, scoped);
  registerAdvancedDefensiveRoutes(app, c, scoped);
  registerFleetRoutes(app, c, scoped);
}
