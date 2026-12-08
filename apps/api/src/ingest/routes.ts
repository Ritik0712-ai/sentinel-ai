import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import { getDatabaseSizeMb } from "@sentinel/database";
import { AppError, notFound } from "../errors.js";
import { withTenant } from "../db.js";
import * as apps from "../org/apps.js";
import * as sec from "../org/security.js";
import type { Ctx, ScopedFn } from "../org/routes.js";
import { ingestBatchSchema } from "./schema.js";
import * as svc from "./service.js";

const uuid = z.string().uuid();

async function requireIngestPrincipal(c: Ctx, req: FastifyRequest): Promise<svc.IngestPrincipal> {
  const h = req.headers.authorization;
  if (!h || !h.startsWith("Bearer ")) throw new AppError(401, "unauthenticated", "Bearer credential required");
  const p = await svc.authenticateIngestKey(c.pool, h.slice(7).trim());
  if (!p) throw new AppError(401, "invalid_credential", "Invalid, expired, or revoked credential");
  return p;
}

export function registerIngestRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  app.route({ method: "GET", url: `${O}/:orgId/integrations`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const appId = (req.query as { application_id?: string }).application_id;
      if (appId) {
        if (!uuid.safeParse(appId).success || !(await apps.hasAppAccess(cl, p, appId))) throw notFound();
      }
      return { integrations: await svc.listIntegrations(cl, p.orgId, appId) };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/integrations`, config: { access: "application.manage" }, handler: async (req, reply) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const b = z.object({
        application_id: uuid, environment_id: uuid, name: z.string().min(2).max(80),
        source_type: z.enum(["typescript_sdk", "express", "nextjs", "rest_api", "webhook"]),
      }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
      if (!(await apps.hasAppAccess(cl, p, b.data.application_id))) throw notFound();
      const res = await svc.createIntegration(cl, { orgId: p.orgId, userId: p.userId, appId: b.data.application_id, envId: b.data.environment_id, name: b.data.name, sourceType: b.data.source_type, requestId: req.id });
      return reply.code(201).send(res);
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/integrations/:id/health`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      return svc.getIntegrationHealth(cl, p.orgId, id.data);
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/integrations/:id/health-check`, config: { access: "application.manage" }, handler: async (req) => {
    const res = await scoped(c, req, "application.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({ stale_after_minutes: z.number().int().min(1).max(10080).default(1440) }).strict().safeParse(req.body ?? {});
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      return svc.evaluateIntegrationHealth(cl, p.orgId, id.data, b.data.stale_after_minutes);
    });
    await c.mailer.flushQueued();
    return res;
  } });

  app.route({ method: "POST", url: `${O}/:orgId/integrations/:id/credentials`, config: { access: "credential.manage" }, handler: async (req, reply) =>
    scoped(c, req, "credential.manage", async (cl, p, u) => {
      await sec.requireStepUp(cl, u.id, u.sessionId);
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({ expires_in_days: z.number().int().min(1).max(365).optional() }).strict().safeParse(req.body ?? {});
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      return reply.code(201).send(await svc.createCredential(cl, { orgId: p.orgId, userId: p.userId, integrationId: id.data, expiresInDays: b.data.expires_in_days, requestId: req.id }));
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/credentials/:id/rotate`, config: { access: "credential.manage" }, handler: async (req) =>
    scoped(c, req, "credential.manage", async (cl, p, u) => {
      await sec.requireStepUp(cl, u.id, u.sessionId);
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      return svc.rotateCredential(cl, { orgId: p.orgId, userId: p.userId, credentialId: id.data, requestId: req.id });
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/credentials/:id/revoke`, config: { access: "credential.manage" }, handler: async (req, reply) =>
    scoped(c, req, "credential.manage", async (cl, p, u) => {
      await sec.requireStepUp(cl, u.id, u.sessionId);
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      await svc.revokeCredential(cl, { orgId: p.orgId, userId: p.userId, credentialId: id.data, requestId: req.id });
      return reply.code(204).send();
    }) });

  // Machine ingress (bearer key scoped to integration/environment)
  let cachedStorageCheck: { mb: number | null; checkedAt: number } = { mb: null, checkedAt: 0 };

  app.route({ method: "POST", url: "/api/v1/ingest/events", config: { access: "machine_ingest" }, handler: async (req, reply) => {
    const p = await requireIngestPrincipal(c, req);
    const parsed = ingestBatchSchema.safeParse(req.body);
    if (!parsed.success) {
      throw new AppError(400, "invalid_events", "Event validation failed", parsed.error.issues.map((i) => ({ field: i.path.join("."), reason: i.message })));
    }
    const hardLimitMb = c.env?.DB_STORAGE_HARD_LIMIT_MB ?? 450;
    if (Date.now() - cachedStorageCheck.checkedAt > 60_000) {
      cachedStorageCheck = { mb: await getDatabaseSizeMb(c.pool), checkedAt: Date.now() };
    }
    if (cachedStorageCheck.mb !== null && cachedStorageCheck.mb >= hardLimitMb) {
      throw new AppError(
        507,
        "storage_quota_reached",
        `Database storage safety ceiling (${hardLimitMb} MB) reached; event ingestion paused to protect free-tier capacity.`,
      );
    }
    const res = await svc.ingestEvents(c.pool, p, parsed.data.events, req.id);
    if (res.body.accepted > 0) {
      c.onWorkQueued?.();
    }
    return reply.code(res.statusCode).send(res.body);
  } });

  app.route({ method: "GET", url: "/api/v1/ingest/receipts/:id", config: { access: "machine_ingest" }, handler: async (req) => {
    const p = await requireIngestPrincipal(c, req);
    const id = uuid.safeParse((req.params as { id: string }).id);
    if (!id.success) throw notFound();
    const r = await svc.getReceipt(c.pool, p, id.data);
    if (!r) throw notFound();
    return r;
  } });

  // Events read for UI / explorer (M2 receipt verification + M3 foundation)
  app.route({ method: "GET", url: `${O}/:orgId/events`, config: { access: "event.read" }, handler: async (req) =>
    scoped(c, req, "event.read", async (cl, p) => {
      const r = await cl.query(
        `select e.id, e.application_id, e.environment_id, e.integration_id, e.external_event_id, e.occurred_at, e.received_at,
                e.event_type, e.outcome, e.source_severity, e.actor_id, e.actor_type, e.resource_type, e.resource_id, e.attributes,
                s.state as processing_state
         from telemetry.security_events e
         left join telemetry.event_processing_state s on s.event_id = e.id
         where e.organisation_id=$1 order by e.received_at desc limit 50`, [p.orgId]);
      return { events: r.rows };
    }) });
}
