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
import { buildIntegrationTemplates, EVENT_CATALOG } from "./templates.js";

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

  app.route({ method: "GET", url: `${O}/:orgId/integrations/templates`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async () => ({
      ingest_endpoint: `${c.baseUrl.replace(/\/+$/, "")}/api/v1/ingest/events`,
      production_monitoring_enabled: c.env?.PRODUCTION_MONITORING_ENABLED ?? true,
      templates: buildIntegrationTemplates(c.baseUrl),
      event_catalog: EVENT_CATALOG,
    })) });

  app.route({ method: "POST", url: `${O}/:orgId/integrations`, config: { access: "application.manage" }, handler: async (req, reply) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const b = z.object({
        application_id: uuid, environment_id: uuid, name: z.string().min(2).max(80),
        source_type: z.enum(["typescript_sdk", "express", "nextjs", "spring_boot", "fastapi", "django", "rest_api", "webhook"]),
        monitoring_mode: z.enum(["TEST", "STAGING", "PRODUCTION"]).default("TEST"),
        daily_event_quota: z.number().int().min(10).max(1000000).default(5000),
        low_risk_sample_rate: z.number().min(0).max(1).default(1.0),
        retention_days: z.number().int().min(7).max(365).default(30),
      }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
      if (b.data.monitoring_mode === "PRODUCTION" && c.env && !c.env.PRODUCTION_MONITORING_ENABLED) {
        throw new AppError(403, "production_monitoring_disabled_hosted", "PRODUCTION monitoring mode is disabled in the restricted hosted beta until explicitly authorised and security-reviewed. Use TEST or STAGING mode.");
      }
      if (!(await apps.hasAppAccess(cl, p, b.data.application_id))) throw notFound();
      const res = await svc.createIntegration(cl, {
        orgId: p.orgId, userId: p.userId, appId: b.data.application_id, envId: b.data.environment_id,
        name: b.data.name, sourceType: b.data.source_type,
        monitoringMode: b.data.monitoring_mode, dailyEventQuota: b.data.daily_event_quota,
        lowRiskSampleRate: b.data.low_risk_sample_rate, retentionDays: b.data.retention_days,
        requestId: req.id,
      });
      return reply.code(201).send(res);
    }) });

  app.route({ method: "PATCH", url: `${O}/:orgId/integrations/:id/monitoring`, config: { access: "application.manage" }, handler: async (req) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({
        monitoring_mode: z.enum(["TEST", "STAGING", "PRODUCTION"]).optional(),
        daily_event_quota: z.number().int().min(10).max(1000000).optional(),
        low_risk_sample_rate: z.number().min(0).max(1).optional(),
        retention_days: z.number().int().min(7).max(365).optional(),
      }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid monitoring configuration");
      if (b.data.monitoring_mode === "PRODUCTION" && c.env && !c.env.PRODUCTION_MONITORING_ENABLED) {
        throw new AppError(403, "production_monitoring_disabled_hosted", "PRODUCTION monitoring mode is disabled in the restricted hosted beta until explicitly authorised and security-reviewed.");
      }
      const cur = await cl.query<{ application_id: string }>("select application_id from core.integrations where organisation_id=$1 and id=$2", [p.orgId, id.data]);
      if (!cur.rows[0] || !(await apps.hasAppAccess(cl, p, cur.rows[0].application_id))) throw notFound();
      return svc.updateIntegrationMonitoring(cl, {
        orgId: p.orgId, userId: p.userId, integrationId: id.data,
        monitoringMode: b.data.monitoring_mode, dailyEventQuota: b.data.daily_event_quota,
        lowRiskSampleRate: b.data.low_risk_sample_rate, retentionDays: b.data.retention_days,
        requestId: req.id,
      });
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/integrations/:id/test-event`, config: { access: "application.manage" }, handler: async (req, reply) => {
    const target = await scoped(c, req, "application.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const r = await cl.query<{ id: string; application_id: string; environment_id: string; status: string }>(
        "select id, application_id, environment_id, status from core.integrations where organisation_id=$1 and id=$2",
        [p.orgId, id.data],
      );
      const row = r.rows[0];
      if (!row || !(await apps.hasAppAccess(cl, p, row.application_id))) throw notFound();
      if (row.status !== "active") throw new AppError(409, "integration_not_active", "Integration must be active to send a test heartbeat");
      return { orgId: p.orgId, appId: row.application_id, envId: row.environment_id, integrationId: row.id, credentialId: "wizard-test" };
    });
    const res = await svc.ingestEvents(c.pool, target, [{
      schema_version: "1.0",
      event_id: `wizard-test-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      occurred_at: new Date().toISOString(),
      type: "integration.heartbeat",
      outcome: "success",
      attributes: { synthetic: true, source: "integration_wizard_connectivity_test" },
    }], req.id);
    if (res.body.accepted > 0) c.onWorkQueued?.();
    return reply.code(res.statusCode).send(res.body);
  } });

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

  app.route({ method: "GET", url: `${O}/:orgId/credentials/expiring`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const rows = (await cl.query<{ id: string; integration_id: string; integration_name: string; key_prefix: string; expires_at: string }>(
        `select c.id, c.integration_id, i.name as integration_name, c.key_prefix, c.expires_at::text
         from core.integration_credentials c
         join core.integrations i on i.organisation_id=c.organisation_id and i.id=c.integration_id
         where c.organisation_id=$1 and c.status='active' and c.expires_at is not null
           and c.expires_at <= now() + interval '14 days'
         order by c.expires_at asc`,
        [p.orgId],
      )).rows;
      return { expiring_credentials: rows };
    }) });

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

  app.route({ method: "POST", url: `${O}/:orgId/credentials/:id/revoke`, config: { access: "credential.manage" }, handler: async (req, reply) => {
    await scoped(c, req, "credential.manage", async (cl, p, u) => {
      await sec.requireStepUp(cl, u.id, u.sessionId);
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      await svc.revokeCredential(cl, { orgId: p.orgId, userId: p.userId, credentialId: id.data, requestId: req.id });
    });
    return reply.code(204).send();
  } });

  // Machine ingress (bearer key scoped to integration/environment)
  let cachedStorageCheck: { mb: number | null; checkedAt: number } = { mb: null, checkedAt: 0 };

  app.route({ method: "POST", url: "/api/v1/ingest/events", config: { access: "machine_ingest" }, handler: async (req, reply) => {
    const p = await requireIngestPrincipal(c, req);
    if (p.monitoringMode === "PRODUCTION" && c.env && !c.env.PRODUCTION_MONITORING_ENABLED) {
      throw new AppError(403, "production_monitoring_disabled_hosted", "PRODUCTION monitoring mode is disabled in the restricted hosted beta.");
    }
    const parsed = ingestBatchSchema.safeParse(req.body);
    if (!parsed.success) {
      const rawEvents = (req.body as { events?: unknown[] } | null)?.events;
      const count = Array.isArray(rawEvents) ? Math.max(1, rawEvents.length) : 1;
      const firstIssue = parsed.error.issues[0];
      await svc.recordIntegrationRejection(c.pool, p, count, firstIssue ? `${firstIssue.path.join(".")}: ${firstIssue.message}` : "invalid_events");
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
