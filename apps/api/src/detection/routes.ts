import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import * as apps from "../org/apps.js";
import * as sec from "../org/security.js";
import type { Ctx, ScopedFn } from "../org/routes.js";
import * as inc from "./incidents.js";

const uuid = z.string().uuid();

export function registerDetectionRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  app.route({ method: "PUT", url: `${O}/:orgId/applications/:appId/context`, config: { access: "application.manage" }, handler: async (req) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const appId = uuid.safeParse((req.params as { appId: string }).appId);
      const b = z.object({
        environment_id: uuid,
        known_actors: z.array(z.string().max(200)).max(500).default([]),
        sensitive_resources: z.array(z.string().max(200)).max(500).default([]),
        approved_ips: z.array(z.string().max(64)).max(500).default([]),
        expected_policies: z.record(z.string(), z.unknown()).default({}),
      }).strict().safeParse(req.body);
      if (!appId.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      if (!(await apps.hasAppAccess(cl, p, appId.data))) throw notFound();
      return inc.upsertContext(cl, {
        orgId: p.orgId, userId: p.userId, appId: appId.data, envId: b.data.environment_id,
        knownActors: b.data.known_actors, sensitiveResources: b.data.sensitive_resources,
        approvedIps: b.data.approved_ips, expectedPolicies: b.data.expected_policies, requestId: req.id,
      });
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/rules`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const envId = (req.query as { environment_id?: string }).environment_id;
      if (envId && !uuid.safeParse(envId).success) throw new AppError(400, "invalid_query", "Invalid environment_id");
      return { rules: await inc.listRules(cl, p.orgId, envId) };
    }) });

  app.route({ method: "PATCH", url: `${O}/:orgId/rule-configurations`, config: { access: "rule.manage" }, handler: async (req) =>
    scoped(c, req, "rule.manage", async (cl, p, u) => {
      const b = z.object({
        environment_id: uuid, rule_id: z.string().regex(/^RULE-\d{2}$/),
        enabled: z.boolean().optional(), severity: z.enum(["low", "medium", "high", "critical"]).optional(),
        threshold: z.number().int().min(1).max(10000).optional(), window_minutes: z.number().int().min(1).max(1440).optional(),
      }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
      if (b.data.enabled === false) await sec.requireStepUp(cl, u.id, u.sessionId);
      return inc.updateRuleConfig(cl, {
        orgId: p.orgId, userId: p.userId, envId: b.data.environment_id, ruleId: b.data.rule_id,
        enabled: b.data.enabled, severity: b.data.severity, threshold: b.data.threshold, windowMinutes: b.data.window_minutes, requestId: req.id,
      });
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/rule-configurations/:id/suppress`, config: { access: "rule.manage" }, handler: async (req, reply) =>
    scoped(c, req, "rule.manage", async (cl, p, u) => {
      await sec.requireStepUp(cl, u.id, u.sessionId);
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({ actor_id: z.string().max(200).optional(), reason: z.string().min(3).max(500), expires_at: z.string().datetime() }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      return reply.code(201).send(await inc.createSuppression(cl, { orgId: p.orgId, userId: p.userId, configId: id.data, actorId: b.data.actor_id, reason: b.data.reason, expiresAt: b.data.expires_at, requestId: req.id }));
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/alerts`, config: { access: "incident.read" }, handler: async (req) =>
    scoped(c, req, "incident.read", async (cl, p) => ({ alerts: await inc.listAlerts(cl, p.orgId) })) });

  app.route({ method: "GET", url: `${O}/:orgId/incidents`, config: { access: "incident.read" }, handler: async (req) =>
    scoped(c, req, "incident.read", async (cl, p) => ({ incidents: await inc.listIncidents(cl, p.orgId, (req.query as { status?: string }).status) })) });

  app.route({ method: "POST", url: `${O}/:orgId/incidents`, config: { access: "incident.manage" }, handler: async (req, reply) =>
    scoped(c, req, "incident.manage", async (cl, p) => {
      const b = z.object({ application_id: uuid, environment_id: uuid, title: z.string().min(2).max(200), severity: z.enum(["low", "medium", "high", "critical"]) }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
      if (!(await apps.hasAppAccess(cl, p, b.data.application_id))) throw notFound();
      return reply.code(201).send(await inc.createIncident(cl, { orgId: p.orgId, userId: p.userId, appId: b.data.application_id, envId: b.data.environment_id, title: b.data.title, severity: b.data.severity, requestId: req.id }));
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/incidents/:id`, config: { access: "incident.read" }, handler: async (req) =>
    scoped(c, req, "incident.read", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      return inc.getIncident(cl, p.orgId, id.data);
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/incidents/:id/assign`, config: { access: "incident.manage" }, handler: async (req) =>
    scoped(c, req, "incident.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({ assignee_id: z.string().min(1), version: z.number().int().positive() }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      await inc.requireVisibleIncident(cl, p.orgId, id.data);
      await inc.assignIncident(cl, { orgId: p.orgId, userId: p.userId, id: id.data, assigneeId: b.data.assignee_id, version: b.data.version, requestId: req.id });
      return { ok: true };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/incidents/:id/comments`, config: { access: "incident.manage" }, handler: async (req, reply) =>
    scoped(c, req, "incident.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({ body: z.string().min(1).max(4000) }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      await inc.requireVisibleIncident(cl, p.orgId, id.data);
      return reply.code(201).send(await inc.addComment(cl, { orgId: p.orgId, userId: p.userId, id: id.data, body: b.data.body }));
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/incidents/:id/resolve`, config: { access: "incident.manage" }, handler: async (req) =>
    scoped(c, req, "incident.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({ status: z.enum(["resolved", "false_positive", "benign"]).default("resolved"), rationale: z.string().min(3).max(2000), classification: z.string().max(100).optional(), version: z.number().int().positive() }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      await inc.requireVisibleIncident(cl, p.orgId, id.data);
      await inc.transitionIncident(cl, { orgId: p.orgId, userId: p.userId, id: id.data, version: b.data.version, toStatus: b.data.status, rationale: b.data.rationale, classification: b.data.classification, requestId: req.id });
      return { ok: true };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/incidents/:id/reopen`, config: { access: "incident.manage" }, handler: async (req) =>
    scoped(c, req, "incident.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({ rationale: z.string().min(3).max(2000), version: z.number().int().positive() }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      await inc.requireVisibleIncident(cl, p.orgId, id.data);
      await inc.transitionIncident(cl, { orgId: p.orgId, userId: p.userId, id: id.data, version: b.data.version, toStatus: "triaged", rationale: b.data.rationale, requestId: req.id });
      return { ok: true };
    }) });

  app.route({ method: "PATCH", url: `${O}/:orgId/incidents/:id/indicator`, config: { access: "incident.manage" }, handler: async (req) =>
    scoped(c, req, "incident.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({
        indicator_kind: z.enum(["suspicious_indicator", "confirmed_attack"]),
        confidence: z.enum(["low", "medium", "high"]).optional(),
      }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      await inc.requireVisibleIncident(cl, p.orgId, id.data);
      return inc.updateIncidentIndicator(cl, { orgId: p.orgId, userId: p.userId, id: id.data, indicatorKind: b.data.indicator_kind, confidence: b.data.confidence, requestId: req.id });
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/analytics/baselines`, config: { access: "incident.read" }, handler: async (req) =>
    scoped(c, req, "incident.read", async (cl, p) => {
      const anom = (req.query as { anomalous_only?: string }).anomalous_only === "true";
      const rows = await inc.listBehaviourBaselines(cl, p.orgId, anom);
      const visible = [];
      for (const row of rows) {
        if (await apps.hasAppAccess(cl, p, row.application_id)) visible.push(row);
      }
      return { baselines: visible };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/incidents/:id/merge`, config: { access: "incident.manage" }, handler: async (req) =>
    scoped(c, req, "incident.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({ source_incident_id: uuid, version: z.number().int().positive() }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      await inc.requireVisibleIncident(cl, p.orgId, id.data);
      await inc.requireVisibleIncident(cl, p.orgId, b.data.source_incident_id);
      await inc.mergeIncidents(cl, { orgId: p.orgId, userId: p.userId, targetId: id.data, sourceId: b.data.source_incident_id, version: b.data.version, requestId: req.id });
      return { ok: true };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/incidents/:id/split`, config: { access: "incident.manage" }, handler: async (req, reply) =>
    scoped(c, req, "incident.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({ alert_ids: z.array(uuid).min(1), title: z.string().min(2).max(200) }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      await inc.requireVisibleIncident(cl, p.orgId, id.data);
      return reply.code(201).send(await inc.splitIncident(cl, { orgId: p.orgId, userId: p.userId, sourceId: id.data, alertIds: b.data.alert_ids, title: b.data.title, requestId: req.id }));
    }) });
}
