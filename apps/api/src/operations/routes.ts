import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import { withTenant } from "../db.js";
import type { SessionUser } from "../auth/plugin.js";
import { dataTarget, eraseData, exportData } from "./project-data.js";
import {
  buildAssessmentReportData,
  buildIncidentReportDataFromPayload,
  buildPdfFilename,
  renderIncidentReportPdf,
  renderSecurityAssessmentPdf,
} from "./pdf-report.js";
import * as sec from "../org/security.js";
import { dispatchEmailBatch, prepareWorkspaceNotifications } from "../mail/notifications.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const uuid = z.string().uuid();
const reportExpiration = "now() + make_interval(days => coalesce((select report_days from governance.retention_policies where organisation_id=$1),90))";
const exportRequest = z.object({
  project_id: uuid.optional(),
  format: z.enum(["json", "pdf"]).default("json"),
  report_type: z.enum(["overview", "endpoint"]).default("overview"),
}).strict();
const deletionRequest = z.object({ confirmation: z.string().min(1).max(120), project_id: uuid.optional() }).strict();
export type RequireUserFn = (c: Ctx, req: FastifyRequest) => Promise<SessionUser>;

export function registerOperationsRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn, requireUser: RequireUserFn) {
  const O = "/api/v1/organisations";

  app.route({ method: "GET", url: `${O}/:orgId/dashboard`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      // The viewer dashboard returns workspace counts without exposing individual records.
      if (p.role === "viewer") await cl.query("select set_config('app.project_scope','',true)");
      const ev = (await cl.query("select count(*)::int n from telemetry.security_events where organisation_id=$1", [p.orgId])).rows[0].n;
      const al = (await cl.query("select count(*)::int n from incidents.alerts where organisation_id=$1", [p.orgId])).rows[0].n;
      const inc = (await cl.query("select count(*)::int n from incidents.incidents where organisation_id=$1 and status not in ('resolved','false_positive','benign')", [p.orgId])).rows[0].n;
      const prop = (await cl.query("select count(*)::int n from governance.response_proposals where organisation_id=$1 and status='pending_approval'", [p.orgId])).rows[0].n;
      const queuedJobs = (await cl.query("select count(*)::int n from operations.job_outbox where organisation_id=$1 and status in ('queued','processing')", [p.orgId])).rows[0].n;
      const health = (await cl.query("select state, count(*)::int n from core.integration_health where organisation_id=$1 group by state", [p.orgId])).rows;
      const dbMb = (await cl.query("select round((pg_database_size(current_database())::numeric / (1024 * 1024)), 2)::float as mb")).rows[0]?.mb ?? null;
      return {
        events_total: ev,
        alerts_total: al,
        open_incidents: inc,
        pending_proposals: prop,
        queued_jobs: queuedJobs,
        integration_health: health,
        runtime: {
          profile: c.env?.APP_ENV ?? "development",
          hosted_beta: c.env?.APP_ENV === "hosted_beta",
          ai_provider: c.env?.AI_PROVIDER ?? "ollama",
          mail_provider: c.mailer.provider,
          response_execution_enabled: c.env?.RESPONSE_EXECUTION_ENABLED ?? true,
          embedded_worker: c.getWorkerStatus?.() ?? { enabled: false, state: "external", processedTotal: 0 },
          storage_mb: dbMb,
          storage_warn_mb: c.env?.DB_STORAGE_WARN_MB ?? 250,
          storage_hard_limit_mb: c.env?.DB_STORAGE_HARD_LIMIT_MB ?? 450,
        },
      };
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/usage`, config: { access: "usage.read" }, handler: async (req) =>
    scoped(c, req, "usage.read", async (cl, p) => {
      const q = (await cl.query("select period_start, events_accepted, daily_limit from operations.usage_quotas where organisation_id=$1 order by period_start desc limit 30", [p.orgId])).rows;
      const inv = (await cl.query("select count(*)::int n, coalesce(sum(model_calls_used),0)::int model_calls from intelligence.investigations where organisation_id=$1", [p.orgId])).rows[0];
      return { daily_quotas: q, investigations_total: inv.n, model_calls_total: inv.model_calls };
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/reports`, config: { access: "report.export" }, handler: async (req) =>
    scoped(c, req, "report.export", async (cl, p) => {
      const r = await cl.query("select id, incident_id, kind, status, expires_at, created_at from operations.reports where organisation_id=$1 and expires_at>now() and (kind<>'org_data_export' or $2) order by created_at desc limit 50", [p.orgId, p.role === "owner"]);
      return { reports: r.rows };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/incidents/:id/reports`, config: { access: "report.export" }, handler: async (req, reply) =>
    scoped(c, req, "report.export", async (cl, p) => {
      const incId = uuid.safeParse((req.params as { id: string }).id);
      if (!incId.success) throw notFound();
      const inc = (await cl.query(
        `select i.id, i.title, i.severity, i.status, i.confidence, i.classification, i.created_at, i.updated_at,
                a.name as application_name, e.name as environment_name
           from incidents.incidents i
           join core.applications a on a.organisation_id=i.organisation_id and a.id=i.application_id
           join core.environments e on e.organisation_id=i.organisation_id and e.id=i.environment_id
          where i.organisation_id=$1 and i.id=$2`,
        [p.orgId, incId.data],
      )).rows[0];
      if (!inc) throw notFound();
      const repRes = await cl.query(
        `select summary, observed_facts, timeline, suspected_explanation, alternatives, unknowns,
                recommended_actions, citations, validation_status, created_at
           from intelligence.investigation_reports
          where organisation_id=$1 and incident_id=$2 order by created_at desc limit 1`,
        [p.orgId, incId.data],
      );
      const alertsRes = await cl.query(
        `select al.rule_id, al.title, al.severity, al.created_at
           from incidents.incident_alerts ia
           join incidents.alerts al on al.organisation_id=ia.organisation_id and al.id=ia.alert_id
          where ia.organisation_id=$1 and ia.incident_id=$2
          order by al.created_at asc limit 25`,
        [p.orgId, incId.data],
      );
      const histRes = await cl.query(
        `select to_status, note, created_at
           from incidents.incident_status_history
          where organisation_id=$1 and incident_id=$2
          order by created_at asc limit 20`,
        [p.orgId, incId.data],
      );
      const payload = {
        incident: inc,
        investigation_report: repRes.rows[0] ?? null,
        alerts: alertsRes.rows,
        status_history: histRes.rows,
        generated_at: new Date().toISOString(),
      };
      const r = (await cl.query(
        `insert into operations.reports (organisation_id,incident_id,kind,status,payload,created_by,expires_at) values ($1,$2,'incident_summary','ready',$3::jsonb,$4,${reportExpiration}) returning id, kind, status, expires_at`,
        [p.orgId, incId.data, JSON.stringify(payload), p.userId])).rows[0];
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "report.generate", targetType: "report", targetId: r.id, result: "success", requestId: req.id });
      return reply.code(201).send(r);
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/reports/:id/download`, config: { access: "report.export" }, handler: async (req, reply) =>
    scoped(c, req, "report.export", async (cl, p) => {
      reply.header("Cache-Control", "private, no-store");
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const r = (await cl.query("select id, kind, payload, expires_at from operations.reports where organisation_id=$1 and id=$2", [p.orgId, id.data])).rows[0];
      if (!r || new Date(r.expires_at) <= new Date() || (r.kind === "org_data_export" && p.role !== "owner")) throw notFound();
      return r;
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/retention`, config: { access: "organisation.manage" }, handler: async (req) =>
    scoped(c, req, "organisation.manage", async (cl, p) => {
      const r = (await cl.query("select telemetry_days, report_days, updated_at from governance.retention_policies where organisation_id=$1", [p.orgId])).rows[0];
      return r ?? { telemetry_days: 30, report_days: 90, updated_at: null };
    }) });

  app.route({ method: "PUT", url: `${O}/:orgId/retention`, config: { access: "organisation.manage" }, handler: async (req) =>
    scoped(c, req, "organisation.manage", async (cl, p) => {
      const b = z.object({ telemetry_days: z.number().int().min(1).max(365), report_days: z.number().int().min(7).max(730) }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
      const r = (await cl.query(
        `insert into governance.retention_policies (organisation_id,telemetry_days,report_days,updated_by) values ($1,$2,$3,$4)
         on conflict (organisation_id) do update set telemetry_days=$2, report_days=$3, updated_by=$4, updated_at=now() returning telemetry_days, report_days, updated_at`,
        [p.orgId, b.data.telemetry_days, b.data.report_days, p.userId])).rows[0];
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "retention.update", targetType: "organisation", targetId: p.orgId, result: "success", requestId: req.id });
      return r;
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/data-export`, config: { access: "report.export" }, handler: async (req, reply) =>
    scoped(c, req, "report.export", async (cl, p, u) => {
      await sec.requireStepUp(cl, u.id, u.sessionId);
      if (p.role !== "owner") throw new AppError(403, "forbidden", "Only workspace owners can export workspace data");
      const archive = await exportData(cl, p.orgId);
      const r = (await cl.query(
        `insert into operations.reports (organisation_id,kind,status,payload,created_by,expires_at) values ($1,'org_data_export','ready',$2::jsonb,$3,${reportExpiration}) returning id, kind, status, expires_at`,
        [p.orgId, JSON.stringify(archive), p.userId])).rows[0];
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "organisation.data_export", targetType: "report", targetId: r.id, result: "success", requestId: req.id });
      return reply.code(201).send(r);
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/data-export/download`, config: { access: "report.export" }, handler: async (req, reply) => {
    const input = exportRequest.safeParse(req.body ?? {});
    if (!input.success) throw new AppError(400, "invalid_body", "Invalid export options");
    const { project_id: projectId, format, report_type: reportType } = input.data;
    const runtimeContext = {
      profile: c.env?.APP_ENV ?? "development",
      hostedBeta: c.env?.APP_ENV === "hosted_beta",
      aiProvider: c.env?.AI_PROVIDER ?? "ollama",
      responseExecutionEnabled: c.env?.RESPONSE_EXECUTION_ENABLED ?? true,
    };

    if (format === "pdf") {
      // Build authorized snapshot inside DB transaction; render PDF after releasing DB connection.
      const reportData = await scoped(c, req, "report.export", async (cl, p, u) => {
        if (p.role !== "owner") throw new AppError(403, "forbidden", "Only workspace owners can export workspace data");
        await sec.requireStepUp(cl, u.id, u.sessionId);
        const data = await buildAssessmentReportData(cl, p, {
          projectId,
          scopeKind: projectId ? "project" : reportType === "endpoint" ? "endpoint" : "workspace",
          runtimeContext,
        });
        await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "data.export", targetType: projectId ? "application" : "organisation", targetId: projectId ?? p.orgId, result: "success", requestId: req.id, metadata: { format, report_type: reportType } });
        return data;
      });
      const filename = buildPdfFilename(
        reportData.meta.organisationName,
        projectId ? reportData.meta.scopeLabel.replace(/^Project:\s*/i, "") : "",
        reportType === "endpoint" ? "Endpoint-Assessment" : "Security-Assessment",
        reportData.meta.generatedAt,
      );
      reply.header("Cache-Control", "private, no-store");
      reply.header("X-Content-Type-Options", "nosniff");
      reply.header("Access-Control-Expose-Headers", "Content-Disposition");
      reply.header("Content-Disposition", `attachment; filename="${filename}"`);
      return reply.type("application/pdf").send(await renderSecurityAssessmentPdf(reportData));
    }

    const archive = await scoped(c, req, "report.export", async (cl, p, u) => {
      if (p.role !== "owner") throw new AppError(403, "forbidden", "Only workspace owners can export workspace data");
      await sec.requireStepUp(cl, u.id, u.sessionId);
      const result = await exportData(cl, p.orgId, projectId);
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "data.export", targetType: projectId ? "application" : "organisation", targetId: projectId ?? p.orgId, result: "success", requestId: req.id, metadata: { format } });
      return result;
    });
    const name = projectId ?? archive.organisation.id;
    reply.header("Cache-Control", "private, no-store");
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Access-Control-Expose-Headers", "Content-Disposition");
    reply.header("Content-Disposition", `attachment; filename="sentinel-${name}.json"`);
    return reply.type("application/json").send(archive);
  } });

  app.route({ method: "GET", url: `${O}/:orgId/reports/endpoint/pdf`, config: { access: "report.export" }, handler: async (req, reply) => {
    const runtimeContext = {
      profile: c.env?.APP_ENV ?? "development",
      hostedBeta: c.env?.APP_ENV === "hosted_beta",
      aiProvider: c.env?.AI_PROVIDER ?? "ollama",
      responseExecutionEnabled: c.env?.RESPONSE_EXECUTION_ENABLED ?? true,
    };
    const reportData = await scoped(c, req, "report.export", async (cl, p) => {
      const data = await buildAssessmentReportData(cl, p, { scopeKind: "endpoint", runtimeContext });
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "report.export_endpoint_pdf", targetType: "organisation", targetId: p.orgId, result: "success", requestId: req.id });
      return data;
    });
    const filename = buildPdfFilename(reportData.meta.organisationName, "Endpoints", "Security-Assessment", reportData.meta.generatedAt);
    reply.header("Cache-Control", "private, no-store");
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Access-Control-Expose-Headers", "Content-Disposition");
    reply.header("Content-Disposition", `attachment; filename="${filename}"`);
    return reply.type("application/pdf").send(await renderSecurityAssessmentPdf(reportData));
  } });

  app.route({ method: "GET", url: `${O}/:orgId/reports/:id/pdf`, config: { access: "report.export" }, handler: async (req, reply) => {
    const id = uuid.safeParse((req.params as { id: string }).id);
    if (!id.success) throw notFound();
    const loaded = await scoped(c, req, "report.export", async (cl, p) => {
      const row = (await cl.query(
        `select r.payload, o.name as org_name
           from operations.reports r
           join core.organisations o on o.id=r.organisation_id
          where r.organisation_id=$1 and r.id=$2
            and r.kind='incident_summary' and r.status='ready' and r.expires_at>now()`,
        [p.orgId, id.data],
      )).rows[0];
      if (!row) throw notFound();
      return { payload: row.payload as Record<string, unknown>, orgName: String(row.org_name) };
    });
    const incidentData = buildIncidentReportDataFromPayload(loaded.orgName, id.data, loaded.payload);
    const filename = buildPdfFilename(loaded.orgName, "", "Incident-Report", incidentData.meta.generatedAt);
    reply.header("Cache-Control", "private, no-store");
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Access-Control-Expose-Headers", "Content-Disposition");
    reply.header("Content-Disposition", `attachment; filename="${filename}"`);
    return reply.type("application/pdf").send(await renderIncidentReportPdf(incidentData));
  } });

  app.route({ method: "POST", url: `${O}/:orgId/permanent-deletion`, config: { access: "organisation.delete" }, handler: async (req) => {
    const input = deletionRequest.safeParse(req.body);
    if (!input.success) throw new AppError(400, "invalid_body", "A typed confirmation is required");
    const { project_id: projectId, confirmation } = input.data;
    return scoped(c, req, "organisation.delete", async (cl, p, u) => {
      await sec.requireStepUp(cl, u.id, u.sessionId);
      const target = await dataTarget(cl, p.orgId, projectId, true);
      const resource = target.project ?? target.organisation;
      if (confirmation !== resource.name) throw new AppError(400, "confirmation_mismatch", "The name does not match");
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "data.deleted", targetType: projectId ? "application" : "organisation", targetId: resource.id, result: "success", requestId: req.id });
      await eraseData(cl, p.orgId, projectId);
      return { status: "deleted", id: resource.id };
    });
  } });

  app.route({ method: "DELETE", url: `${O}/:orgId`, config: { access: "organisation.delete" }, handler: async (req) => {
    const out = await scoped(c, req, "organisation.delete", async (cl, p, u) => {
      await sec.requireStepUp(cl, u.id, u.sessionId);
      await cl.query("update core.organisations set status='deletion_requested', version=version+1, updated_at=now() where id=$1", [p.orgId]);
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "organisation.deletion_requested", targetType: "organisation", targetId: p.orgId, result: "success", requestId: req.id });
      const dedupePrefix = `sec:org_delete:${p.orgId}`;
      const notif = await prepareWorkspaceNotifications(cl, {
        orgId: p.orgId,
        roles: ["owner", "admin"],
        kind: "security_notification",
        title: "Workspace deletion was requested",
        dedupePrefix,
      });
      return { orgId: p.orgId, actorEmail: u.email, dedupePrefix, ...notif };
    });
    await dispatchEmailBatch(
      c.mailer,
      out.emailRecipients,
      () => ({
        category: "security_notification",
        orgName: out.orgName,
        eventTitle: "Workspace Deletion Requested",
        summary: `Deletion was requested for workspace '${out.orgName}' following step-up verification.`,
        actorEmail: out.actorEmail,
        url: `${c.baseUrl}/app/${out.orgId}`,
      }),
      { orgId: out.orgId, dedupePrefix: out.dedupePrefix },
    );
    return { status: "deletion_requested" };
  } });

  // Scoped SSE cursor replay (no sensitive payload)
  app.route({ method: "GET", url: `${O}/:orgId/stream`, config: { access: "organisation.read" }, handler: async (req, reply) =>
    scoped(c, req, "organisation.read", async (cl, p) => {
      const since = Number((req.headers["last-event-id"] as string | undefined) ?? (req.query as { cursor?: string }).cursor ?? 0) || 0;
      const rows = (await cl.query("select seq, event_type, resource_id from operations.domain_changes where organisation_id=$1 and seq > $2 order by seq limit 50", [p.orgId, since])).rows;
      reply.header("content-type", "text/event-stream");
      reply.header("cache-control", "no-cache");
      const body = rows.map((r) => `id: ${r.seq}\nevent: ${r.event_type}\ndata: ${JSON.stringify({ resource_id: r.resource_id })}\n\n`).join("") || `: keepalive\n\n`;
      return reply.send(body);
    }) });

  // Account-level notifications & preferences
  app.route({ method: "GET", url: "/api/v1/account/notifications", config: { access: "session" }, handler: async (req) => {
    const u = await requireUser(c, req);
    return { notifications: await withTenant(c.pool, { userId: u.id }, async (cl) => (await cl.query("select id, organisation_id, kind, title, read_at, created_at from operations.notifications where user_id=$1 order by created_at desc limit 50", [u.id])).rows) };
  } });

  app.route({ method: "PATCH", url: "/api/v1/account/notifications/:id", config: { access: "session" }, handler: async (req) => {
    const u = await requireUser(c, req);
    const id = uuid.safeParse((req.params as { id: string }).id);
    if (!id.success) throw notFound();
    const ok = await withTenant(c.pool, { userId: u.id }, async (cl) => (await cl.query("update operations.notifications set read_at=now() where id=$1 and user_id=$2", [id.data, u.id])).rowCount);
    if (!ok) throw notFound();
    return { ok: true };
  } });

  app.route({ method: "GET", url: "/api/v1/account/notification-preferences", config: { access: "session" }, handler: async (req) => {
    const u = await requireUser(c, req);
    return withTenant(c.pool, { userId: u.id }, async (cl) => {
      const r = await cl.query<{ email_enabled: boolean; in_app_enabled: boolean }>(
        "select email_enabled, in_app_enabled from operations.notification_preferences where user_id=$1",
        [u.id],
      );
      return r.rows[0] ?? { email_enabled: true, in_app_enabled: true };
    });
  } });

  app.route({ method: "PUT", url: "/api/v1/account/notification-preferences", config: { access: "session" }, handler: async (req) => {
    const u = await requireUser(c, req);
    const b = z.object({ email_enabled: z.boolean(), in_app_enabled: z.boolean() }).strict().safeParse(req.body);
    if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
    return withTenant(c.pool, { userId: u.id }, async (cl) =>
      (await cl.query(
        `insert into operations.notification_preferences (user_id,email_enabled,in_app_enabled) values ($1,$2,$3)
         on conflict (user_id) do update set email_enabled=$2, in_app_enabled=$3, updated_at=now() returning email_enabled, in_app_enabled`,
        [u.id, b.data.email_enabled, b.data.in_app_enabled])).rows[0]);
  } });
}
