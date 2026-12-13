import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import * as apps from "../org/apps.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const uuid = z.string().uuid();

const STOREIT_DLP_SNIPPET = `// StoreIt (Spring Boot) — Metadata-only DLP telemetry (never send file bytes or tokens)
sentinelTelemetry.emit(Map.of(
  "event_type", "file.share_public",
  "actor_id", currentUser.getId(),
  "resource_id", fileMetadata.getId(),
  "outcome", "success",
  "metadata", Map.of(
    "classification", fileMetadata.getSensitivity(), // e.g. "restricted"
    "file_size_bytes", fileMetadata.getSizeBytes(),
    "mime_type", fileMetadata.getContentType(),
    "share_scope", "public_link"
  )
));`;

export function registerDlpRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  app.route({ method: "GET", url: `${O}/:orgId/dlp/summary`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const policies = (await cl.query<{
        id: string; application_id: string; application_name: string; name: string; enabled: boolean;
        bulk_download_threshold: number; bulk_export_threshold: number; public_share_threshold: number;
        destructive_delete_threshold: number; window_minutes: number; alert_on_restricted_public_share: boolean;
      }>(
        `select d.id, d.application_id, a.name as application_name, d.name, d.enabled,
                d.bulk_download_threshold, d.bulk_export_threshold, d.public_share_threshold,
                d.destructive_delete_threshold, d.window_minutes, d.alert_on_restricted_public_share
         from security.dlp_policies d
         join core.applications a on a.organisation_id=d.organisation_id and a.id=d.application_id
         where d.organisation_id=$1 order by a.name`,
        [p.orgId],
      )).rows;
      const visiblePolicies = [];
      for (const r of policies) if (await apps.hasAppAccess(cl, p, r.application_id)) visiblePolicies.push(r);

      const classifications = (await cl.query<{
        id: string; application_id: string; application_name: string; resource_pattern: string; sensitivity: string; description: string | null;
      }>(
        `select c.id, c.application_id, a.name as application_name, c.resource_pattern, c.sensitivity, c.description
         from security.dlp_classifications c
         join core.applications a on a.organisation_id=c.organisation_id and a.id=c.application_id
         where c.organisation_id=$1 order by c.created_at desc`,
        [p.orgId],
      )).rows;
      const visibleClasses = [];
      for (const r of classifications) if (await apps.hasAppAccess(cl, p, r.application_id)) visibleClasses.push(r);

      const events = (await cl.query<{ event_type: string; n: number }>(
        `select event_type, count(*)::int as n
         from telemetry.security_events
         where organisation_id=$1
           and event_type in ('file.download','file.bulk_download','data.export','file.share_public','file.delete','resource.delete')
           and occurred_at > now() - interval '7 days'
         group by event_type order by n desc`,
        [p.orgId],
      )).rows;

      const alerts = (await cl.query<{ id: string; rule_code: string; severity: string; title: string; application_id: string; created_at: string }>(
        `select id, rule_id as rule_code, severity, title, application_id, created_at
         from incidents.alerts
         where organisation_id=$1 and rule_id in ('RULE-05','RULE-20','RULE-21','RULE-22')
         order by created_at desc limit 50`,
        [p.orgId],
      )).rows;
      const visibleAlerts = [];
      for (const r of alerts) if (await apps.hasAppAccess(cl, p, r.application_id)) visibleAlerts.push(r);

      return {
        policies: visiblePolicies,
        classifications: visibleClasses,
        recent_dlp_events_7d: events,
        recent_dlp_alerts: visibleAlerts,
        storeit_example: STOREIT_DLP_SNIPPET,
      };
    }) });

  app.route({ method: "PUT", url: `${O}/:orgId/dlp/policies`, config: { access: "application.manage" }, handler: async (req) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const b = z.object({
        application_id: uuid,
        name: z.string().min(2).max(120).default("Default DLP Policy"),
        enabled: z.boolean().default(true),
        bulk_download_threshold: z.number().int().min(1).max(10000).default(10),
        bulk_export_threshold: z.number().int().min(1).max(10000).default(5),
        public_share_threshold: z.number().int().min(1).max(1000).default(3),
        destructive_delete_threshold: z.number().int().min(1).max(1000).default(5),
        window_minutes: z.number().int().min(1).max(1440).default(15),
        alert_on_restricted_public_share: z.boolean().default(true),
      }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid DLP policy configuration");
      if (!(await apps.hasAppAccess(cl, p, b.data.application_id))) throw notFound();
      const r = await cl.query(
        `insert into security.dlp_policies
           (organisation_id,application_id,name,enabled,bulk_download_threshold,bulk_export_threshold,public_share_threshold,destructive_delete_threshold,window_minutes,alert_on_restricted_public_share,created_by)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
         on conflict (organisation_id, application_id) do update set
           name=excluded.name, enabled=excluded.enabled, bulk_download_threshold=excluded.bulk_download_threshold,
           bulk_export_threshold=excluded.bulk_export_threshold, public_share_threshold=excluded.public_share_threshold,
           destructive_delete_threshold=excluded.destructive_delete_threshold, window_minutes=excluded.window_minutes,
           alert_on_restricted_public_share=excluded.alert_on_restricted_public_share, updated_at=now()
         returning id, application_id, name, enabled, bulk_download_threshold, bulk_export_threshold, public_share_threshold, destructive_delete_threshold, window_minutes`,
        [
          p.orgId, b.data.application_id, b.data.name, b.data.enabled,
          b.data.bulk_download_threshold, b.data.bulk_export_threshold,
          b.data.public_share_threshold, b.data.destructive_delete_threshold,
          b.data.window_minutes, b.data.alert_on_restricted_public_share, p.userId,
        ],
      );
      await writeAudit(cl, {
        orgId: p.orgId, actorId: p.userId, action: "dlp.policy_upsert", targetType: "dlp_policy", targetId: r.rows[0].id,
        result: "success", requestId: req.id, metadata: { application_id: b.data.application_id },
      });
      return r.rows[0];
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/dlp/classifications`, config: { access: "application.manage" }, handler: async (req, reply) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const b = z.object({
        application_id: uuid,
        resource_pattern: z.string().min(1).max(200),
        sensitivity: z.enum(["public", "internal", "confidential", "restricted"]),
        description: z.string().max(300).optional(),
      }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid resource classification");
      if (!(await apps.hasAppAccess(cl, p, b.data.application_id))) throw notFound();
      const r = await cl.query(
        `insert into security.dlp_classifications (organisation_id,application_id,resource_pattern,sensitivity,description,created_by)
         values ($1,$2,$3,$4,$5,$6)
         on conflict (organisation_id, application_id, resource_pattern) do update set sensitivity=excluded.sensitivity, description=excluded.description
         returning id, application_id, resource_pattern, sensitivity, description`,
        [p.orgId, b.data.application_id, b.data.resource_pattern.trim(), b.data.sensitivity, b.data.description ?? null, p.userId],
      );
      await writeAudit(cl, {
        orgId: p.orgId, actorId: p.userId, action: "dlp.classification_upsert", targetType: "dlp_classification", targetId: r.rows[0].id,
        result: "success", requestId: req.id,
      });
      return reply.code(201).send(r.rows[0]);
    }) });

  app.route({ method: "DELETE", url: `${O}/:orgId/dlp/classifications/:id`, config: { access: "application.manage" }, handler: async (req) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const row = (await cl.query<{ id: string; application_id: string }>(
        "select id, application_id from security.dlp_classifications where organisation_id=$1 and id=$2",
        [p.orgId, id.data],
      )).rows[0];
      if (!row || !(await apps.hasAppAccess(cl, p, row.application_id))) throw notFound();
      await cl.query("delete from security.dlp_classifications where organisation_id=$1 and id=$2", [p.orgId, row.id]);
      return { ok: true };
    }) });
}
