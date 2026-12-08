import { createHash } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AiUnavailableError, chunkText, hybridSearch, reserveDailyAiBudget, selectProvider, toVectorLiteral } from "@sentinel/ai";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import * as apps from "../org/apps.js";
import type { Ctx, ScopedFn } from "../org/routes.js";
import { registerCopilotRoutes } from "./copilot-routes.js";

const uuid = z.string().uuid();

export function registerIntelligenceRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  // Knowledge documents (tenant-scoped; global_approved readable only)
  app.route({ method: "GET", url: `${O}/:orgId/knowledge/documents`, config: { access: "investigation.read" }, handler: async (req) =>
    scoped(c, req, "investigation.read", async (cl) => {
      const r = await cl.query("select id, scope_type, title, source_type, status, version, created_at from intelligence.knowledge_documents order by created_at desc limit 100");
      return { documents: r.rows };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/knowledge/documents`, config: { access: "knowledge.manage" }, handler: async (req, reply) =>
    scoped(c, req, "knowledge.manage", async (cl, p) => {
      const b = z.object({
        title: z.string().min(2).max(200),
        source_type: z.enum(["playbook", "policy", "mitre", "owasp", "runbook"]),
        content: z.string().min(10).max(50_000),
      }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
      const hash = createHash("sha256").update(b.data.content).digest("hex");
      const doc = (await cl.query(
        "insert into intelligence.knowledge_documents (organisation_id,scope_type,title,source_type,status,content_hash,created_by) values ($1,'tenant',$2,$3,'pending_review',$4,$5) returning id, status, version",
        [p.orgId, b.data.title, b.data.source_type, hash, p.userId])).rows[0];
      const provider = selectProvider();
      const chunks = chunkText(b.data.content);
      for (let i = 0; i < chunks.length; i++) {
        let vecLit: string | null = null;
        try {
          if (provider.isConfigured()) {
            vecLit = toVectorLiteral(await provider.embed(chunks[i]!));
          }
        } catch {
          /* keyword search still works */
        }
        await cl.query(
          `insert into intelligence.knowledge_chunks
           (document_id,organisation_id,scope_type,chunk_index,content,embedding,embedding_provider,embedding_model)
           values ($1,$2,'tenant',$3,$4,$5::vector,$6,$7)`,
          [doc.id, p.orgId, i, chunks[i], vecLit, vecLit ? provider.name : null, vecLit ? provider.embedModel : null],
        );
      }
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "knowledge.upload", targetType: "knowledge_document", targetId: doc.id, result: "success", requestId: req.id });
      return reply.code(201).send(doc);
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/knowledge/reindex`, config: { access: "knowledge.manage" }, handler: async (req) =>
    scoped(c, req, "knowledge.manage", async (cl, p) => {
      const provider = selectProvider();
      if (!provider.isConfigured()) {
        throw new AppError(503, "ai_not_configured", `Embedding provider '${provider.name}' is not configured.`);
      }
      const rows = (
        await cl.query<{ id: string; content: string }>(
          `select id, content from intelligence.knowledge_chunks
           where organisation_id = $1 and scope_type = 'tenant'
             and (embedding is null or embedding_provider is distinct from $2 or embedding_model is distinct from $3)
           order by created_at asc limit 100`,
          [p.orgId, provider.name, provider.embedModel],
        )
      ).rows;

      let reindexed = 0;
      for (const row of rows) {
        const vec = await provider.embed(row.content);
        await cl.query(
          `update intelligence.knowledge_chunks
           set embedding = $2::vector, embedding_provider = $3, embedding_model = $4
           where id = $1 and organisation_id = $5`,
          [row.id, toVectorLiteral(vec), provider.name, provider.embedModel, p.orgId],
        );
        reindexed++;
      }
      await writeAudit(cl, {
        orgId: p.orgId,
        actorId: p.userId,
        action: "knowledge.reindex",
        targetType: "organisation",
        targetId: p.orgId,
        result: "success",
        requestId: req.id,
        metadata: { reindexed, provider: provider.name, embed_model: provider.embedModel },
      });
      return { reindexed, provider: provider.name, embed_model: provider.embedModel };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/knowledge/documents/:id/approve`, config: { access: "knowledge.manage" }, handler: async (req) =>
    scoped(c, req, "knowledge.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const r = await cl.query("update intelligence.knowledge_documents set status='approved', approved_by=$3 where organisation_id=$1 and id=$2 and scope_type='tenant' returning id, status", [p.orgId, id.data, p.userId]);
      if (!r.rowCount) throw notFound();
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "knowledge.approve", targetType: "knowledge_document", targetId: id.data, result: "success", requestId: req.id });
      return r.rows[0];
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/knowledge/documents/:id/revoke`, config: { access: "knowledge.manage" }, handler: async (req) =>
    scoped(c, req, "knowledge.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const r = await cl.query("update intelligence.knowledge_documents set status='revoked' where organisation_id=$1 and id=$2 and scope_type='tenant' returning id, status", [p.orgId, id.data]);
      if (!r.rowCount) throw notFound();
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "knowledge.revoke", targetType: "knowledge_document", targetId: id.data, result: "success", requestId: req.id });
      return r.rows[0];
    }) });

  app.route({ method: "DELETE", url: `${O}/:orgId/knowledge/documents/:id`, config: { access: "knowledge.manage" }, handler: async (req, reply) =>
    scoped(c, req, "knowledge.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const r = await cl.query("delete from intelligence.knowledge_documents where organisation_id=$1 and id=$2 and scope_type='tenant' returning id", [p.orgId, id.data]);
      if (!r.rowCount) throw notFound();
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "knowledge.delete", targetType: "knowledge_document", targetId: id.data, result: "success", requestId: req.id });
      return reply.code(204).send();
    }) });

  // Investigations
  app.route({ method: "POST", url: `${O}/:orgId/incidents/:id/investigations`, config: { access: "investigation.run" }, handler: async (req, reply) => {
    const inv = await scoped(c, req, "investigation.run", async (cl, p) => {
      const incId = uuid.safeParse((req.params as { id: string }).id);
      if (!incId.success) throw notFound();
      const inc = await cl.query<{ id: string; application_id: string }>("select id, application_id from incidents.incidents where organisation_id=$1 and id=$2", [p.orgId, incId.data]);
      if (!inc.rows[0] || !(await apps.hasAppAccess(cl, p, inc.rows[0].application_id))) throw notFound();
      const provider = selectProvider();
      if (!provider.isConfigured()) {
        throw new AppError(503, "ai_not_configured", `AI provider '${provider.name}' is not configured yet.`);
      }
      const dailyLimit = c.env?.AI_DAILY_REQUEST_LIMIT ?? 1000;
      const budget = await reserveDailyAiBudget(cl, provider.name, dailyLimit, { requests: 1, embeddings: 1 });
      if (budget.requestsUsed > budget.dailyLimit) {
        throw new AppError(429, "ai_quota_exceeded", "Daily free-tier AI investigation budget reached. Inference pauses until 00:00 UTC reset.");
      }
      const created = (await cl.query(
        `insert into intelligence.investigations (organisation_id,incident_id,status,provider,model,prompt_id,prompt_version,created_by)
         values ($1,$2,'queued',$3,$4,'investigator-core',1,$5) returning id, status, provider, model, created_at`,
        [p.orgId, incId.data, provider.name, provider.model, p.userId])).rows[0];
      await cl.query(
        "insert into operations.job_outbox (organisation_id,job_type,payload) values ($1,'investigation.run',$2::jsonb)",
        [p.orgId, JSON.stringify({ investigation_id: created.id, request_id: req.id })]);
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "investigation.start", targetType: "investigation", targetId: created.id, result: "success", requestId: req.id });
      return created;
    });
    c.onWorkQueued?.();
    return reply.code(202).send(inv);
  } });

  app.route({ method: "GET", url: `${O}/:orgId/incidents/:id/investigations`, config: { access: "investigation.read" }, handler: async (req) =>
    scoped(c, req, "investigation.read", async (cl, p) => {
      const incId = uuid.safeParse((req.params as { id: string }).id);
      if (!incId.success) throw notFound();
      const r = await cl.query("select id, status, provider, model, model_calls_used, tool_calls_used, stale, created_at, updated_at from intelligence.investigations where organisation_id=$1 and incident_id=$2 order by created_at desc", [p.orgId, incId.data]);
      return { investigations: r.rows };
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/investigations/:id`, config: { access: "investigation.read" }, handler: async (req) =>
    scoped(c, req, "investigation.read", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const inv = await cl.query("select * from intelligence.investigations where organisation_id=$1 and id=$2", [p.orgId, id.data]);
      if (!inv.rows[0]) throw notFound();
      const report = (await cl.query("select * from intelligence.investigation_reports where organisation_id=$1 and investigation_id=$2", [p.orgId, id.data])).rows[0] ?? null;
      const toolCalls = (await cl.query("select tool_name, status, result_bytes, created_at from intelligence.investigation_tool_calls where organisation_id=$1 and investigation_id=$2 order by created_at", [p.orgId, id.data])).rows;
      return { investigation: inv.rows[0], report, tool_calls: toolCalls };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/investigations/:id/cancel`, config: { access: "investigation.run" }, handler: async (req) =>
    scoped(c, req, "investigation.run", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const r = await cl.query("update intelligence.investigations set cancel_requested=true, status=case when status='queued' then 'cancelled' else status end, updated_at=now() where organisation_id=$1 and id=$2 returning id, status, cancel_requested", [p.orgId, id.data]);
      if (!r.rowCount) throw notFound();
      return r.rows[0];
    }) });

  // Scoped incident copilot (ephemeral R1)
  app.route({ method: "POST", url: `${O}/:orgId/incidents/:id/copilot/messages`, config: { access: "investigation.read" }, handler: async (req) =>
    scoped(c, req, "investigation.read", async (cl, p) => {
      const incId = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({ question: z.string().min(2).max(1000) }).strict().safeParse(req.body);
      if (!incId.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      const inc = (await cl.query<{ id: string; application_id: string; title: string; severity: string; status: string }>("select id, application_id, title, severity, status from incidents.incidents where organisation_id=$1 and id=$2", [p.orgId, incId.data])).rows[0];
      if (!inc || !(await apps.hasAppAccess(cl, p, inc.application_id))) throw notFound();
      const provider = selectProvider();
      if (!provider.isConfigured()) {
        throw new AppError(503, "ai_not_configured", `AI provider '${provider.name}' is not configured.`);
      }
      const budget = await reserveDailyAiBudget(cl, provider.name, c.env?.AI_DAILY_REQUEST_LIMIT ?? 1000, { requests: 1, embeddings: 1 });
      if (budget.requestsUsed > budget.dailyLimit) {
        throw new AppError(429, "ai_quota_exceeded", "Daily free-tier AI quota reached.");
      }
      const alerts = (await cl.query(
        `select a.id, a.rule_id, a.title, a.severity, a.actor_id, dm.evidence_event_ids
         from incidents.incident_alerts ia join incidents.alerts a on a.id=ia.alert_id
         join incidents.detection_matches dm on dm.id=a.match_id
         where ia.organisation_id=$1 and ia.incident_id=$2`, [p.orgId, incId.data])).rows;
      const evIds = [...new Set(alerts.flatMap((a) => (a.evidence_event_ids as string[]) ?? []))].slice(0, 20);
      const events = evIds.length
        ? (await cl.query("select id, event_type, outcome, occurred_at::text, actor_id from telemetry.security_events where organisation_id=$1 and id = any($2::uuid[])", [p.orgId, evIds])).rows
        : [];
      let knowledge: { id: string; title: string; content: string }[] = [];
      try {
        const vec = await provider.embed(b.data.question);
        knowledge = (await hybridSearch(cl, p.orgId, b.data.question, vec, 3, { provider: provider.name, model: provider.embedModel })).map((k) => ({ id: k.id, title: k.title, content: k.content }));
      } catch { /* ignore if embed unavailable */ }
      try {
        return await provider.answerCopilot(b.data.question, { incident: inc, alerts, events, knowledge });
      } catch (e) {
        if (e instanceof AiUnavailableError) {
          throw new AppError(e.code === "ai_quota_exceeded" ? 429 : 503, e.code, e.message);
        }
        throw e;
      }
    }) });

  registerCopilotRoutes(app, c, scoped);
}
