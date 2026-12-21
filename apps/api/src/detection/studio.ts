import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import * as apps from "../org/apps.js";
import type { Ctx, ScopedFn } from "../org/routes.js";
import { ALLOWED_EVENT_TYPES } from "../ingest/schema.js";

const uuid = z.string().uuid();

const customRuleSchema = z.object({
  application_id: uuid.nullable().optional(),
  name: z.string().min(2).max(120),
  description: z.string().max(400).optional(),
  enabled: z.boolean().default(true),
  rule_kind: z.enum(["threshold", "attribute_match", "sequence"]).default("threshold"),
  event_type: z.enum(ALLOWED_EVENT_TYPES),
  sequence_event_type: z.enum(ALLOWED_EVENT_TYPES).nullable().optional(),
  threshold_count: z.number().int().min(1).max(10000).default(3),
  window_minutes: z.number().int().min(1).max(1440).default(15),
  attribute_key: z.string().max(80).nullable().optional(),
  attribute_value: z.string().max(200).nullable().optional(),
  severity: z.enum(["low", "medium", "high", "critical"]).default("medium"),
  owasp_api_ref: z.string().max(40).nullable().optional(),
  mitre_attack_ref: z.string().max(40).nullable().optional(),
}).strict();

export function registerDetectionStudioRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  // 1. Custom Detection Rule Studio (CRUD + Dry-Run Historical Replay)
  app.route({ method: "GET", url: `${O}/:orgId/custom-rules`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const r = await cl.query(
        `select id, application_id, name, description, enabled, rule_kind, event_type, sequence_event_type,
                threshold_count, window_minutes, attribute_key, attribute_value, severity,
                owasp_api_ref, mitre_attack_ref, version, created_at, updated_at
         from incidents.custom_rules where organisation_id=$1 order by created_at desc`,
        [p.orgId],
      );
      return { custom_rules: r.rows };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/custom-rules`, config: { access: "rule.manage" }, handler: async (req, reply) =>
    scoped(c, req, "rule.manage", async (cl, p) => {
      const b = customRuleSchema.safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid custom detection rule", b.error.issues.map((i) => ({ field: i.path.join("."), reason: i.message })));
      if (b.data.application_id && !(await apps.hasAppAccess(cl, p, b.data.application_id))) throw notFound();
      const ins = (await cl.query(
        `insert into incidents.custom_rules
           (organisation_id,application_id,name,description,enabled,rule_kind,event_type,sequence_event_type,
            threshold_count,window_minutes,attribute_key,attribute_value,severity,owasp_api_ref,mitre_attack_ref,created_by)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
         returning *`,
        [
          p.orgId, b.data.application_id ?? null, b.data.name, b.data.description ?? null, b.data.enabled,
          b.data.rule_kind, b.data.event_type, b.data.sequence_event_type ?? null,
          b.data.threshold_count, b.data.window_minutes, b.data.attribute_key ?? null, b.data.attribute_value ?? null,
          b.data.severity, b.data.owasp_api_ref ?? null, b.data.mitre_attack_ref ?? null, p.userId,
        ],
      )).rows[0];
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "custom_rule.create", targetType: "custom_rule", targetId: ins.id, result: "success", requestId: req.id });
      return reply.code(201).send(ins);
    }) });

  app.route({ method: "PATCH", url: `${O}/:orgId/custom-rules/:id`, config: { access: "rule.manage" }, handler: async (req) =>
    scoped(c, req, "rule.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({
        enabled: z.boolean().optional(),
        threshold_count: z.number().int().min(1).max(10000).optional(),
        window_minutes: z.number().int().min(1).max(1440).optional(),
        severity: z.enum(["low", "medium", "high", "critical"]).optional(),
      }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid update");
      const r = await cl.query(
        `update incidents.custom_rules
         set enabled=coalesce($3,enabled), threshold_count=coalesce($4,threshold_count),
             window_minutes=coalesce($5,window_minutes), severity=coalesce($6,severity),
             version=version+1, updated_at=now()
         where organisation_id=$1 and id=$2 returning *`,
        [p.orgId, id.data, b.data.enabled ?? null, b.data.threshold_count ?? null, b.data.window_minutes ?? null, b.data.severity ?? null],
      );
      if (!r.rows[0]) throw notFound();
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "custom_rule.update", targetType: "custom_rule", targetId: id.data, result: "success", requestId: req.id });
      return r.rows[0];
    }) });

  app.route({ method: "DELETE", url: `${O}/:orgId/custom-rules/:id`, config: { access: "rule.manage" }, handler: async (req) =>
    scoped(c, req, "rule.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const r = await cl.query("delete from incidents.custom_rules where organisation_id=$1 and id=$2 returning id", [p.orgId, id.data]);
      if (!r.rowCount) throw notFound();
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "custom_rule.delete", targetType: "custom_rule", targetId: id.data, result: "success", requestId: req.id });
      return { ok: true };
    }) });

  /** Dry-run replay of a custom rule against historical telemetry (read-only, zero alerts created). */
  app.route({ method: "POST", url: `${O}/:orgId/custom-rules/:id/dry-run`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const rule = (await cl.query(
        "select * from incidents.custom_rules where organisation_id=$1 and id=$2",
        [p.orgId, id.data],
      )).rows[0];
      if (!rule) throw notFound();

      const params: unknown[] = [p.orgId, rule.event_type];
      let where = "organisation_id=$1 and event_type=$2 and occurred_at > now() - interval '7 days'";
      if (rule.application_id) {
        params.push(rule.application_id);
        where += ` and application_id=$${params.length}`;
      }
      if (rule.rule_kind === "attribute_match" && rule.attribute_key && rule.attribute_value) {
        params.push(rule.attribute_key, rule.attribute_value);
        where += ` and attributes->>$${params.length - 1} = $${params.length}`;
      }

      const grouped = (await cl.query<{ actor_id: string | null; hits: number; latest: string }>(
        `select actor_id, count(*)::int as hits, max(occurred_at)::text as latest
         from telemetry.security_events where ${where}
         group by actor_id having count(*) >= $${params.length + 1}
         order by hits desc limit 25`,
        [...params, rule.threshold_count],
      )).rows;

      return {
        rule_id: rule.id,
        rule_name: rule.name,
        lookback_days: 7,
        would_trigger_count: grouped.length,
        matched_actors: grouped,
      };
    }) });

  // 2. Time-Boxed Rule Suppressions & Maintenance Windows
  app.route({ method: "GET", url: `${O}/:orgId/suppressions`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const r = await cl.query(
        `select id, rule_id, application_id, actor_id, reason, expires_at, created_at
         from incidents.suppression_windows where organisation_id=$1 and expires_at > now()
         order by expires_at asc`,
        [p.orgId],
      );
      return { suppressions: r.rows };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/suppressions`, config: { access: "rule.manage" }, handler: async (req, reply) =>
    scoped(c, req, "rule.manage", async (cl, p) => {
      const b = z.object({
        rule_id: z.string().min(2).max(80),
        application_id: uuid.nullable().optional(),
        actor_id: z.string().max(200).nullable().optional(),
        reason: z.string().min(3).max(400),
        duration_hours: z.number().int().min(1).max(720).default(24),
      }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid suppression rule");
      const expiresAt = new Date(Date.now() + b.data.duration_hours * 3600_000);
      const ins = (await cl.query(
        `insert into incidents.suppression_windows (organisation_id,rule_id,application_id,actor_id,reason,expires_at,created_by)
         values ($1,$2,$3,$4,$5,$6,$7) returning *`,
        [p.orgId, b.data.rule_id, b.data.application_id ?? null, b.data.actor_id ?? null, b.data.reason, expiresAt, p.userId],
      )).rows[0];
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "suppression.create", targetType: "rule_suppression", targetId: ins.id, result: "success", requestId: req.id });
      return reply.code(201).send(ins);
    }) });

  app.route({ method: "DELETE", url: `${O}/:orgId/suppressions/:id`, config: { access: "rule.manage" }, handler: async (req) =>
    scoped(c, req, "rule.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const r = await cl.query("delete from incidents.suppression_windows where organisation_id=$1 and id=$2 returning id", [p.orgId, id.data]);
      if (!r.rowCount) throw notFound();
      return { ok: true };
    }) });

  // 3. Incident Attack Graph, False-Positive Feedback & Interactive Triage Checklist
  app.route({ method: "GET", url: `${O}/:orgId/incidents/:id/attack-graph`, config: { access: "incident.read" }, handler: async (req) =>
    scoped(c, req, "incident.read", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const inc = (await cl.query(
        `select id, application_id, title, severity, status, confidence, indicator_kind,
                false_positive, false_positive_reason, kill_chain_stage, triage_checklist
         from incidents.incidents where organisation_id=$1 and id=$2`,
        [p.orgId, id.data],
      )).rows[0];
      if (!inc || !(await apps.hasAppAccess(cl, p, inc.application_id))) throw notFound();

      const alerts = (await cl.query<{ id: string; rule_id: string; severity: string; title: string; actor_id: string | null; created_at: string }>(
        `select a.id, a.rule_id, a.severity, a.title, a.actor_id, a.created_at::text
         from incidents.incident_alerts ia
         join incidents.alerts a on a.organisation_id=ia.organisation_id and a.id=ia.alert_id
         where ia.organisation_id=$1 and ia.incident_id=$2
         order by a.created_at asc limit 40`,
        [p.orgId, id.data],
      )).rows;

      const actorIds = [...new Set(alerts.map((a) => a.actor_id).filter(Boolean))] as string[];
      const events = actorIds.length
        ? (await cl.query<{ id: string; event_type: string; outcome: string; actor_id: string | null; resource_id: string | null; attributes: Record<string, unknown>; occurred_at: string }>(
            `select id, event_type, outcome, actor_id, resource_id, attributes, occurred_at::text
             from telemetry.security_events
             where organisation_id=$1 and application_id=$2 and actor_id = any($3::text[])
             order by occurred_at desc limit 40`,
            [p.orgId, inc.application_id, actorIds],
          )).rows
        : [];

      const nodes: { id: string; kind: "actor" | "ip" | "resource" | "rule" | "incident"; label: string; meta?: string }[] = [];
      const edges: { from: string; to: string; label: string }[] = [];
      const nodeIds = new Set<string>();
      const addNode = (n: { id: string; kind: "actor" | "ip" | "resource" | "rule" | "incident"; label: string; meta?: string }) => {
        if (!nodeIds.has(n.id)) { nodeIds.add(n.id); nodes.push(n); }
      };

      const incNodeId = `inc:${inc.id}`;
      addNode({ id: incNodeId, kind: "incident", label: inc.title.slice(0, 48), meta: `${inc.severity} · ${inc.confidence ?? "medium"}` });

      const stages = new Set<string>();
      for (const a of alerts) {
        const ruleNode = `rule:${a.rule_id}`;
        addNode({ id: ruleNode, kind: "rule", label: a.rule_id, meta: a.severity });
        edges.push({ from: ruleNode, to: incNodeId, label: "correlates" });
        if (a.actor_id) {
          const actorNode = `actor:${a.actor_id}`;
          addNode({ id: actorNode, kind: "actor", label: a.actor_id, meta: "pseudonymous actor" });
          edges.push({ from: actorNode, to: ruleNode, label: "triggered" });
        }
      }

      for (const ev of events) {
        if (ev.event_type.startsWith("api.restricted")) stages.add("Reconnaissance");
        if (ev.event_type.startsWith("authentication.failure")) stages.add("Credential Access");
        if (ev.event_type === "authentication.success") stages.add("Initial Access");
        if (ev.event_type.startsWith("authorization.")) stages.add("Privilege Escalation");
        if (ev.event_type.startsWith("resource.bulk") || ev.event_type.startsWith("resource.public") || ev.event_type.startsWith("resource.downloaded")) stages.add("Exfiltration / Impact");

        const actorNode = ev.actor_id ? `actor:${ev.actor_id}` : null;
        if (actorNode) addNode({ id: actorNode, kind: "actor", label: ev.actor_id!, meta: "pseudonymous actor" });
        const ipHash = typeof ev.attributes?.ip_hash === "string" ? ev.attributes.ip_hash : typeof ev.attributes?.ip === "string" ? ev.attributes.ip : null;
        if (ipHash && actorNode) {
          const ipNode = `ip:${ipHash}`;
          addNode({ id: ipNode, kind: "ip", label: ipHash, meta: "network source" });
          edges.push({ from: ipNode, to: actorNode, label: "origin" });
        }
        if (ev.resource_id && actorNode) {
          const resNode = `res:${ev.resource_id}`;
          addNode({ id: resNode, kind: "resource", label: ev.resource_id, meta: ev.event_type });
          edges.push({ from: actorNode, to: resNode, label: ev.event_type });
        }
      }

      // Deduplicate edges
      const edgeSeen = new Set<string>();
      const uniqueEdges = edges.filter((e) => {
        const k = `${e.from}|${e.to}|${e.label}`;
        if (edgeSeen.has(k)) return false;
        edgeSeen.add(k);
        return true;
      });

      const defaultChecklist = Array.isArray(inc.triage_checklist) && inc.triage_checklist.length > 0
        ? inc.triage_checklist
        : [
            { id: "chk-1", step: "Verify pseudonymous actor timeline & correlate IP hashes", done: false },
            { id: "chk-2", step: "Check whether activity matches a scheduled deployment or load test", done: false },
            { id: "chk-3", step: "Review AI investigation citations against raw Event Explorer records", done: false },
            { id: "chk-4", step: "Propose policy-governed containment (session/share revocation) if confirmed", done: false },
          ];

      return {
        incident: inc,
        kill_chain_stages: [...stages],
        nodes,
        edges: uniqueEdges,
        triage_checklist: defaultChecklist,
      };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/incidents/:id/false-positive`, config: { access: "incident.manage" }, handler: async (req) =>
    scoped(c, req, "incident.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({ false_positive: z.boolean(), reason: z.string().min(3).max(400) }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "false_positive boolean and reason required");
      const r = await cl.query(
        `update incidents.incidents
         set false_positive=$3, false_positive_reason=$4,
             status=case when $3 then 'false_positive' else status end, updated_at=now()
         where organisation_id=$1 and id=$2 returning id, status, false_positive, false_positive_reason`,
        [p.orgId, id.data, b.data.false_positive, b.data.reason],
      );
      if (!r.rows[0]) throw notFound();
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "incident.false_positive", targetType: "incident", targetId: id.data, result: "success", requestId: req.id, metadata: b.data });
      return r.rows[0];
    }) });

  app.route({ method: "PATCH", url: `${O}/:orgId/incidents/:id/triage-checklist`, config: { access: "incident.manage" }, handler: async (req) =>
    scoped(c, req, "incident.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({
        items: z.array(z.object({ id: z.string().min(1).max(40), step: z.string().min(2).max(240), done: z.boolean() })).max(20),
      }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Valid checklist items required");
      const r = await cl.query(
        "update incidents.incidents set triage_checklist=$3::jsonb, updated_at=now() where organisation_id=$1 and id=$2 returning id, triage_checklist",
        [p.orgId, id.data, JSON.stringify(b.data.items)],
      );
      if (!r.rows[0]) throw notFound();
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "incident.triage_checklist", targetType: "incident", targetId: id.data, result: "success", requestId: req.id });
      return r.rows[0];
    }) });
}
