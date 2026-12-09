import { createHash } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import * as sec from "../org/security.js";
import { dispatchEmailBatch, prepareWorkspaceNotifications } from "../mail/notifications.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const uuid = z.string().uuid();
const proposalDigest = (a: { action: string; targetType: string; targetId: string; parameters: Record<string, unknown> }) =>
  createHash("sha256").update(JSON.stringify([a.action, a.targetType, a.targetId, a.parameters])).digest("hex");

export function registerGovernanceRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  app.route({ method: "GET", url: `${O}/:orgId/policies`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const r = await cl.query(
        `select p.id, p.name, p.status, p.current_version, v.allowed_actions, v.require_two_person, v.approval_ttl_seconds
         from governance.security_policies p
         join governance.policy_versions v on v.policy_id=p.id and v.version=p.current_version
         where p.organisation_id=$1 order by p.created_at desc`, [p.orgId]);
      return { policies: r.rows };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/policies`, config: { access: "policy.manage" }, handler: async (req, reply) =>
    scoped(c, req, "policy.manage", async (cl, p) => {
      const b = z.object({
        name: z.string().min(2).max(100),
        allowed_actions: z.array(z.enum(["session.revoke"])).default(["session.revoke"]),
        require_two_person: z.boolean().default(false),
        approval_ttl_seconds: z.number().int().min(60).max(86400).default(900),
      }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
      const pol = (await cl.query(
        "insert into governance.security_policies (organisation_id,name,created_by) values ($1,$2,$3) returning id, name, status, current_version",
        [p.orgId, b.data.name, p.userId])).rows[0];
      await cl.query(
        "insert into governance.policy_versions (organisation_id,policy_id,version,allowed_actions,require_two_person,approval_ttl_seconds,created_by) values ($1,$2,1,$3,$4,$5,$6)",
        [p.orgId, pol.id, b.data.allowed_actions, b.data.require_two_person, b.data.approval_ttl_seconds, p.userId]);
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "policy.create", targetType: "security_policy", targetId: pol.id, result: "success", requestId: req.id });
      return reply.code(201).send(pol);
    }) });

  app.route({ method: "PATCH", url: `${O}/:orgId/policies/:id`, config: { access: "policy.manage" }, handler: async (req) =>
    scoped(c, req, "policy.manage", async (cl, p, u) => {
      await sec.requireStepUp(cl, u.id, u.sessionId);
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({
        status: z.enum(["active", "disabled"]).optional(),
        allowed_actions: z.array(z.enum(["session.revoke"])).optional(),
        require_two_person: z.boolean().optional(),
        approval_ttl_seconds: z.number().int().min(60).max(86400).optional(),
      }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      const cur = await cl.query(
        "select p.status, p.current_version, v.allowed_actions, v.require_two_person, v.approval_ttl_seconds from governance.security_policies p join governance.policy_versions v on v.policy_id=p.id and v.version=p.current_version where p.organisation_id=$1 and p.id=$2 for update",
        [p.orgId, id.data]);
      if (!cur.rows[0]) throw notFound();
      const nextVer = (cur.rows[0].current_version as number) + 1;
      await cl.query("update governance.security_policies set status=coalesce($2,status), current_version=$3 where id=$1", [id.data, b.data.status ?? null, nextVer]);
      await cl.query(
        "insert into governance.policy_versions (organisation_id,policy_id,version,allowed_actions,require_two_person,approval_ttl_seconds,created_by) values ($1,$2,$3,$4,$5,$6,$7)",
        [p.orgId, id.data, nextVer, b.data.allowed_actions ?? cur.rows[0].allowed_actions, b.data.require_two_person ?? cur.rows[0].require_two_person, b.data.approval_ttl_seconds ?? cur.rows[0].approval_ttl_seconds, p.userId]);
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "policy.update", targetType: "security_policy", targetId: id.data, result: "success", requestId: req.id, metadata: { version: nextVer } });
      return { id: id.data, version: nextVer };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/automation/freeze`, config: { access: "policy.manage" }, handler: async (req, reply) => {
    const out = await scoped(c, req, "policy.manage", async (cl, p, u) => {
      await sec.requireStepUp(cl, u.id, u.sessionId);
      const b = z.object({ reason: z.string().min(3).max(500) }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
      const r = (await cl.query("insert into governance.automation_freezes (organisation_id,reason,created_by) values ($1,$2,$3) returning id, active, created_at", [p.orgId, b.data.reason, p.userId])).rows[0];
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "automation.freeze", targetType: "organisation", targetId: p.orgId, result: "success", requestId: req.id, metadata: { reason: b.data.reason } });
      const dedupePrefix = `sec:freeze:${r.id}`;
      const notif = await prepareWorkspaceNotifications(cl, {
        orgId: p.orgId,
        roles: ["owner", "admin", "security_manager"],
        kind: "security_notification",
        title: `Automation freeze activated: ${b.data.reason.slice(0, 120)}`,
        dedupePrefix,
      });
      return { row: r, orgId: p.orgId, actorEmail: u.email, reason: b.data.reason, dedupePrefix, ...notif };
    });
    await dispatchEmailBatch(
      c.mailer,
      out.emailRecipients,
      () => ({
        category: "security_notification",
        orgName: out.orgName,
        eventTitle: "Workspace Automation Freeze Activated",
        summary: `Response execution was frozen in '${out.orgName}'. Reason: ${out.reason}`,
        actorEmail: out.actorEmail,
        url: `${c.baseUrl}/app/${out.orgId}/responses`,
      }),
      { orgId: out.orgId, dedupePrefix: out.dedupePrefix },
    );
    return reply.code(201).send(out.row);
  } });

  app.route({ method: "POST", url: `${O}/:orgId/automation/unfreeze`, config: { access: "policy.manage" }, handler: async (req) =>
    scoped(c, req, "policy.manage", async (cl, p, u) => {
      await sec.requireStepUp(cl, u.id, u.sessionId);
      await cl.query("update governance.automation_freezes set active=false, lifted_at=now(), lifted_by=$2 where organisation_id=$1 and active=true", [p.orgId, p.userId]);
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "automation.unfreeze", targetType: "organisation", targetId: p.orgId, result: "success", requestId: req.id });
      return { ok: true };
    }) });

  // Response proposals & approvals
  app.route({ method: "GET", url: `${O}/:orgId/responses`, config: { access: "incident.read" }, handler: async (req) =>
    scoped(c, req, "incident.read", async (cl, p) => {
      const r = await cl.query("select id, incident_id, proposer_kind, proposer_id, action, target_type, target_id, status, version, expires_at, created_at from governance.response_proposals where organisation_id=$1 order by created_at desc limit 100", [p.orgId]);
      return { proposals: r.rows };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/responses`, config: { access: "response.propose" }, handler: async (req, reply) => {
    const out = await scoped(c, req, "response.propose", async (cl, p) => {
      const b = z.object({
        incident_id: uuid,
        action: z.enum(["session.revoke"]),
        target_type: z.enum(["demo_session"]),
        target_id: z.string().min(1).max(256),
        parameters: z.record(z.string(), z.unknown()).default({}),
      }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
      const inc = await cl.query<{ title: string }>("select title from incidents.incidents where organisation_id=$1 and id=$2", [p.orgId, b.data.incident_id]);
      if (!inc.rowCount) throw notFound();

      // Default-deny policy check: an active policy explicitly allowing the action MUST exist.
      const pol = await cl.query(
        `select p.id, p.status, p.current_version, v.allowed_actions, v.approval_ttl_seconds
         from governance.security_policies p join governance.policy_versions v on v.policy_id=p.id and v.version=p.current_version
         where p.organisation_id=$1 and p.status='active' order by p.created_at desc limit 1`, [p.orgId]);
      const activePol = pol.rows[0];
      if (!activePol || !(activePol.allowed_actions as string[]).includes(b.data.action)) {
        throw new AppError(403, "policy_denied", "No active security policy permits this action");
      }
      const ttl = activePol.approval_ttl_seconds;
      const exp = new Date(Date.now() + ttl * 1000);
      const digest = proposalDigest({ action: b.data.action, targetType: b.data.target_type, targetId: b.data.target_id, parameters: b.data.parameters });
      // Provenance: human-facing endpoint ALWAYS sets proposer_kind='human' and proposer_id from authenticated session.
      const prop = (await cl.query(
        `insert into governance.response_proposals
         (organisation_id,incident_id,proposer_kind,proposer_id,action,target_type,target_id,parameters,digest,policy_id,policy_version,status,expires_at)
         values ($1,$2,'human',$3,$4,$5,$6,$7::jsonb,$8,$9,$10,'pending_approval',$11)
         returning id, status, version, digest, expires_at, proposer_kind`,
        [p.orgId, b.data.incident_id, p.userId, b.data.action, b.data.target_type, b.data.target_id, JSON.stringify(b.data.parameters), digest, activePol.id, activePol.current_version, exp])).rows[0];
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "response.propose", targetType: "response_proposal", targetId: prop.id, result: "success", requestId: req.id });

      const dedupePrefix = `resp_approval:${prop.id}`;
      const notif = await prepareWorkspaceNotifications(cl, {
        orgId: p.orgId,
        roles: ["owner", "admin", "security_manager"],
        excludeUserId: p.userId, // separation of duties: human proposer cannot self-approve
        kind: "response_approval",
        title: `Response approval required: ${b.data.action} on ${b.data.target_id}`,
        dedupePrefix,
      });

      return {
        prop,
        orgId: p.orgId,
        incidentId: b.data.incident_id,
        incidentTitle: inc.rows[0]?.title,
        action: b.data.action,
        targetType: b.data.target_type,
        targetId: b.data.target_id,
        expiresIso: exp.toISOString(),
        dedupePrefix,
        ...notif,
      };
    });

    await dispatchEmailBatch(
      c.mailer,
      out.emailRecipients,
      () => ({
        category: "response_approval",
        orgName: out.orgName,
        proposalId: out.prop.id,
        incidentId: out.incidentId,
        incidentTitle: out.incidentTitle,
        action: out.action,
        targetType: out.targetType,
        targetId: out.targetId,
        expiresIso: out.expiresIso,
        url: `${c.baseUrl}/app/${out.orgId}/responses`,
      }),
      { orgId: out.orgId, dedupePrefix: out.dedupePrefix },
    );
    return reply.code(201).send(out.prop);
  } });

  app.route({ method: "GET", url: `${O}/:orgId/responses/:id`, config: { access: "incident.read" }, handler: async (req) =>
    scoped(c, req, "incident.read", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const prop = await cl.query("select * from governance.response_proposals where organisation_id=$1 and id=$2", [p.orgId, id.data]);
      if (!prop.rows[0]) throw notFound();
      const approvals = (await cl.query("select * from governance.response_approvals where organisation_id=$1 and proposal_id=$2 order by created_at", [p.orgId, id.data])).rows;
      const executions = (await cl.query("select * from governance.response_executions where organisation_id=$1 and proposal_id=$2 order by created_at", [p.orgId, id.data])).rows;
      return { proposal: prop.rows[0], approvals, executions };
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/responses/:id/executions`, config: { access: "incident.read" }, handler: async (req) =>
    scoped(c, req, "incident.read", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      return { executions: (await cl.query("select * from governance.response_executions where organisation_id=$1 and proposal_id=$2 order by created_at", [p.orgId, id.data])).rows };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/responses/:id/approve`, config: { access: "response.approve" }, handler: async (req) =>
    scoped(c, req, "response.approve", async (cl, p, u) => {
      await sec.requireStepUp(cl, u.id, u.sessionId);
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({ digest: z.string().length(64), version: z.number().int().positive() }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");

      const freeze = await cl.query("select 1 from governance.automation_freezes where organisation_id=$1 and active=true limit 1", [p.orgId]);
      if (freeze.rowCount) throw new AppError(409, "automation_frozen", "Automation freeze is active");

      if (c.env && !c.env.RESPONSE_EXECUTION_ENABLED) {
        throw new AppError(
          409,
          "response_execution_disabled_hosted",
          "Consequential response execution is disabled on the restricted hosted beta because isolated target-adapter execution is local-only.",
        );
      }

      const pr = await cl.query("select * from governance.response_proposals where organisation_id=$1 and id=$2 for update", [p.orgId, id.data]);
      const prop = pr.rows[0];
      if (!prop) throw notFound();
      if (prop.version !== b.data.version || prop.digest !== b.data.digest) throw new AppError(409, "stale_proposal", "Proposal version or digest mismatch");
      if (prop.status !== "pending_approval") throw new AppError(409, "invalid_state", "Proposal is not pending approval");
      if (new Date(prop.expires_at) <= new Date()) {
        await cl.query("update governance.response_proposals set status='expired', updated_at=now() where id=$1", [id.data]);
        throw new AppError(410, "proposal_expired", "Proposal has expired");
      }
      if (prop.proposer_kind === "human" && prop.proposer_id === p.userId) {
        throw new AppError(403, "self_approval_forbidden", "Human proposals cannot be self-approved");
      }
      if (!prop.policy_id) throw new AppError(403, "policy_denied", "Proposal lacks an authoritative security policy");
      const pol = await cl.query("select p.status, p.current_version, v.allowed_actions from governance.security_policies p join governance.policy_versions v on v.policy_id=p.id and v.version=p.current_version where p.organisation_id=$1 and p.id=$2", [p.orgId, prop.policy_id]);
      if (!pol.rows[0] || pol.rows[0].status !== "active" || pol.rows[0].current_version !== prop.policy_version || !(pol.rows[0].allowed_actions as string[]).includes(prop.action)) {
        throw new AppError(409, "policy_changed", "Policy changed or disallows action");
      }

      await cl.query(
        "insert into governance.response_approvals (organisation_id,proposal_id,proposal_version,proposal_digest,approver_id,decision,step_up_verified) values ($1,$2,$3,$4,$5,'approved',true)",
        [p.orgId, id.data, prop.version, prop.digest, p.userId]);
      await cl.query("update governance.response_proposals set status='queued', updated_at=now() where id=$1", [id.data]);
      await cl.query("insert into operations.job_outbox (organisation_id,job_type,payload) values ($1,'response.execute',$2::jsonb)", [p.orgId, JSON.stringify({ proposal_id: id.data, request_id: req.id })]);
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "response.approve", targetType: "response_proposal", targetId: id.data, result: "success", requestId: req.id });
      return { status: "queued" };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/responses/:id/reject`, config: { access: "response.approve" }, handler: async (req) =>
    scoped(c, req, "response.approve", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({ reason: z.string().min(2).max(500), version: z.number().int().positive() }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      const r = await cl.query("update governance.response_proposals set status='rejected', updated_at=now() where organisation_id=$1 and id=$2 and version=$3 and status='pending_approval' returning digest", [p.orgId, id.data, b.data.version]);
      if (!r.rowCount) throw new AppError(409, "invalid_state", "Proposal cannot be rejected in current state");
      await cl.query("insert into governance.response_approvals (organisation_id,proposal_id,proposal_version,proposal_digest,approver_id,decision,reason,step_up_verified) values ($1,$2,$3,$4,$5,'rejected',$6,false)", [p.orgId, id.data, b.data.version, r.rows[0].digest, p.userId, b.data.reason]);
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "response.reject", targetType: "response_proposal", targetId: id.data, result: "success", requestId: req.id });
      return { status: "rejected" };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/responses/:id/request-changes`, config: { access: "response.approve" }, handler: async (req) =>
    scoped(c, req, "response.approve", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({ reason: z.string().min(2).max(500), version: z.number().int().positive() }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
      const r = await cl.query("update governance.response_proposals set status='proposed', version=version+1, updated_at=now() where organisation_id=$1 and id=$2 and version=$3 returning version, digest", [p.orgId, id.data, b.data.version]);
      if (!r.rowCount) throw new AppError(409, "stale_proposal", "Stale version");
      await cl.query("insert into governance.response_approvals (organisation_id,proposal_id,proposal_version,proposal_digest,approver_id,decision,reason,step_up_verified) values ($1,$2,$3,$4,$5,'changes_requested',$6,false)", [p.orgId, id.data, b.data.version, r.rows[0].digest, p.userId, b.data.reason]);
      return { status: "proposed", version: r.rows[0].version };
    }) });
}
