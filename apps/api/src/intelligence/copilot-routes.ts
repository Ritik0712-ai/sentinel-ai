import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import type pg from "pg";
import {
  AiUnavailableError,
  buildCopilotChatTurns,
  filterAuthorisedCitations,
  postProcessCopilotAnswer,
  retrieveCopilotEvidence,
  ScopeDeniedError,
  selectProvider,
  type CitationKind,
  type CopilotScope,
  type RetrievalAccess,
} from "@sentinel/ai";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import { withTenant } from "../db.js";
import { can, type Principal } from "../permissions.js";
import { getSessionUser } from "../auth/plugin.js";
import * as orgSvc from "../org/service.js";
import * as sec from "../org/security.js";
import * as apps from "../org/apps.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const uuid = z.string().uuid();

const scopeSchema = z.object({
  scope_kind: z.enum(["organisation", "application", "environment", "incident"]).default("organisation"),
  application_id: uuid.nullable().optional(),
  environment_id: uuid.nullable().optional(),
  incident_id: uuid.nullable().optional(),
});

// Bounded per-user rate limit (30 req / 5 min) & host concurrency guard (max 2 concurrent local inferences)
const userRate = new Map<string, number[]>();
let activeGenerations = 0;
const MAX_CONCURRENT_GENERATIONS = 2;

function checkCopilotRateLimit(userId: string) {
  const now = Date.now();
  const windowStart = now - 5 * 60_000;
  const recent = (userRate.get(userId) ?? []).filter((t) => t > windowStart);
  if (recent.length >= 30) throw new AppError(429, "rate_limited", "Copilot rate limit exceeded; please wait a moment");
  recent.push(now);
  userRate.set(userId, recent);
}

async function resolveRetrievalAccess(cl: pg.PoolClient, p: Principal): Promise<RetrievalAccess> {
  let allowedAppIds: "all" | string[] = [];
  if (apps.ORG_WIDE.has(p.role)) {
    allowedAppIds = "all";
  } else if (apps.GRANT_SCOPED.has(p.role)) {
    const r = await cl.query<{ application_id: string }>(
      `select g.application_id from core.application_grants g
       join core.memberships m on m.id=g.membership_id
       where g.organisation_id=$1 and g.status='active' and m.user_id=$2 and m.status='active'`,
      [p.orgId, p.userId]);
    allowedAppIds = r.rows.map((x) => x.application_id);
  }
  return {
    orgId: p.orgId,
    userId: p.userId,
    allowedAppIds,
    canReadAudit: can(p, "audit.read").ok,
    canReadReports: can(p, "report.export").ok,
  };
}

async function assertScopePermitted(cl: pg.PoolClient, access: RetrievalAccess, scope: CopilotScope) {
  const okApp = (appId: string) => access.allowedAppIds === "all" || access.allowedAppIds.includes(appId);
  if (scope.kind === "application") {
    if (!scope.applicationId || !okApp(scope.applicationId)) throw notFound();
    const r = await cl.query("select 1 from core.applications where organisation_id=$1 and id=$2", [access.orgId, scope.applicationId]);
    if (!r.rowCount) throw notFound();
  } else if (scope.kind === "environment") {
    if (!scope.environmentId) throw notFound();
    const r = await cl.query<{ application_id: string }>("select application_id from core.environments where organisation_id=$1 and id=$2", [access.orgId, scope.environmentId]);
    if (!r.rows[0] || !okApp(r.rows[0].application_id)) throw notFound();
  } else if (scope.kind === "incident") {
    if (!scope.incidentId) throw notFound();
    const r = await cl.query<{ application_id: string }>("select application_id from incidents.incidents where organisation_id=$1 and id=$2", [access.orgId, scope.incidentId]);
    if (!r.rows[0] || !okApp(r.rows[0].application_id)) throw notFound();
  }
}

export function registerCopilotRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  // 1. Bootstrap: scopes, AI status, and workspace-contextual suggested questions
  app.route({ method: "GET", url: `${O}/:orgId/copilot/bootstrap`, config: { access: "investigation.read" }, handler: async (req) =>
    scoped(c, req, "investigation.read", async (cl, p) => {
      const access = await resolveRetrievalAccess(cl, p);
      const appList = await apps.listApps(cl, p);
      const appIds = appList.map((a: { id: string }) => a.id);
      const envs = appIds.length
        ? (await cl.query("select id, application_id, name, type from core.environments where organisation_id=$1 and application_id = any($2::uuid[]) order by name", [p.orgId, appIds])).rows
        : [];
      const incs = appIds.length
        ? (await cl.query("select id, application_id, title, severity, status from incidents.incidents where organisation_id=$1 and application_id = any($2::uuid[]) order by updated_at desc limit 15", [p.orgId, appIds])).rows
        : [];

      const topApp = appList[0]?.name;
      const topInc = incs[0]?.title;
      const provider = selectProvider();

      const suggestion_groups = [
        {
          category: "Security Overview",
          questions: [
            "Summarise my organisation's current security posture.",
            "Generate an evidence-backed security summary with open risks and coverage gaps.",
          ],
        },
        {
          category: "Threat Detection",
          questions: [
            "What security threats have been detected today?",
            "Which detection rules are generating the most alerts?",
            "What suspicious activity occurred in the past seven days?",
          ],
        },
        {
          category: "Incident Investigation",
          questions: [
            topInc ? `Explain the incident "${topInc}" and its correlated evidence.` : "Explain the most recent critical incident.",
            "What additional evidence is needed to confirm this incident?",
          ],
        },
        {
          category: "Identity Security",
          questions: [
            "Is there evidence of account takeover?",
            "Which user accounts appear compromised?",
          ],
        },
        {
          category: "Application Security",
          questions: [
            topApp ? `Assess security telemetry and context gaps for "${topApp}".` : "Which applications have the highest security risk?",
            "Are any integrations unhealthy or awaiting events?",
          ],
        },
        {
          category: "Response Recommendations",
          questions: [
            "What immediate containment actions should I consider?",
            "Are any response proposals awaiting approval or blocked by freeze?",
          ],
        },
        {
          category: "Reporting & Governance",
          questions: [
            "Summarise active security policies and recent response history.",
            ...(access.canReadAudit ? ["Review recent privileged administrative actions in the audit log."] : []),
          ],
        },
      ];

      return {
        ai: { provider: provider.name, model: provider.model },
        scopes: { applications: appList, environments: envs, incidents: incs },
        suggestion_groups,
      };
    }) });

  // 2. List persistent threads (paginated)
  app.route({ method: "GET", url: `${O}/:orgId/copilot/threads`, config: { access: "investigation.read" }, handler: async (req) =>
    scoped(c, req, "investigation.read", async (cl, p) => {
      const q = z.object({
        limit: z.coerce.number().int().min(1).max(50).default(25),
        before: z.string().datetime().optional(),
      }).safeParse(req.query ?? {});
      const lim = q.success ? q.data.limit : 25;
      const before = q.success ? q.data.before : undefined;
      const r = before
        ? await cl.query(
            `select id, title, scope_kind, application_id, environment_id, incident_id, created_at, updated_at
             from intelligence.copilot_threads
             where organisation_id=$1 and owner_user_id=$2 and updated_at < $3::timestamptz
             order by updated_at desc, id desc limit $4`,
            [p.orgId, p.userId, before, lim])
        : await cl.query(
            `select id, title, scope_kind, application_id, environment_id, incident_id, created_at, updated_at
             from intelligence.copilot_threads
             where organisation_id=$1 and owner_user_id=$2
             order by updated_at desc, id desc limit $3`,
            [p.orgId, p.userId, lim]);
      const nextCursor = r.rows.length === lim ? r.rows[r.rows.length - 1]!.updated_at : null;
      return { threads: r.rows, next_cursor: nextCursor };
    }) });

  // 3. Create thread
  app.route({ method: "POST", url: `${O}/:orgId/copilot/threads`, config: { access: "investigation.read" }, handler: async (req, reply) =>
    scoped(c, req, "investigation.read", async (cl, p) => {
      const b = scopeSchema.extend({
        title: z.string().min(1).max(200).default("New security conversation"),
      }).strict().safeParse(req.body ?? {});
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid input");
      const access = await resolveRetrievalAccess(cl, p);
      await assertScopePermitted(cl, access, {
        kind: b.data.scope_kind,
        applicationId: b.data.application_id,
        environmentId: b.data.environment_id,
        incidentId: b.data.incident_id,
      });
      const r = await cl.query(
        `insert into intelligence.copilot_threads (organisation_id,owner_user_id,title,scope_kind,application_id,environment_id,incident_id)
         values ($1,$2,$3,$4,$5,$6,$7)
         returning id, title, scope_kind, application_id, environment_id, incident_id, created_at, updated_at`,
        [p.orgId, p.userId, b.data.title, b.data.scope_kind, b.data.application_id ?? null, b.data.environment_id ?? null, b.data.incident_id ?? null]);
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "copilot.thread_create", targetType: "copilot_thread", targetId: r.rows[0].id, result: "success", requestId: req.id });
      return reply.code(201).send(r.rows[0]);
    }) });

  // 4. Reopen thread + paginated messages (revalidating scope & historical citations!)
  app.route({ method: "GET", url: `${O}/:orgId/copilot/threads/:threadId`, config: { access: "investigation.read" }, handler: async (req) =>
    scoped(c, req, "investigation.read", async (cl, p) => {
      const tid = uuid.safeParse((req.params as { threadId: string }).threadId);
      if (!tid.success) throw notFound();
      const tr = await cl.query(
        `select id, title, scope_kind, application_id, environment_id, incident_id, created_at, updated_at
         from intelligence.copilot_threads where organisation_id=$1 and owner_user_id=$2 and id=$3`,
        [p.orgId, p.userId, tid.data]);
      const thread = tr.rows[0];
      if (!thread) throw notFound();

      const access = await resolveRetrievalAccess(cl, p);
      // Revalidate scope access on reopen (if app grant revoked since creation, fail closed with 404)
      await assertScopePermitted(cl, access, {
        kind: thread.scope_kind,
        applicationId: thread.application_id,
        environmentId: thread.environment_id,
        incidentId: thread.incident_id,
      });

      const lim = Math.min(100, Math.max(1, Number((req.query as { limit?: string }).limit ?? 60) || 60));
      const mr = await cl.query(
        `select id, role, content, citations, follow_ups, recommended_actions, provider, model, latency_ms, created_at
         from intelligence.copilot_messages
         where organisation_id=$1 and thread_id=$2
         order by created_at asc, id asc limit $3`,
        [p.orgId, tid.data, lim]);

      const messages = mr.rows.map((m) => ({
        ...m,
        citations: filterAuthorisedCitations(m.citations, access),
      }));
      return { thread, messages };
    }) });

  // 5. Rename thread / update scope
  app.route({ method: "PATCH", url: `${O}/:orgId/copilot/threads/:threadId`, config: { access: "investigation.read" }, handler: async (req) =>
    scoped(c, req, "investigation.read", async (cl, p) => {
      const tid = uuid.safeParse((req.params as { threadId: string }).threadId);
      const b = z.object({
        title: z.string().min(1).max(200).optional(),
        scope_kind: z.enum(["organisation", "application", "environment", "incident"]).optional(),
        application_id: uuid.nullable().optional(),
        environment_id: uuid.nullable().optional(),
        incident_id: uuid.nullable().optional(),
      }).strict().safeParse(req.body);
      if (!tid.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");

      const existing = await cl.query("select * from intelligence.copilot_threads where organisation_id=$1 and owner_user_id=$2 and id=$3", [p.orgId, p.userId, tid.data]);
      if (!existing.rows[0]) throw notFound();
      const cur = existing.rows[0];

      const nextScope: CopilotScope = {
        kind: b.data.scope_kind ?? cur.scope_kind,
        applicationId: b.data.application_id !== undefined ? b.data.application_id : cur.application_id,
        environmentId: b.data.environment_id !== undefined ? b.data.environment_id : cur.environment_id,
        incidentId: b.data.incident_id !== undefined ? b.data.incident_id : cur.incident_id,
      };
      const access = await resolveRetrievalAccess(cl, p);
      await assertScopePermitted(cl, access, nextScope);

      const r = await cl.query(
        `update intelligence.copilot_threads
         set title=coalesce($4, title), scope_kind=$5, application_id=$6, environment_id=$7, incident_id=$8, updated_at=now()
         where organisation_id=$1 and owner_user_id=$2 and id=$3
         returning id, title, scope_kind, application_id, environment_id, incident_id, updated_at`,
        [p.orgId, p.userId, tid.data, b.data.title ?? null, nextScope.kind, nextScope.applicationId ?? null, nextScope.environmentId ?? null, nextScope.incidentId ?? null]);
      return r.rows[0];
    }) });

  // 6. Delete thread
  app.route({ method: "DELETE", url: `${O}/:orgId/copilot/threads/:threadId`, config: { access: "investigation.read" }, handler: async (req, reply) =>
    scoped(c, req, "investigation.read", async (cl, p) => {
      const tid = uuid.safeParse((req.params as { threadId: string }).threadId);
      if (!tid.success) throw notFound();
      const r = await cl.query("delete from intelligence.copilot_threads where organisation_id=$1 and owner_user_id=$2 and id=$3 returning id", [p.orgId, p.userId, tid.data]);
      if (!r.rowCount) throw notFound();
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "copilot.thread_delete", targetType: "copilot_thread", targetId: tid.data, result: "success", requestId: req.id });
      return reply.code(204).send();
    }) });

  // 7. Send message / Regenerate (JSON or real-time SSE stream, NO DB tx held during model inference!)
  app.route({ method: "POST", url: `${O}/:orgId/copilot/threads/:threadId/messages`, config: { access: "investigation.read" }, handler: async (req, reply) => {
    // Origin CSRF check
    if (req.headers.origin !== new URL(c.baseUrl).origin) throw new AppError(403, "csrf", "Origin not allowed");
    const user = await getSessionUser(c.auth, req);
    if (!user) throw new AppError(401, "unauthenticated", "Authentication required");

    const orgIdParsed = uuid.safeParse((req.params as { orgId?: string }).orgId);
    const tidParsed = uuid.safeParse((req.params as { threadId?: string }).threadId);
    if (!orgIdParsed.success || !tidParsed.success) throw notFound();
    const orgId = orgIdParsed.data;
    const threadId = tidParsed.data;

    const b = z.object({
      question: z.string().min(2).max(2000).optional(),
      stream: z.boolean().default(false),
      regenerate: z.boolean().default(false),
    }).strict().safeParse(req.body);
    if (!b.success || (!b.data.regenerate && !b.data.question)) {
      throw new AppError(400, "invalid_body", "Question is required unless regenerating");
    }

    checkCopilotRateLimit(user.id);
    if (activeGenerations >= MAX_CONCURRENT_GENERATIONS) {
      throw new AppError(429, "ai_busy", "Local AI model is busy processing other requests; please retry shortly");
    }

    const pol = c.policy ?? sec.DEFAULT_POLICY;
    const provider = selectProvider();

    // --- SHORT TRANSACTION 1: Auth, RBAC, Persist User Turn & Bounded Read-Only Retrieval ---
    const prep = await withTenant(c.pool, { userId: user.id, orgId }, async (cl) => {
      const m = await orgSvc.getMembership(cl, orgId, user.id);
      if (!m) return { kind: "not_found" as const };
      const ses = await sec.enforcePrivilegedSession(cl, { userId: user.id, sessionId: user.sessionId, sessionCreatedAt: user.sessionCreatedAt, role: m.role }, pol);
      if (ses !== "ok") {
        await sec.revokeSession(cl, user.id, user.sessionId);
        return { kind: "expired" as const };
      }
      const principal: Principal = { userId: user.id, orgId, role: m.role, mfaEnabled: user.twoFactorEnabled };
      const dec = can(principal, "investigation.read");
      if (!dec.ok) {
        await writeAudit(cl, { orgId, actorId: user.id, action: "investigation.read", targetType: "capability", result: "denied", requestId: req.id, metadata: { code: dec.code } });
        return { kind: "denied" as const, code: dec.code };
      }

      const tr = await cl.query("select * from intelligence.copilot_threads where organisation_id=$1 and owner_user_id=$2 and id=$3 for update", [orgId, user.id, threadId]);
      const thread = tr.rows[0];
      if (!thread) return { kind: "not_found" as const };

      const access = await resolveRetrievalAccess(cl, principal);
      const scope: CopilotScope = {
        kind: thread.scope_kind,
        applicationId: thread.application_id,
        environmentId: thread.environment_id,
        incidentId: thread.incident_id,
      };
      try {
        await assertScopePermitted(cl, access, scope);
      } catch {
        return { kind: "not_found" as const };
      }

      let effectiveQuestion = b.data.question?.trim() ?? "";
      let userMessageRow: Record<string, unknown> | null = null;

      if (b.data.regenerate) {
        // Delete trailing assistant turn if present, and read last user turn
        const lastTwo = (await cl.query<{ id: string; role: string; content: string }>(
          "select id, role, content from intelligence.copilot_messages where organisation_id=$1 and thread_id=$2 order by created_at desc, id desc limit 2",
          [orgId, threadId])).rows;
        if (lastTwo[0]?.role === "assistant") {
          await cl.query("delete from intelligence.copilot_messages where organisation_id=$1 and id=$2", [orgId, lastTwo[0].id]);
          effectiveQuestion = b.data.question?.trim() || lastTwo[1]?.content || "";
        } else if (lastTwo[0]?.role === "user") {
          effectiveQuestion = b.data.question?.trim() || lastTwo[0].content;
        }
        if (!effectiveQuestion) throw new AppError(400, "no_prior_question", "No user question to regenerate");
      } else {
        const ins = await cl.query(
          "insert into intelligence.copilot_messages (organisation_id,thread_id,role,content) values ($1,$2,'user',$3) returning id, role, content, created_at",
          [orgId, threadId, effectiveQuestion]);
        userMessageRow = ins.rows[0];
        // Auto-title untitled threads from first question
        if (thread.title === "New security conversation") {
          const autoTitle = effectiveQuestion.replace(/\s+/g, " ").slice(0, 72);
          await cl.query("update intelligence.copilot_threads set title=$2, updated_at=now() where id=$1", [threadId, autoTitle]);
        } else {
          await cl.query("update intelligence.copilot_threads set updated_at=now() where id=$1", [threadId]);
        }
      }

      const priorRows = (await cl.query<{ role: "user" | "assistant"; content: string }>(
        "select role, content from intelligence.copilot_messages where organisation_id=$1 and thread_id=$2 order by created_at desc, id desc limit 9",
        [orgId, threadId])).rows.reverse();
      // Exclude the current trailing user turn since buildCopilotChatTurns appends `effectiveQuestion`
      const historyWithoutCurrent = priorRows.length > 0 && priorRows[priorRows.length - 1]!.role === "user"
        ? priorRows.slice(0, -1)
        : priorRows;

      let evidence;
      try {
        evidence = await retrieveCopilotEvidence(cl, access, scope, effectiveQuestion, provider);
      } catch (e) {
        if (e instanceof ScopeDeniedError) return { kind: "not_found" as const };
        throw e;
      }

      return { kind: "ready" as const, principal, scope, effectiveQuestion, userMessageRow, historyWithoutCurrent, evidence };
    });

    if (prep.kind === "not_found") throw notFound();
    if (prep.kind === "expired") throw new AppError(401, "session_expired", "Privileged session expired; please sign in again");
    if (prep.kind === "denied") throw new AppError(403, prep.code, prep.code === "mfa_required" ? "Enrol TOTP before using this capability" : "Forbidden");

    // --- MODEL INFERENCE PHASE (Outside DB transaction!) ---
    const abortCtl = new AbortController();
    const onClose = () => { if (!reply.raw.writableEnded) abortCtl.abort(); };
    req.raw.on("close", onClose);

    const turns = buildCopilotChatTurns(prep.evidence, prep.historyWithoutCurrent, prep.effectiveQuestion);
    const t0 = Date.now();
    activeGenerations++;

    if (b.data.stream) {
      reply.raw.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache, no-transform",
        "connection": "keep-alive",
      });
      const sendEvent = (event: string, data: unknown) => {
        if (!reply.raw.writableEnded) reply.raw.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
      };
      if (prep.userMessageRow) sendEvent("user_message", prep.userMessageRow);

      try {
        const rawText = await provider.streamChat(turns, {
          signal: abortCtl.signal,
          onDelta: (delta) => sendEvent("delta", { delta }),
        });
        const latencyMs = Date.now() - t0;
        const processed = postProcessCopilotAnswer(rawText, prep.evidence, orgId);

        // --- SHORT TRANSACTION 2: Persist Assistant Turn & Audit ---
        const saved = await withTenant(c.pool, { userId: user.id, orgId }, async (cl) => {
          const m = await orgSvc.getMembership(cl, orgId, user.id);
          if (!m) return null;
          const ins = await cl.query(
            `insert into intelligence.copilot_messages
             (organisation_id,thread_id,role,content,citations,follow_ups,recommended_actions,provider,model,latency_ms)
             values ($1,$2,'assistant',$3,$4::jsonb,$5::jsonb,$6::jsonb,$7,$8,$9)
             returning id, role, content, citations, follow_ups, recommended_actions, provider, model, latency_ms, created_at`,
            [orgId, threadId, processed.content, JSON.stringify(processed.citations), JSON.stringify(processed.followUps),
             JSON.stringify(processed.recommendedActions), provider.name, provider.model, latencyMs]);
          await cl.query("update intelligence.copilot_threads set updated_at=now() where id=$1", [threadId]);
          await writeAudit(cl, {
            orgId, actorId: user.id, action: "copilot.message", targetType: "copilot_thread", targetId: threadId,
            result: "success", requestId: req.id,
            metadata: { scope_kind: prep.scope.kind, provider: provider.name, model: provider.model, citations: processed.citations.length, latency_ms: latencyMs },
          });
          return ins.rows[0];
        });
        if (saved) sendEvent("done", { assistant_message: saved });
      } catch (e) {
        if (abortCtl.signal.aborted) {
          sendEvent("cancelled", { message: "Generation stopped" });
        } else if (e instanceof AiUnavailableError) {
          sendEvent("error", { code: "ai_unavailable", message: "Local AI model (Ollama) is currently offline or unreachable." });
        } else {
          sendEvent("error", { code: "ai_failed", message: "Copilot could not complete this response." });
        }
      } finally {
        activeGenerations = Math.max(0, activeGenerations - 1);
        req.raw.off("close", onClose);
        if (!reply.raw.writableEnded) reply.raw.end();
      }
      return reply;
    }

    // Non-streaming JSON mode
    try {
      const rawText = await provider.streamChat(turns, { signal: abortCtl.signal });
      const latencyMs = Date.now() - t0;
      const processed = postProcessCopilotAnswer(rawText, prep.evidence, orgId);

      const saved = await withTenant(c.pool, { userId: user.id, orgId }, async (cl) => {
        const m = await orgSvc.getMembership(cl, orgId, user.id);
        if (!m) throw notFound();
        const ins = await cl.query(
          `insert into intelligence.copilot_messages
           (organisation_id,thread_id,role,content,citations,follow_ups,recommended_actions,provider,model,latency_ms)
           values ($1,$2,'assistant',$3,$4::jsonb,$5::jsonb,$6::jsonb,$7,$8,$9)
           returning id, role, content, citations, follow_ups, recommended_actions, provider, model, latency_ms, created_at`,
          [orgId, threadId, processed.content, JSON.stringify(processed.citations), JSON.stringify(processed.followUps),
           JSON.stringify(processed.recommendedActions), provider.name, provider.model, latencyMs]);
        await cl.query("update intelligence.copilot_threads set updated_at=now() where id=$1", [threadId]);
        await writeAudit(cl, {
          orgId, actorId: user.id, action: "copilot.message", targetType: "copilot_thread", targetId: threadId,
          result: "success", requestId: req.id,
          metadata: { scope_kind: prep.scope.kind, provider: provider.name, model: provider.model, citations: processed.citations.length, latency_ms: latencyMs },
        });
        return ins.rows[0];
      });
      return reply.code(201).send({ user_message: prep.userMessageRow, assistant_message: saved });
    } catch (e) {
      if (e instanceof AiUnavailableError) throw new AppError(503, "ai_unavailable", "Local AI model (Ollama) is currently offline or unreachable.");
      throw e;
    } finally {
      activeGenerations = Math.max(0, activeGenerations - 1);
      req.raw.off("close", onClose);
    }
  } });

  // 8. Live permission-checked Evidence Inspector endpoint for clickable citations
  app.route({ method: "GET", url: `${O}/:orgId/copilot/evidence/:kind/:id`, config: { access: "investigation.read" }, handler: async (req) =>
    scoped(c, req, "investigation.read", async (cl, p) => {
      const kindParse = z.enum(["incident", "alert", "event", "application", "integration", "knowledge", "policy", "response", "audit", "report"]).safeParse((req.params as { kind: string }).kind);
      const idParse = uuid.safeParse((req.params as { id: string }).id);
      if (!kindParse.success || !idParse.success) throw notFound();
      const kind: CitationKind = kindParse.data;
      const id = idParse.data;
      const access = await resolveRetrievalAccess(cl, p);
      const okApp = (appId: string) => access.allowedAppIds === "all" || access.allowedAppIds.includes(appId);

      switch (kind) {
        case "incident": {
          const r = (await cl.query("select id, application_id, environment_id, title, severity, status, assignee_id, created_at, updated_at from incidents.incidents where organisation_id=$1 and id=$2", [p.orgId, id])).rows[0];
          if (!r || !okApp(r.application_id)) throw notFound();
          return { kind, record: r, href: `/app/${p.orgId}/incidents/${r.id}` };
        }
        case "alert": {
          const r = (await cl.query("select id, application_id, rule_id, title, severity, status, actor_id, created_at from incidents.alerts where organisation_id=$1 and id=$2", [p.orgId, id])).rows[0];
          if (!r || !okApp(r.application_id)) throw notFound();
          return { kind, record: r, href: `/app/${p.orgId}/rules` };
        }
        case "event": {
          if (!can(p, "event.read").ok) throw notFound();
          const r = (await cl.query("select id, application_id, external_event_id, event_type, outcome, actor_id, resource_id, occurred_at, received_at, attributes from telemetry.security_events where organisation_id=$1 and id=$2", [p.orgId, id])).rows[0];
          if (!r || !okApp(r.application_id)) throw notFound();
          return { kind, record: r, href: `/app/${p.orgId}/events` };
        }
        case "application": {
          if (!okApp(id)) throw notFound();
          const r = (await cl.query("select id, name, criticality, status, created_at from core.applications where organisation_id=$1 and id=$2", [p.orgId, id])).rows[0];
          if (!r) throw notFound();
          return { kind, record: r, href: `/app/${p.orgId}` };
        }
        case "integration": {
          const r = (await cl.query("select i.id, i.application_id, i.name, i.source_type, i.status, h.state, h.events_accepted, h.last_receipt_at from core.integrations i left join core.integration_health h on h.integration_id=i.id where i.organisation_id=$1 and i.id=$2", [p.orgId, id])).rows[0];
          if (!r || !okApp(r.application_id)) throw notFound();
          return { kind, record: r, href: `/app/${p.orgId}` };
        }
        case "knowledge": {
          const r = (await cl.query(
            `select kc.id, kd.title, kd.source_type, kd.status, kc.content
             from intelligence.knowledge_chunks kc join intelligence.knowledge_documents kd on kd.id=kc.document_id
             where kc.id=$2 and kd.status='approved' and ((kd.scope_type='tenant' and kd.organisation_id=$1) or kd.scope_type='global_approved')`,
            [p.orgId, id])).rows[0];
          if (!r) throw notFound();
          return { kind, record: r, href: `/app/${p.orgId}/knowledge` };
        }
        case "policy": {
          const r = (await cl.query("select p.id, p.name, p.status, p.current_version, v.allowed_actions, v.approval_ttl_seconds from governance.security_policies p join governance.policy_versions v on v.policy_id=p.id and v.version=p.current_version where p.organisation_id=$1 and p.id=$2", [p.orgId, id])).rows[0];
          if (!r) throw notFound();
          return { kind, record: r, href: `/app/${p.orgId}/responses` };
        }
        case "response": {
          const r = (await cl.query("select rp.id, rp.incident_id, rp.action, rp.target_type, rp.target_id, rp.status, rp.proposer_kind, rp.created_at, inc.application_id from governance.response_proposals rp join incidents.incidents inc on inc.id=rp.incident_id where rp.organisation_id=$1 and rp.id=$2", [p.orgId, id])).rows[0];
          if (!r || !okApp(r.application_id)) throw notFound();
          return { kind, record: r, href: `/app/${p.orgId}/responses` };
        }
        case "audit": {
          if (!access.canReadAudit) throw notFound();
          const r = (await cl.query("select id, seq, actor_id, action, target_type, target_id, result, created_at, metadata from core.audit_records where organisation_id=$1 and id=$2", [p.orgId, id])).rows[0];
          if (!r) throw notFound();
          return { kind, record: r, href: `/app/${p.orgId}` };
        }
        case "report": {
          if (!access.canReadReports) throw notFound();
          const r = (await cl.query("select id, kind, status, created_at, expires_at from operations.reports where organisation_id=$1 and id=$2 and expires_at > now()", [p.orgId, id])).rows[0];
          if (!r) throw notFound();
          return { kind, record: r, href: `/app/${p.orgId}/reports` };
        }
      }
    }) });
}
