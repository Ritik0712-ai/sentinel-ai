import type { FastifyInstance, FastifyRequest } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { withTenant } from "../db.js";
import type { Ctx } from "../org/routes.js";
import type { RequireUserFn } from "../operations/routes.js";

const uuid = z.string().uuid();

async function requireOperator(c: Ctx, req: FastifyRequest, requireUser: RequireUserFn) {
  const u = await requireUser(c, req);
  if (!u.twoFactorEnabled) throw new AppError(403, "mfa_required", "Platform operator requires TOTP");
  const isOp = await withTenant(c.pool, { userId: u.id }, async (cl) =>
    (await cl.query("select 1 from operations.platform_operators where user_id=$1", [u.id])).rowCount);
  if (!isOp) throw new AppError(403, "forbidden", "Platform operator capability required");
  return u;
}

export function registerPlatformRoutes(app: FastifyInstance, c: Ctx, requireUser: RequireUserFn) {
  const P = "/api/v1/platform";

  app.route({ method: "GET", url: `${P}/health`, config: { access: "platform.operator" }, handler: async (req) => {
    await requireOperator(c, req, requireUser);
    const outbox = await withTenant(c.pool, {}, async (cl) => {
      await cl.query("select set_config('app.worker_claim','1',true)");
      return (await cl.query("select status, count(*)::int n from operations.job_outbox group by status")).rows;
    });
    return { status: "ok", outbox };
  } });

  app.route({ method: "GET", url: `${P}/flags`, config: { access: "platform.operator" }, handler: async (req) => {
    await requireOperator(c, req, requireUser);
    const flags = await withTenant(c.pool, {}, async (cl) => (await cl.query("select id, enabled, description, updated_at from operations.feature_flags order by id")).rows);
    return { flags };
  } });

  app.route({ method: "POST", url: `${P}/flags/:id`, config: { access: "platform.operator" }, handler: async (req) => {
    const u = await requireOperator(c, req, requireUser);
    const id = z.string().min(2).max(64).safeParse((req.params as { id: string }).id);
    const b = z.object({ enabled: z.boolean() }).strict().safeParse(req.body);
    if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid input");
    const r = await withTenant(c.pool, { userId: u.id }, async (cl) =>
      (await cl.query("update operations.feature_flags set enabled=$2, updated_by=$3, updated_at=now() where id=$1 returning id, enabled, updated_at", [id.data, b.data.enabled, u.id])).rows[0]);
    if (!r) throw notFound();
    return r;
  } });

  app.route({ method: "GET", url: `${P}/jobs`, config: { access: "platform.operator" }, handler: async (req) => {
    await requireOperator(c, req, requireUser);
    const jobs = await withTenant(c.pool, {}, async (cl) => {
      await cl.query("select set_config('app.worker_claim','1',true)");
      return (await cl.query("select id, organisation_id, job_type, status, attempt, last_error, created_at from operations.job_outbox order by created_at desc limit 50")).rows;
    });
    return { jobs };
  } });

  app.route({ method: "POST", url: `${P}/jobs/:id/reconcile`, config: { access: "platform.operator" }, handler: async (req) => {
    await requireOperator(c, req, requireUser);
    const id = uuid.safeParse((req.params as { id: string }).id);
    if (!id.success) throw notFound();
    const r = await withTenant(c.pool, {}, async (cl) => {
      await cl.query("select set_config('app.worker_claim','1',true)");
      return (await cl.query("update operations.job_outbox set status='queued', available_at=now(), lease_until=null, updated_at=now() where id=$1 and status='dead_letter' returning id, status", [id.data])).rows[0];
    });
    if (!r) throw notFound();
    return r;
  } });
}
