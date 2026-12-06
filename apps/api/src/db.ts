import pg from "pg";

export interface TenantCtx { userId?: string; orgId?: string; inviteDigest?: string }

/** Runs fn in a transaction with parameterised, transaction-local RLS context. Missing values => policies deny. */
export async function withTenant<T>(pool: pg.Pool, ctx: TenantCtx, fn: (c: pg.PoolClient) => Promise<T>): Promise<T> {
  const c = await pool.connect();
  try {
    await c.query("begin");
    await c.query(
      "select set_config('app.user_id',$1,true), set_config('app.organisation_id',$2,true), set_config('app.invite_digest',$3,true)",
      [ctx.userId ?? "", ctx.orgId ?? "", ctx.inviteDigest ?? ""],
    );
    const r = await fn(c);
    await c.query("commit");
    return r;
  } catch (e) {
    await c.query("rollback").catch(() => {});
    throw e;
  } finally {
    c.release();
  }
}
