import pg from "pg";
import { loadEnv } from "@sentinel/config";
import { executeResponseJob, type DemoAdapter } from "./executor.js";

const env = loadEnv();
const dbUrl = env.RESPONSE_DATABASE_URL ?? (() => {
  if (!env.DATABASE_URL) throw new Error("RESPONSE_DATABASE_URL is required when DATABASE_URL is not set");
  const u = new URL(env.DATABASE_URL);
  u.username = "sentinel_response";
  u.password = "sentinel_response_dev_only";
  return u.toString();
})();

const demoUrl = (process.env.DEMO_APP_URL ?? "http://127.0.0.1:4010").replace(/\/+$/, "");
const demoSecret = process.env.DEMO_APP_SECRET ?? "demo-adapter-secret-dev-only";

const adapter: DemoAdapter = {
  async revokeSession(targetId, idempotencyKey) {
    const r = await fetch(`${demoUrl}/sentinel/sessions/${encodeURIComponent(targetId)}/revoke`, {
      method: "POST",
      headers: { "x-sentinel-adapter-secret": demoSecret, "idempotency-key": idempotencyKey },
      signal: AbortSignal.timeout(10_000),
    });
    if (!r.ok) throw new Error(`demo_${r.status}`);
    return (await r.json()) as { ref: string };
  },
  async verifySessionRevoked(targetId) {
    const r = await fetch(`${demoUrl}/sentinel/sessions/${encodeURIComponent(targetId)}`, {
      headers: { "x-sentinel-adapter-secret": demoSecret },
      signal: AbortSignal.timeout(10_000),
    });
    if (!r.ok) return false;
    const j = (await r.json()) as { active?: boolean };
    return j.active === false;
  },
};

const pool = new pg.Pool({ connectionString: dbUrl, max: 5 });
let stopping = false;
const stop = async () => { stopping = true; await pool.end(); process.exit(0); };
process.on("SIGTERM", stop); process.on("SIGINT", stop);

console.log("response-worker started");
while (!stopping) {
  try {
    const c = await pool.connect();
    let job: { id: string; organisation_id: string; payload: { proposal_id?: string } } | undefined;
    try {
      await c.query("begin");
      await c.query("select set_config('app.worker_claim','1',true)");
      const r = await c.query(
        `with next_job as (
           select id from operations.job_outbox
           where job_type='response.execute' and ((status='queued' and available_at <= now()) or (status='processing' and lease_until < now()))
           order by available_at, id limit 1 for update skip locked
         )
         update operations.job_outbox o set status='processing', attempt=o.attempt+1, lease_until=now()+interval '30 seconds', updated_at=now()
         from next_job where o.id=next_job.id
         returning o.id, o.organisation_id, o.payload`,
      );
      job = r.rows[0];
      await c.query("commit");
    } catch (e) {
      await c.query("rollback").catch(() => {});
      throw e;
    } finally {
      c.release();
    }

    if (job?.payload?.proposal_id) {
      await executeResponseJob(pool, job.organisation_id, job.payload.proposal_id, adapter);
      const c2 = await pool.connect();
      try {
        await c2.query("begin");
        await c2.query("select set_config('app.worker_claim','1',true)");
        await c2.query("update operations.job_outbox set status='completed', lease_until=null, updated_at=now() where id=$1", [job.id]);
        await c2.query("commit");
      } finally {
        c2.release();
      }
    } else {
      await new Promise((r) => setTimeout(r, 750));
    }
  } catch (e) {
    console.error("response-worker error", e);
    await new Promise((r) => setTimeout(r, 1500));
  }
}
