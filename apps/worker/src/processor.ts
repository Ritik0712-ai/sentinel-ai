import type pg from "pg";
import { runInvestigation } from "@sentinel/ai";
import { evaluateEventRules } from "./engine.js";

export interface OutboxJob {
  id: string;
  organisation_id: string;
  job_type: string;
  payload: { event_id?: string; receipt_id?: string; investigation_id?: string; request_id?: string };
  attempt: number;
  max_attempts: number;
  fencing_token: string;
}

export type JobHandler = (c: pg.PoolClient, job: OutboxJob) => Promise<void>;

export async function handleEventProcess(c: pg.PoolClient, job: OutboxJob): Promise<void> {
  const { event_id, receipt_id } = job.payload;
  if (!event_id || !receipt_id) return;
  await c.query(
    `update telemetry.event_processing_state
     set state='processed', attempt=$2, version=version+1, updated_at=now()
     where organisation_id=$1 and event_id=$3 and state <> 'processed'`,
    [job.organisation_id, job.attempt, event_id]);
  await c.query(
    `update telemetry.event_receipts
     set status='processed'
     where organisation_id=$1 and id=$2 and status <> 'processed'`,
    [job.organisation_id, receipt_id]);
  await evaluateEventRules(c, event_id, job.organisation_id);
}

export async function handleInvestigationRun(c: pg.PoolClient, job: OutboxJob): Promise<void> {
  if (!job.payload.investigation_id) return;
  await runInvestigation(c, job.organisation_id, job.payload.investigation_id);
}

export async function processNextJob(
  pool: pg.Pool,
  handlers: Record<string, JobHandler> = { "event.process": handleEventProcess, "investigation.run": handleInvestigationRun },
  leaseSeconds = 30,
): Promise<boolean> {
  const c = await pool.connect();
  let job: OutboxJob | undefined;
  try {
    await c.query("begin");
    await c.query("select set_config('app.worker_claim','1',true)");
    const r = await c.query<OutboxJob>(
      `with next_job as (
         select id from operations.job_outbox
         where job_type = any($2::text[])
           and ((status = 'queued' and available_at <= now())
             or (status = 'processing' and lease_until < now()))
         order by available_at, id
         limit 1
         for update skip locked
       )
       update operations.job_outbox o
       set status='processing',
           attempt = o.attempt + 1,
           fencing_token = o.fencing_token + 1,
           lease_until = now() + ($1 || ' seconds')::interval,
           updated_at = now()
       from next_job
       where o.id = next_job.id
       returning o.id, o.organisation_id, o.job_type, o.payload, o.attempt, o.max_attempts, o.fencing_token::text`,
      [String(leaseSeconds), Object.keys(handlers)]);
    job = r.rows[0];
    await c.query("commit");
  } catch (e) {
    await c.query("rollback").catch(() => {});
    throw e;
  } finally {
    c.release();
  }

  if (!job) return false;

  const handler = handlers[job.job_type];
  const exec = await pool.connect();
  try {
    await exec.query("begin");
    await exec.query("select set_config('app.organisation_id',$1,true)", [job.organisation_id]);
    if (!handler) throw new Error(`Unknown job_type: ${job.job_type}`);
    await handler(exec, job);
    const done = await exec.query(
      "update operations.job_outbox set status='completed', lease_until=null, updated_at=now() where id=$1 and fencing_token=$2",
      [job.id, job.fencing_token]);
    if (!done.rowCount) throw new Error("Fencing token lost");
    await exec.query("commit");
  } catch (e) {
    await exec.query("rollback").catch(() => {});
    const errMsg = e instanceof Error ? e.message.slice(0, 200) : "unknown_error";
    const fail = await pool.connect();
    try {
      await fail.query("begin");
      await fail.query("select set_config('app.organisation_id',$1,true)", [job.organisation_id]);
      const dead = job.attempt >= job.max_attempts;
      const backoffSec = Math.min(60, 2 ** job.attempt);
      await fail.query(
        `update operations.job_outbox
         set status = $3,
             last_error = $4,
             lease_until = null,
             available_at = case when $3 = 'queued' then now() + ($5 || ' seconds')::interval else available_at end,
             updated_at = now()
         where id=$1 and fencing_token=$2`,
        [job.id, job.fencing_token, dead ? "dead_letter" : "queued", errMsg, String(backoffSec)]);
      if (dead && job.payload?.event_id) {
        await fail.query(
          "update telemetry.event_processing_state set state='failed', last_error_code=$3, updated_at=now() where organisation_id=$1 and event_id=$2",
          [job.organisation_id, job.payload.event_id, errMsg]);
        await fail.query(
          "update telemetry.event_receipts set status='failed' where organisation_id=$1 and id=$2",
          [job.organisation_id, job.payload.receipt_id]);
      }
      await fail.query("commit");
    } finally {
      fail.release();
    }
  } finally {
    exec.release();
  }
  return true;
}
