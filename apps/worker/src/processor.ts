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
    await exec.query("select pg_advisory_xact_lock_shared(hashtextextended($1,1642))", [job.organisation_id]);
    const stillClaimed = await exec.query("select 1 from operations.job_outbox where id=$1 and fencing_token=$2", [job.id, job.fencing_token]);
    if (!stillClaimed.rowCount) {
      await exec.query("rollback");
      return true;
    }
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
        const evInt = (
          await fail.query<{ integration_id: string }>(
            "select integration_id from telemetry.security_events where organisation_id=$1 and id=$2",
            [job.organisation_id, job.payload.event_id],
          )
        ).rows[0];
        if (evInt) {
          await transitionIntegrationHealthAndAlert(fail, {
            orgId: job.organisation_id,
            integrationId: evInt.integration_id,
            nextState: "degraded",
            detail: "An ingested telemetry event entered dead-letter processing state after bounded retries.",
          });
        }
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

export async function transitionIntegrationHealthAndAlert(
  c: pg.PoolClient,
  opts: { orgId: string; integrationId: string; nextState: "degraded" | "stale"; detail: string },
): Promise<boolean> {
  await c.query("select set_config('app.mail_dispatch','1',true)");
  const upd = await c.query(
    `update core.integration_health
     set state = $3, updated_at = now()
     where organisation_id = $1 and integration_id = $2 and state <> $3
     returning integration_id`,
    [opts.orgId, opts.integrationId, opts.nextState],
  );
  if (!upd.rowCount) return false;

  const info = (
    await c.query<{ org_name: string; int_name: string; source_type: string; application_id: string }>(
      `select o.name as org_name, i.name as int_name, i.source_type, i.application_id
       from core.integrations i
       join core.organisations o on o.id = i.organisation_id
       where i.organisation_id = $1 and i.id = $2 and i.status = 'active'`,
      [opts.orgId, opts.integrationId],
    )
  ).rows[0];
  if (!info) return false;

  const recipients = await c.query<{
    user_id: string;
    email: string;
    email_verified: boolean;
    email_enabled: boolean;
    in_app_enabled: boolean;
  }>(
    `select m.user_id,
            lower(u.email) as email,
            u."emailVerified" as email_verified,
            coalesce(np.email_enabled, true) as email_enabled,
            coalesce(np.in_app_enabled, true) as in_app_enabled
     from core.memberships m
     join identity."user" u on u.id = m.user_id
     left join operations.notification_preferences np on np.user_id = m.user_id
     where m.organisation_id = $1
       and m.status = 'active'
       and (m.role in ('owner','admin','security_manager') or (m.role = 'developer' and exists (
         select 1 from core.application_grants g where g.organisation_id=m.organisation_id
           and g.membership_id=m.id and g.status='active' and g.application_id=$2
       )))`,
    [opts.orgId, info.application_id],
  );

  const dayKey = new Date().toISOString().slice(0, 10);
  const stateUpper = opts.nextState.toUpperCase();
  const subject = `[Integration Alert] ${info.int_name} is ${stateUpper} (${info.org_name})`.slice(0, 240);
  const payload = JSON.stringify({
    orgId: opts.orgId,
    orgName: info.org_name,
    integrationId: opts.integrationId,
    integrationName: info.int_name,
    sourceType: info.source_type,
    healthState: opts.nextState,
    detail: opts.detail,
  });

  for (const r of recipients.rows) {
    if (r.in_app_enabled) {
      await c.query(
        `insert into operations.notifications (organisation_id, user_id, kind, title, dedupe_key)
         values ($1, $2, 'integration_health', $3, $4)
         on conflict (dedupe_key) where dedupe_key is not null do nothing`,
        [
          opts.orgId,
          r.user_id,
          `Integration '${info.int_name}' is ${stateUpper}`.slice(0, 240),
          `int_hlth:${opts.integrationId}:${opts.nextState}:${dayKey}:inapp:${r.user_id}`,
        ],
      );
    }
    if (r.email_verified && r.email_enabled) {
      await c.query(
        `insert into operations.email_deliveries
         (organisation_id, recipient_email, category, dedupe_key, subject, template_payload, provider, status)
         values ($1, $2, 'integration_health', $3, $4, $5::jsonb, 'smtp', 'queued')
         on conflict (dedupe_key) where dedupe_key is not null do nothing`,
        [
          opts.orgId,
          r.email,
          `int_hlth:${opts.integrationId}:${opts.nextState}:${dayKey}:mail:${r.email}`,
          subject,
          payload,
        ],
      );
    }
  }
  return true;
}
