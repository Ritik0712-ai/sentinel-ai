import type pg from "pg";
import { withTenant } from "../db.js";
import { evaluateIntegrationHealth } from "../ingest/service.js";

export async function maintainWorkspace(pool: pg.Pool, orgId: string) {
  return withTenant(pool, { orgId, exclusiveWorkspace: true }, async (cl) => {
    const active = await cl.query("select 1 from core.organisations where id=$1 and status='active'", [orgId]);
    if (!active.rowCount) return false;
    await cl.query("select set_config('app.retention_maintenance','1',true)");

    const expired = await cl.query<{ id: string }>(
      `select e.id from telemetry.security_events e
       join governance.retention_policies p on p.organisation_id=e.organisation_id
       where e.organisation_id=$1 and e.received_at < now() - make_interval(days => p.telemetry_days)
         and not exists (
           select 1 from operations.job_outbox j where j.organisation_id=$1 and j.job_type='event.process'
            and j.status in ('queued','processing') and j.payload->>'event_id'=e.id::text
         )
       order by e.received_at,e.id limit 500`, [orgId]);
    const ids = expired.rows.map((event) => event.id);
    if (ids.length) {
      await cl.query("delete from telemetry.event_processing_state where organisation_id=$1 and event_id=any($2::uuid[])", [orgId, ids]);
      await cl.query("delete from telemetry.security_events where organisation_id=$1 and id=any($2::uuid[])", [orgId, ids]);
    }

    await cl.query(
      `delete from telemetry.event_receipts where organisation_id=$1 and id in (
        select r.id from telemetry.event_receipts r where r.organisation_id=$1 and r.expires_at<=now()
          and r.status in ('processed','failed')
        order by r.expires_at,r.id limit 500 for update skip locked
      )`, [orgId]);
    await cl.query(
      `delete from operations.reports where organisation_id=$1 and id in (
        select r.id from operations.reports r where r.organisation_id=$1 and r.expires_at<=now()
        order by r.expires_at,r.id limit 100 for update skip locked
      )`, [orgId]);

    const stale = await cl.query<{ id: string }>(
      `select i.id from core.integrations i
       join core.applications a on a.organisation_id=i.organisation_id and a.id=i.application_id
       join core.integration_health h on h.organisation_id=i.organisation_id and h.integration_id=i.id
       where i.organisation_id=$1 and i.status='active' and a.status='active' and h.state<>'stale'
         and coalesce(greatest(h.last_heartbeat_at,h.last_receipt_at),i.created_at) < now() - interval '24 hours'
       order by i.id limit 30 for update of h skip locked`, [orgId]);
    for (const integration of stale.rows) await evaluateIntegrationHealth(cl, orgId, integration.id);
    return stale.rows.length > 0;
  });
}

export function startWorkspaceMaintenance(pool: pg.Pool, notify: () => void) {
  let stopping = false;
  let timer: NodeJS.Timeout;
  let running: Promise<void> | undefined;
  function schedule(delay: number) {
    timer = setTimeout(() => {
      running = run().finally(() => {
        if (!stopping) schedule(600_000);
      });
    }, delay);
    timer.unref();
  }
  async function run() {
    try {
      const { rows } = await pool.query<{ id: string }>("select id from core.maintenance_workspaces()");
      for (const row of rows) {
        if (stopping) break;
        try {
          if (await maintainWorkspace(pool, row.id)) notify();
        } catch {
          console.error("[maintenance] Workspace sweep failed");
        }
      }
    } catch {
      console.error("[maintenance] Could not list workspaces");
    }
  }
  schedule(5_000);
  return async () => {
    stopping = true;
    clearTimeout(timer);
    await running;
  };
}
