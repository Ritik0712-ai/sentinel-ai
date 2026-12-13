import { createHash, randomBytes, randomUUID } from "node:crypto";
import type pg from "pg";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import { withTenant } from "../db.js";
import { canonicalDigest, redactAttributes, sanitizeActorId, type IngestEvent } from "./schema.js";

export type MonitoringMode = "TEST" | "STAGING" | "PRODUCTION";

export const keyDigest = (k: string) => createHash("sha256").update(k).digest("hex");

export async function createIntegration(
  c: pg.PoolClient,
  a: {
    orgId: string; userId: string; appId: string; envId: string; name: string; sourceType: string;
    monitoringMode?: MonitoringMode; dailyEventQuota?: number; lowRiskSampleRate?: number; retentionDays?: number;
    requestId?: string;
  },
) {
  const envCheck = await c.query("select 1 from core.environments where organisation_id=$1 and application_id=$2 and id=$3", [a.orgId, a.appId, a.envId]);
  if (!envCheck.rowCount) throw notFound();
  const r = await c.query(
    `insert into core.integrations
       (organisation_id,application_id,environment_id,name,source_type,monitoring_mode,daily_event_quota,low_risk_sample_rate,retention_days,created_by)
     values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
     returning id, name, source_type, status, monitoring_mode, daily_event_quota, low_risk_sample_rate, retention_days`,
    [
      a.orgId, a.appId, a.envId, a.name, a.sourceType,
      a.monitoringMode ?? "TEST", a.dailyEventQuota ?? 5000, a.lowRiskSampleRate ?? 1.0, a.retentionDays ?? 30,
      a.userId,
    ]);
  const int = r.rows[0];
  await c.query("insert into core.integration_health (integration_id,organisation_id) values ($1,$2)", [int.id, a.orgId]);
  await writeAudit(c, {
    orgId: a.orgId, actorId: a.userId, action: "integration.create", targetType: "integration", targetId: int.id,
    result: "success", requestId: a.requestId, metadata: { monitoring_mode: int.monitoring_mode, source_type: a.sourceType },
  });
  return int;
}

export async function updateIntegrationMonitoring(
  c: pg.PoolClient,
  a: {
    orgId: string; userId: string; integrationId: string;
    monitoringMode?: MonitoringMode; dailyEventQuota?: number; lowRiskSampleRate?: number; retentionDays?: number;
    requestId?: string;
  },
) {
  const r = await c.query(
    `update core.integrations
     set monitoring_mode = coalesce($3, monitoring_mode),
         daily_event_quota = coalesce($4, daily_event_quota),
         low_risk_sample_rate = coalesce($5, low_risk_sample_rate),
         retention_days = coalesce($6, retention_days),
         updated_at = now()
     where organisation_id = $1 and id = $2
     returning id, application_id, name, source_type, status, monitoring_mode, daily_event_quota, low_risk_sample_rate, retention_days`,
    [a.orgId, a.integrationId, a.monitoringMode ?? null, a.dailyEventQuota ?? null, a.lowRiskSampleRate ?? null, a.retentionDays ?? null],
  );
  if (!r.rows[0]) throw notFound();
  await writeAudit(c, {
    orgId: a.orgId, actorId: a.userId, action: "integration.monitoring_update", targetType: "integration", targetId: a.integrationId,
    result: "success", requestId: a.requestId,
    metadata: {
      monitoring_mode: r.rows[0].monitoring_mode,
      daily_event_quota: r.rows[0].daily_event_quota,
      low_risk_sample_rate: r.rows[0].low_risk_sample_rate,
      retention_days: r.rows[0].retention_days,
    },
  });
  return r.rows[0];
}

export async function listIntegrations(c: pg.PoolClient, orgId: string, appId?: string) {
  const q = appId
    ? `select i.id,i.application_id,i.environment_id,i.name,i.source_type,i.status,
              i.monitoring_mode,i.daily_event_quota,i.low_risk_sample_rate,i.retention_days,
              h.state as health_state,h.events_accepted,h.events_rejected,h.last_receipt_at,
              h.last_heartbeat_at,h.last_rejected_at,h.last_rejection_reason,h.last_event_type
       from core.integrations i left join core.integration_health h on h.integration_id=i.id
       where i.organisation_id=$1 and i.application_id=$2 order by i.created_at desc`
    : `select i.id,i.application_id,i.environment_id,i.name,i.source_type,i.status,
              i.monitoring_mode,i.daily_event_quota,i.low_risk_sample_rate,i.retention_days,
              h.state as health_state,h.events_accepted,h.events_rejected,h.last_receipt_at,
              h.last_heartbeat_at,h.last_rejected_at,h.last_rejection_reason,h.last_event_type
       from core.integrations i left join core.integration_health h on h.integration_id=i.id
       where i.organisation_id=$1 order by i.created_at desc`;
  return (await c.query(q, appId ? [orgId, appId] : [orgId])).rows;
}

export async function getIntegrationHealth(c: pg.PoolClient, orgId: string, id: string) {
  const r = await c.query(
    `select i.id,i.name,i.source_type,i.status,h.state,h.events_accepted,h.events_rejected,
            h.last_receipt_at,h.last_heartbeat_at,h.last_rejected_at,h.last_rejection_reason,h.last_event_type,h.updated_at
     from core.integrations i join core.integration_health h on h.integration_id=i.id
     where i.organisation_id=$1 and i.id=$2`, [orgId, id]);
  if (!r.rows[0]) throw notFound();
  return r.rows[0];
}

export async function recordIntegrationRejection(pool: pg.Pool, p: IngestPrincipal, count: number, reason: string): Promise<void> {
  try {
    await withTenant(pool, { orgId: p.orgId }, async (cl) => {
      await cl.query(
        `update core.integration_health
         set events_rejected = events_rejected + $2,
             last_rejected_at = now(),
             last_rejection_reason = $3,
             state = case when state = 'awaiting_events' then 'degraded' else state end,
             updated_at = now()
         where organisation_id = $1 and integration_id = $4`,
        [p.orgId, Math.max(1, count), reason.slice(0, 240), p.integrationId],
      );
    });
  } catch { /* non-fatal diagnostic counter */ }
}

export async function evaluateIntegrationHealth(c: pg.PoolClient, orgId: string, id: string, staleAfterMinutes = 1440) {
  await c.query("select set_config('app.mail_dispatch','1',true)");
  const cur = await c.query<{
    id: string;
    name: string;
    source_type: string;
    application_id: string;
    status: string;
    state: string;
    last_receipt_at: string | null;
    last_heartbeat_at: string | null;
    org_name: string;
    is_stale: boolean;
  }>(
    `select i.id, i.name, i.source_type, i.application_id, i.status, h.state, h.last_receipt_at, h.last_heartbeat_at, o.name as org_name,
            (coalesce(greatest(h.last_heartbeat_at, h.last_receipt_at),i.created_at) < now() - ($3 || ' minutes')::interval) as is_stale
     from core.integrations i
     join core.integration_health h on h.integration_id = i.id
     join core.organisations o on o.id = i.organisation_id
     where i.organisation_id = $1 and i.id = $2`,
    [orgId, id, String(staleAfterMinutes)],
  );
  const row = cur.rows[0];
  if (!row) throw notFound();

  let alerted = false;
  if (row.status === "active" && row.is_stale && row.state !== "stale") {
    await c.query("update core.integration_health set state='stale', updated_at=now() where organisation_id=$1 and integration_id=$2", [orgId, id]);
    row.state = "stale";
    const recipients = await c.query<{
      user_id: string;
      email: string;
      email_verified: boolean;
      email_enabled: boolean;
      in_app_enabled: boolean;
    }>(
      `select m.user_id, lower(u.email) as email, u."emailVerified" as email_verified,
              coalesce(np.email_enabled, true) as email_enabled, coalesce(np.in_app_enabled, true) as in_app_enabled
       from core.memberships m
       join identity."user" u on u.id = m.user_id
       left join operations.notification_preferences np on np.user_id = m.user_id
       where m.organisation_id = $1 and m.status = 'active'
         and (m.role in ('owner','admin','security_manager') or (m.role = 'developer' and exists (
           select 1 from core.application_grants g where g.organisation_id=m.organisation_id
             and g.membership_id=m.id and g.status='active' and g.application_id=$2
         )))`,
      [orgId, row.application_id],
    );
    const dayKey = new Date().toISOString().slice(0, 10);
    const detail = `No telemetry receipt or SDK heartbeat received for over ${staleAfterMinutes} minute(s).`;
    const subject = `[Integration Alert] ${row.name} is STALE (${row.org_name})`.slice(0, 240);
    const payload = JSON.stringify({
      orgId,
      orgName: row.org_name,
      integrationId: id,
      integrationName: row.name,
      sourceType: row.source_type,
      healthState: "stale",
      detail,
    });
    for (const r of recipients.rows) {
      if (r.in_app_enabled) {
        await c.query(
          `insert into operations.notifications (organisation_id, user_id, kind, title, dedupe_key)
           values ($1, $2, 'integration_health', $3, $4)
           on conflict (dedupe_key) where dedupe_key is not null do nothing`,
          [orgId, r.user_id, `Integration '${row.name}' is STALE`.slice(0, 240), `int_hlth:${id}:stale:${dayKey}:inapp:${r.user_id}`],
        );
      }
      if (r.email_verified && r.email_enabled) {
        await c.query(
          `insert into operations.email_deliveries
           (organisation_id, recipient_email, category, dedupe_key, subject, template_payload, provider, status)
           values ($1, $2, 'integration_health', $3, $4, $5::jsonb, 'smtp', 'queued')
           on conflict (dedupe_key) where dedupe_key is not null do nothing`,
          [orgId, r.email, `int_hlth:${id}:stale:${dayKey}:mail:${r.email}`, subject, payload],
        );
        alerted = true;
      }
    }
  }
  return { id: row.id, name: row.name, status: row.status, state: row.state, alerted };
}

export async function createCredential(c: pg.PoolClient, a: { orgId: string; userId: string; integrationId: string; expiresInDays?: number; requestId?: string }) {
  const int = await c.query("select id, status from core.integrations where organisation_id=$1 and id=$2", [a.orgId, a.integrationId]);
  if (!int.rows[0]) throw notFound();
  if (int.rows[0].status === "revoked") throw new AppError(409, "integration_revoked", "Integration is revoked");
  const raw = `snt_live_${randomBytes(24).toString("base64url")}`;
  const prefix = raw.slice(0, 16);
  const exp = a.expiresInDays ? new Date(Date.now() + a.expiresInDays * 86400_000) : null;
  const r = await c.query(
    "insert into core.integration_credentials (organisation_id,integration_id,key_prefix,key_digest,expires_at,created_by) values ($1,$2,$3,$4,$5,$6) returning id, key_prefix, expires_at, created_at",
    [a.orgId, a.integrationId, prefix, keyDigest(raw), exp, a.userId]);
  await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: "credential.create", targetType: "integration_credential", targetId: r.rows[0].id, result: "success", requestId: a.requestId });
  return { ...r.rows[0], token: raw };
}

export async function rotateCredential(c: pg.PoolClient, a: { orgId: string; userId: string; credentialId: string; requestId?: string }) {
  const cur = await c.query("select id, integration_id, status from core.integration_credentials where organisation_id=$1 and id=$2", [a.orgId, a.credentialId]);
  if (!cur.rows[0]) throw notFound();
  if (cur.rows[0].status !== "active") throw new AppError(409, "already_revoked", "Credential is already revoked");
  await c.query("update core.integration_credentials set status='revoked', revoked_at=now() where id=$1", [a.credentialId]);
  const next = await createCredential(c, { orgId: a.orgId, userId: a.userId, integrationId: cur.rows[0].integration_id, requestId: a.requestId });
  await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: "credential.rotate", targetType: "integration_credential", targetId: a.credentialId, result: "success", requestId: a.requestId, metadata: { new_id: next.id } });
  return next;
}

export async function revokeCredential(c: pg.PoolClient, a: { orgId: string; userId: string; credentialId: string; requestId?: string }) {
  const r = await c.query("update core.integration_credentials set status='revoked', revoked_at=now() where organisation_id=$1 and id=$2 and status='active' returning id", [a.orgId, a.credentialId]);
  if (!r.rowCount) throw notFound();
  await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: "credential.revoke", targetType: "integration_credential", targetId: a.credentialId, result: "success", requestId: a.requestId });
}

export interface IngestPrincipal {
  orgId: string; appId: string; envId: string; integrationId: string; credentialId: string;
  monitoringMode?: MonitoringMode; dailyEventQuota?: number; retentionDays?: number;
}

export async function authenticateIngestKey(pool: pg.Pool, bearer: string): Promise<IngestPrincipal | null> {
  const d = keyDigest(bearer);
  return withTenant(pool, {}, async (cl) => {
    await cl.query("select set_config('app.credential_digest',$1,true)", [d]);
    const cr = await cl.query(
      "select id, organisation_id, integration_id, status, expires_at, capabilities from core.integration_credentials where key_digest=$1", [d]);
    const row = cr.rows[0];
    if (!row || row.status !== "active") return null;
    if (row.expires_at && new Date(row.expires_at) <= new Date()) return null;
    if (!(row.capabilities as string[]).includes("ingest:events")) return null;
    await cl.query("select set_config('app.organisation_id',$1,true)", [row.organisation_id]);
    const ir = await cl.query(
      `select i.application_id, i.environment_id, i.status as int_status, a.status as app_status,
              i.monitoring_mode, i.daily_event_quota, i.retention_days
       from core.integrations i join core.applications a on a.organisation_id=i.organisation_id and a.id=i.application_id
       join core.organisations o on o.id=i.organisation_id
       where i.organisation_id=$1 and i.id=$2 and o.status='active'`, [row.organisation_id, row.integration_id]);
    const info = ir.rows[0];
    if (!info || info.int_status !== "active" || info.app_status !== "active") return null;
    return {
      orgId: row.organisation_id, appId: info.application_id, envId: info.environment_id,
      integrationId: row.integration_id, credentialId: row.id,
      monitoringMode: info.monitoring_mode, dailyEventQuota: info.daily_event_quota, retentionDays: info.retention_days,
    };
  });
}

export async function ingestEvents(pool: pg.Pool, p: IngestPrincipal, events: IngestEvent[], requestId: string) {
  const prepared = events.map((ev) => {
    const attrs = redactAttributes(ev.attributes);
    return { ev, attrs, digest: canonicalDigest(ev, attrs) };
  });

  // Check for intra-batch conflicting duplicates before touching DB
  const seen = new Map<string, string>();
  for (const item of prepared) {
    const prev = seen.get(item.ev.event_id);
    if (prev && prev !== item.digest) throw new AppError(409, "digest_conflict", `Conflicting payload for event_id ${item.ev.event_id}`);
    seen.set(item.ev.event_id, item.digest);
  }

  return withTenant(pool, { orgId: p.orgId }, async (cl) => {
    const active = await cl.query(
      `select 1 from core.organisations o join core.integrations i on i.organisation_id=o.id
       join core.applications a on a.organisation_id=o.id and a.id=i.application_id
       where o.id=$1 and i.id=$2 and o.status='active' and i.status='active' and a.status='active'`,
      [p.orgId, p.integrationId]);
    if (!active.rowCount) throw notFound();
    const ids = [...seen.keys()];
    const existing = await cl.query<{ id: string; external_event_id: string; payload_digest: string; event_id: string; status: string }>(
      "select id, external_event_id, payload_digest, event_id, status from telemetry.event_receipts where integration_id=$1 and external_event_id = any($2::text[])",
      [p.integrationId, ids]);
    const existingMap = new Map(existing.rows.map((r) => [r.external_event_id, r]));

    const toInsert: typeof prepared = [];
    const batchSeen = new Set<string>();
    const receipts: { id: string; event_id: string; status: string; duplicate: boolean }[] = [];

    for (const item of prepared) {
      const ex = existingMap.get(item.ev.event_id);
      if (ex) {
        if (ex.payload_digest !== item.digest) {
          throw new AppError(409, "digest_conflict", `Conflicting payload for event_id ${item.ev.event_id}`);
        }
        receipts.push({ id: ex.id, event_id: item.ev.event_id, status: ex.status, duplicate: true });
      } else if (!batchSeen.has(item.ev.event_id)) {
        batchSeen.add(item.ev.event_id);
        toInsert.push(item);
      }
    }

    if (toInsert.length > 0) {
      // Atomic workspace daily quota reservation
      const q = await cl.query(
        `insert into operations.usage_quotas (organisation_id, period_start, events_accepted)
         values ($1, (now() AT TIME ZONE 'UTC')::date, $2)
         on conflict (organisation_id, period_start) do update
           set events_accepted = operations.usage_quotas.events_accepted + $2
           where operations.usage_quotas.events_accepted + $2 <= operations.usage_quotas.daily_limit
         returning events_accepted, daily_limit`,
        [p.orgId, toInsert.length]);
      if (!q.rowCount) throw new AppError(429, "quota_exceeded", "Workspace daily event quota exceeded");

      // Atomic per-integration / per-application daily quota reservation
      const intQuotaLimit = p.dailyEventQuota ?? 5000;
      const iq = await cl.query(
        `insert into operations.integration_usage_daily (organisation_id, integration_id, period_start, events_accepted)
         values ($1, $2, (now() AT TIME ZONE 'UTC')::date, $3)
         on conflict (organisation_id, integration_id, period_start) do update
           set events_accepted = operations.integration_usage_daily.events_accepted + $3
           where operations.integration_usage_daily.events_accepted + $3 <= $4
         returning events_accepted`,
        [p.orgId, p.integrationId, toInsert.length, intQuotaLimit],
      );
      if (!iq.rowCount) throw new AppError(429, "integration_quota_exceeded", `Application integration daily quota (${intQuotaLimit}/day) exceeded`);

      let hasHeartbeat = false;
      const retentionDays = p.retentionDays ?? 30;
      const exp = new Date(Date.now() + retentionDays * 86400_000);
      for (const { ev, attrs, digest } of toInsert) {
        const internalEventId = randomUUID();
        const receiptId = randomUUID();
        if (ev.type === "integration.heartbeat") hasHeartbeat = true;
        const safeActorId = sanitizeActorId(ev.actor?.id, p.appId);
        await cl.query(
          `insert into telemetry.security_events
           (id,organisation_id,application_id,environment_id,integration_id,external_event_id,schema_version,occurred_at,event_type,outcome,source_severity,actor_id,actor_type,resource_type,resource_id,attributes)
           values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16::jsonb)`,
          [internalEventId, p.orgId, p.appId, p.envId, p.integrationId, ev.event_id, ev.schema_version,
           ev.occurred_at, ev.type, ev.outcome, ev.source_severity ?? null,
           safeActorId, ev.actor?.type ?? null, ev.resource?.type ?? null, ev.resource?.id ?? null, JSON.stringify(attrs)]);
        await cl.query(
          "insert into telemetry.event_receipts (id,organisation_id,integration_id,external_event_id,payload_digest,event_id,status,expires_at) values ($1,$2,$3,$4,$5,$6,'accepted',$7)",
          [receiptId, p.orgId, p.integrationId, ev.event_id, digest, internalEventId, exp]);
        await cl.query(
          "insert into telemetry.event_processing_state (organisation_id,event_id,state) values ($1,$2,'queued')",
          [p.orgId, internalEventId]);
        await cl.query(
          "insert into operations.job_outbox (organisation_id,job_type,payload) values ($1,'event.process',$2::jsonb)",
          [p.orgId, JSON.stringify({ event_id: internalEventId, receipt_id: receiptId, request_id: requestId })]);
        receipts.push({ id: receiptId, event_id: ev.event_id, status: "accepted", duplicate: false });
      }
      const lastEventType = toInsert[toInsert.length - 1]!.ev.type;
      await cl.query(
        `update core.integration_health set last_receipt_at=now(),
           last_heartbeat_at = case when $2 then now() else last_heartbeat_at end,
           last_event_type = $5,
           state='healthy', events_accepted = events_accepted + $3, updated_at=now()
         where organisation_id=$1 and integration_id=$4`,
        [p.orgId, hasHeartbeat, toInsert.length, p.integrationId, lastEventType]);
    }

    return {
      statusCode: toInsert.length > 0 ? 202 : 200,
      body: { request_id: requestId, accepted: toInsert.length, duplicates: receipts.filter((r) => r.duplicate).length, receipts },
    };
  });
}

export async function getReceipt(pool: pg.Pool, p: IngestPrincipal, receiptId: string) {
  return withTenant(pool, { orgId: p.orgId }, async (cl) => {
    const r = await cl.query(
      `select r.id, r.external_event_id, r.event_id, r.status, r.received_at, s.state as processing_state, s.attempt, s.last_error_code
       from telemetry.event_receipts r
       left join telemetry.event_processing_state s on s.event_id = r.event_id
       where r.organisation_id=$1 and r.integration_id=$2 and r.id=$3`, [p.orgId, p.integrationId, receiptId]);
    return r.rows[0] ?? null;
  });
}
