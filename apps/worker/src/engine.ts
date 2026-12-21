import type pg from "pg";

export interface EventRow {
  id: string;
  organisation_id: string;
  application_id: string;
  environment_id: string;
  event_type: string;
  outcome: string;
  actor_id: string | null;
  resource_id: string | null;
  occurred_at: string;
  attributes: Record<string, unknown>;
}

export interface ContextSnapshot {
  version: number;
  known_actors: string[];
  sensitive_resources: string[];
  approved_ips: string[];
}

export interface RuleConfig {
  id?: string;
  rule_id: string;
  version: number;
  enabled: boolean;
  severity: string;
  threshold: number;
  window_minutes: number;
}

const SEV_RANK: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };
const maxSev = (a: string, b: string) => ((SEV_RANK[a] ?? 0) >= (SEV_RANK[b] ?? 0) ? a : b);

async function loadRuleConfigs(c: pg.PoolClient, orgId: string, envId: string): Promise<RuleConfig[]> {
  const r = await c.query<RuleConfig>(
    `select rc.id, dr.id as rule_id, coalesce(rc.version, dr.version) as version,
            coalesce(rc.enabled, true) as enabled,
            coalesce(rc.severity, dr.default_severity) as severity,
            coalesce(rc.threshold, dr.default_threshold) as threshold,
            coalesce(rc.window_minutes, dr.window_minutes) as window_minutes
     from incidents.detection_rules dr
     left join incidents.rule_configurations rc
       on rc.rule_id = dr.id and rc.organisation_id = $1 and rc.environment_id = $2
     order by dr.id`,
    [orgId, envId]);
  return r.rows;
}

async function loadLatestContext(c: pg.PoolClient, orgId: string, appId: string, envId: string): Promise<ContextSnapshot | null> {
  const r = await c.query<ContextSnapshot>(
    `select version, known_actors, sensitive_resources, approved_ips
     from core.context_snapshots
     where organisation_id=$1 and application_id=$2 and environment_id=$3
     order by version desc limit 1`,
    [orgId, appId, envId]);
  return r.rows[0] ?? null;
}

async function countRecent(c: pg.PoolClient, ev: EventRow, types: string[], windowMin: number, extraWhere = ""): Promise<string[]> {
  const r = await c.query<{ id: string }>(
    `select id from telemetry.security_events
     where organisation_id=$1 and environment_id=$2 and event_type = any($3::text[])
       and ($4::text is null or actor_id = $4)
       and occurred_at >= ($5::timestamptz - ($6 || ' minutes')::interval)
       and occurred_at <= $5::timestamptz
       ${extraWhere}
     order by occurred_at desc limit 200`,
    [ev.organisation_id, ev.environment_id, types, ev.actor_id, ev.occurred_at, String(windowMin)]);
  return r.rows.map((x) => x.id);
}

/**
 * Pure/SQL deterministic evaluation for an incoming event.
 * Missing context => unknown (never fabricated as hostile unless rule explicitly matches).
 */
export async function evaluateEventRules(c: pg.PoolClient, eventId: string, orgId: string): Promise<void> {
  const er = await c.query<EventRow>(
    `select id, organisation_id, application_id, environment_id, event_type, outcome, actor_id, resource_id, occurred_at::text, attributes
     from telemetry.security_events where organisation_id=$1 and id=$2`, [orgId, eventId]);
  const ev = er.rows[0];
  if (!ev) return;

  const configs = await loadRuleConfigs(c, orgId, ev.environment_id);
  const ctx = await loadLatestContext(c, orgId, ev.application_id, ev.environment_id);
  const bucket = ev.occurred_at.slice(0, 13); // hourly window bucket for deterministic match_key

  for (const cfg of configs) {
    if (!cfg.enabled) continue;
    let matchedIds: string[] | null = null;
    let title = "";
    let matchKey = `${ev.environment_id}:${ev.actor_id ?? "anon"}:${bucket}`;

    switch (cfg.rule_id) {
      case "RULE-01":
        if (ev.event_type === "authentication.failure" && ev.actor_id) {
          const ids = await countRecent(c, ev, ["authentication.failure"], cfg.window_minutes);
          if (ids.length >= cfg.threshold) { matchedIds = ids; title = `Repeated auth failures for ${ev.actor_id}`; }
        }
        break;
      case "RULE-02":
        if (ev.event_type === "authentication.success" && ev.actor_id) {
          const fails = await countRecent(c, ev, ["authentication.failure"], cfg.window_minutes);
          if (fails.length >= cfg.threshold) { matchedIds = [ev.id, ...fails]; title = `Auth success after ${fails.length} failures for ${ev.actor_id}`; matchKey = `${ev.environment_id}:${ev.actor_id}:${ev.id}`; }
        }
        break;
      case "RULE-03":
        if (ev.event_type === "authentication.success" && ctx && ctx.approved_ips.length > 0) {
          const ip = typeof ev.attributes?.ip === "string" ? ev.attributes.ip : null;
          if (ip && !ctx.approved_ips.includes(ip)) {
            matchedIds = [ev.id]; title = `Auth from unapproved IP ${ip}`; matchKey = `${ev.environment_id}:${ev.actor_id ?? "anon"}:${ip}:${bucket}`;
          }
        }
        break;
      case "RULE-04":
        if (ev.event_type === "authorization.role_changed") {
          const role = String(ev.attributes?.new_role ?? ev.attributes?.role ?? "");
          if (/owner|admin|super/i.test(role) && (!ctx || !ev.actor_id || !ctx.known_actors.includes(ev.actor_id))) {
            matchedIds = [ev.id]; title = `Unexpected privileged role assignment (${role})`; matchKey = `${ev.environment_id}:${ev.id}`;
          }
        }
        break;
      case "RULE-05":
        if (ev.event_type === "authorization.permission_changed") {
          matchedIds = [ev.id]; title = "Sensitive permission changed"; matchKey = `${ev.environment_id}:${ev.id}`;
        }
        break;
      case "RULE-06":
        if ((ev.event_type === "authorization.denied" || ev.event_type === "api.access_denied") && ev.actor_id) {
          const ids = await countRecent(c, ev, ["authorization.denied", "api.access_denied"], cfg.window_minutes);
          if (ids.length >= cfg.threshold) { matchedIds = ids; title = `Repeated authorization denials for ${ev.actor_id}`; }
        }
        break;
      case "RULE-07":
        if (ev.actor_id) {
          const r = await c.query<{ id: string }>(
            `select id from telemetry.security_events where organisation_id=$1 and environment_id=$2 and actor_id=$3
             and occurred_at >= ($4::timestamptz - ($5 || ' minutes')::interval) and occurred_at <= $4::timestamptz limit 200`,
            [orgId, ev.environment_id, ev.actor_id, ev.occurred_at, String(cfg.window_minutes)]);
          if (r.rows.length >= cfg.threshold) { matchedIds = r.rows.map((x) => x.id); title = `Event burst for ${ev.actor_id}`; }
        }
        break;
      case "RULE-08":
        if (ev.event_type === "api.rate_limit_exceeded" && ev.actor_id) {
          const ids = await countRecent(c, ev, ["api.rate_limit_exceeded"], cfg.window_minutes);
          if (ids.length >= cfg.threshold) { matchedIds = ids; title = `Repeated rate-limit exceeded for ${ev.actor_id}`; }
        }
        break;
      case "RULE-09":
        if (ev.event_type === "resource.accessed" && ev.resource_id && ctx && ctx.sensitive_resources.includes(ev.resource_id)) {
          if (!ev.actor_id || !ctx.known_actors.includes(ev.actor_id)) {
            matchedIds = [ev.id]; title = `Sensitive resource access by unapproved actor on ${ev.resource_id}`; matchKey = `${ev.environment_id}:${ev.id}`;
          }
        }
        break;
      case "RULE-10":
        if (ev.event_type === "resource.bulk_export") {
          matchedIds = [ev.id]; title = `Bulk export detected${ev.actor_id ? ` by ${ev.actor_id}` : ""}`; matchKey = `${ev.environment_id}:${ev.id}`;
        }
        break;
      case "RULE-11":
        if (ev.event_type === "administration.configuration_changed" && (!ctx || !ev.actor_id || !ctx.known_actors.includes(ev.actor_id))) {
          matchedIds = [ev.id]; title = "Administrative change outside approved context"; matchKey = `${ev.environment_id}:${ev.id}`;
        }
        break;
      case "RULE-12":
        if (ev.event_type === "administration.policy_changed" && ev.attributes?.weakened === true) {
          matchedIds = [ev.id]; title = "Source-reported policy weakening"; matchKey = `${ev.environment_id}:${ev.id}`;
        }
        break;
      case "RULE-13":
        if (ev.actor_id && (ev.event_type === "authorization.permission_changed" || ev.event_type === "administration.policy_changed" || ev.event_type === "resource.bulk_export")) {
          const authSignals = await countRecent(c, ev, ["authentication.failure", "authentication.mfa_challenge"], cfg.window_minutes);
          if (authSignals.length > 0) {
            matchedIds = [ev.id, ...authSignals]; title = `Correlated auth anomaly + sensitive change for ${ev.actor_id}`;
          }
        }
        break;
      case "RULE-14":
        if (ev.actor_id && (ev.event_type === "authorization.denied" || ev.event_type === "resource.accessed")) {
          const priv = await countRecent(c, ev, ["authorization.role_changed"], cfg.window_minutes);
          if (priv.length > 0) {
            matchedIds = [ev.id, ...priv]; title = `Correlated role change + access/denial for ${ev.actor_id}`;
          }
        }
        break;
      case "RULE-16":
        if (ev.event_type === "api.abnormal_volume" || ev.event_type === "api.suspicious_pattern") {
          const ids = await countRecent(c, ev, ["api.abnormal_volume", "api.suspicious_pattern"], cfg.window_minutes);
          if (ids.length >= cfg.threshold) {
            matchedIds = ids; title = `API abuse / suspicious pattern (${ids.length} events) for ${ev.actor_id ?? "source"}`;
          }
        }
        break;
      case "RULE-17":
        if (ev.event_type === "api.restricted_endpoint_access") {
          const ids = await countRecent(c, ev, ["api.restricted_endpoint_access"], cfg.window_minutes);
          if (ids.length >= cfg.threshold) {
            matchedIds = ids; title = `Repeated restricted endpoint probing (${ids.length}) by ${ev.actor_id ?? "unknown"}`;
          }
        }
        break;
      case "RULE-18":
        if (ev.event_type === "api.error_spike") {
          const ids = await countRecent(c, ev, ["api.error_spike"], cfg.window_minutes);
          if (ids.length >= cfg.threshold) {
            matchedIds = ids; title = `Unexpected HTTP error spike (${ids.length} reports) on ${ev.resource_id ?? "API"}`;
          }
        }
        break;
      case "RULE-19":
        if (ev.event_type === "api.resource_consumption") {
          const ids = await countRecent(c, ev, ["api.resource_consumption"], cfg.window_minutes);
          if (ids.length >= cfg.threshold) {
            matchedIds = ids; title = `Abnormal API resource consumption by ${ev.actor_id ?? "unknown"}`;
          }
        }
        break;
      case "RULE-20":
        if (ev.event_type === "resource.downloaded" && ev.actor_id) {
          const ids = await countRecent(c, ev, ["resource.downloaded"], cfg.window_minutes);
          if (ids.length >= cfg.threshold) {
            matchedIds = ids; title = `Suspicious bulk file downloads (${ids.length} files) by ${ev.actor_id}`;
          }
        }
        break;
      case "RULE-21":
        if (ev.event_type === "resource.public_shared" || ev.event_type === "resource.sharing_changed") {
          const vis = String(ev.attributes?.new_visibility ?? ev.attributes?.visibility ?? "").toLowerCase();
          const cls = String(ev.attributes?.classification ?? "").toLowerCase();
          if (ev.event_type === "resource.public_shared" || vis === "public" || cls === "confidential" || cls === "restricted") {
            const ids = await countRecent(c, ev, ["resource.public_shared", "resource.sharing_changed"], cfg.window_minutes);
            if (ids.length >= cfg.threshold) {
              matchedIds = ids; title = `Unusual public sharing on ${ev.resource_id ?? "resource"} by ${ev.actor_id ?? "unknown"}`;
            }
          }
        }
        break;
      case "RULE-22":
        if (ev.event_type === "resource.deleted" && ev.actor_id) {
          const ids = await countRecent(c, ev, ["resource.deleted"], cfg.window_minutes);
          if (ids.length >= cfg.threshold) {
            matchedIds = ids; title = `Suspicious destructive deletions (${ids.length} items) by ${ev.actor_id}`;
          }
        }
        break;
    }

    if (!matchedIds) continue;

    const sup = cfg.id ? await c.query(
      `select 1 from incidents.rule_suppressions
       where organisation_id=$1 and rule_configuration_id=$2 and expires_at > now()
         and (actor_id is null or actor_id = $3) limit 1`,
      [orgId, cfg.id, ev.actor_id]) : { rowCount: 0 };
    const winSup = await c.query(
      `select 1 from incidents.suppression_windows
       where organisation_id=$1 and rule_id=$2 and expires_at > now()
         and (application_id is null or application_id=$3)
         and (actor_id is null or actor_id=$4) limit 1`,
      [orgId, cfg.rule_id, ev.application_id, ev.actor_id],
    );
    const suppressed = !!sup.rowCount || !!winSup.rowCount;

    const mRes = await c.query<{ id: string }>(
      `insert into incidents.detection_matches
       (organisation_id,application_id,environment_id,rule_id,rule_version,match_key,severity,actor_id,evidence_event_ids,context_version,suppressed)
       values ($1,$2,$3,$4,$5,$6,$7,$8,$9::uuid[],$10,$11)
       on conflict (organisation_id, rule_id, rule_version, match_key) do nothing
       returning id`,
      [orgId, ev.application_id, ev.environment_id, cfg.rule_id, cfg.version, matchKey, cfg.severity, ev.actor_id, matchedIds, ctx?.version ?? null, suppressed]);
    const matchId = mRes.rows[0]?.id;
    if (!matchId) continue; // already matched for this rule_version + match_key

    const corrKey = ev.actor_id ? `actor:${ev.actor_id}` : `env:${ev.environment_id}:${cfg.rule_id}`;
    const aRes = await c.query<{ id: string }>(
      `insert into incidents.alerts (organisation_id,application_id,environment_id,rule_id,match_id,correlation_key,title,severity,status,actor_id)
       values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) returning id`,
      [orgId, ev.application_id, ev.environment_id, cfg.rule_id, matchId, corrKey, title, cfg.severity, suppressed ? "suppressed" : "correlated", ev.actor_id]);

    if (!suppressed) {
      await correlateAlertToIncident(c, {
        orgId, appId: ev.application_id, envId: ev.environment_id,
        alertId: aRes.rows[0]!.id, corrKey, title, severity: cfg.severity, ruleId: cfg.rule_id,
      });
    }
  }

  // Lightweight per-application statistical UEBA baseline update (Welford rolling mean/stddev; never cross-app)
  if (ev.actor_id) {
    await updateBehaviourBaseline(c, ev, bucket);
  }
}

async function updateBehaviourBaseline(c: pg.PoolClient, ev: EventRow, bucket: string): Promise<void> {
  const actorId = ev.actor_id;
  if (!actorId) return;
  const cntRes = await c.query<{ n: number }>(
    `select count(*)::int as n from telemetry.security_events
     where organisation_id=$1 and application_id=$2 and environment_id=$3
       and actor_id=$4 and event_type=$5
       and occurred_at >= ($6::timestamptz - interval '60 minutes')
       and occurred_at <= $6::timestamptz`,
    [ev.organisation_id, ev.application_id, ev.environment_id, actorId, ev.event_type, ev.occurred_at],
  );
  const currentCount = cntRes.rows[0]?.n ?? 1;

  const curRes = await c.query<{
    id: string; sample_count: number; mean_hourly_rate: number; m2: number; last_bucket: string | null;
  }>(
    `select id, sample_count, mean_hourly_rate, m2, last_bucket
     from incidents.behaviour_baselines
     where organisation_id=$1 and application_id=$2 and environment_id=$3 and actor_id=$4 and event_type=$5`,
    [ev.organisation_id, ev.application_id, ev.environment_id, actorId, ev.event_type],
  );
  const prev = curRes.rows[0];

  if (!prev) {
    await c.query(
      `insert into incidents.behaviour_baselines
       (organisation_id,application_id,environment_id,actor_id,event_type,sample_count,mean_hourly_rate,m2,stddev_hourly_rate,last_hourly_count,last_z_score,is_anomalous,last_bucket,last_observed_at)
       values ($1,$2,$3,$4,$5,1,$6::double precision,0,0,$6::integer,0,false,$7,now())
       on conflict (organisation_id,application_id,environment_id,actor_id,event_type) do nothing`,
      [ev.organisation_id, ev.application_id, ev.environment_id, actorId, ev.event_type, currentCount, bucket],
    );
    return;
  }

  let sampleCount = prev.sample_count;
  let mean = prev.mean_hourly_rate;
  let m2 = prev.m2;
  if (prev.last_bucket !== bucket) {
    sampleCount += 1;
    const delta = currentCount - mean;
    mean += delta / sampleCount;
    m2 += delta * (currentCount - mean);
  }
  const variance = sampleCount > 1 ? m2 / (sampleCount - 1) : 0;
  const stddev = Math.sqrt(Math.max(0, variance));
  const zScore = stddev > 0.5 ? Number(((currentCount - mean) / stddev).toFixed(2)) : (sampleCount >= 5 && currentCount >= Math.max(5, mean * 3) ? 3.5 : 0);
  const isAnomalous = sampleCount >= 5 && currentCount >= 5 && zScore >= 3.0;

  await c.query(
    `update incidents.behaviour_baselines
     set sample_count=$2, mean_hourly_rate=$3, m2=$4, stddev_hourly_rate=$5,
         last_hourly_count=$6, last_z_score=$7, is_anomalous=$8, last_bucket=$9, last_observed_at=now()
     where id=$1`,
    [prev.id, sampleCount, Number(mean.toFixed(3)), Number(m2.toFixed(3)), Number(stddev.toFixed(3)), currentCount, zScore, isAnomalous, bucket],
  );
}

async function enqueueCriticalIncidentNotifications(
  c: pg.PoolClient,
  a: { orgId: string; envId: string; incId: string; title: string; severity: string; ruleId: string },
) {
  await c.query("select set_config('app.mail_dispatch','1',true)");
  const meta = (
    await c.query<{ org_name: string; env_name: string | null }>(
      `select o.name as org_name,
              (select e.name from core.environments e where e.organisation_id = o.id and e.id = $2) as env_name
       from core.organisations o where o.id = $1`,
      [a.orgId, a.envId],
    )
  ).rows[0];
  const orgName = meta?.org_name ?? "Workspace";
  const envName = meta?.env_name ?? undefined;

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
       and (m.role in ('owner','admin','security_manager') or (m.role = 'analyst' and exists (
         select 1 from core.application_grants g
         join core.environments e on e.organisation_id=g.organisation_id and e.application_id=g.application_id
         where g.organisation_id=m.organisation_id and g.membership_id=m.id and g.status='active' and e.id=$2
       )))`,
    [a.orgId, a.envId],
  );

  const subject = `[CRITICAL] Sentinel AI Incident: ${a.title}`.slice(0, 240);
  const payload = JSON.stringify({
    orgId: a.orgId,
    orgName,
    incidentId: a.incId,
    incidentTitle: a.title,
    severity: a.severity,
    ruleId: a.ruleId,
    environmentName: envName,
  });

  for (const r of recipients.rows) {
    if (r.in_app_enabled) {
      await c.query(
        `insert into operations.notifications (organisation_id, user_id, kind, title, dedupe_key)
         values ($1, $2, 'critical_incident', $3, $4)
         on conflict (dedupe_key) where dedupe_key is not null do nothing`,
        [a.orgId, r.user_id, `Critical incident: ${a.title}`.slice(0, 240), `crit_inc:${a.incId}:inapp:${r.user_id}`],
      );
    }
    if (r.email_verified && r.email_enabled) {
      await c.query(
        `insert into operations.email_deliveries
         (organisation_id, recipient_email, category, dedupe_key, subject, template_payload, provider, status)
         values ($1, $2, 'critical_incident', $3, $4, $5::jsonb, 'smtp', 'queued')
         on conflict (dedupe_key) where dedupe_key is not null do nothing`,
        [a.orgId, r.email, `crit_inc:${a.incId}:mail:${r.email}`, subject, payload],
      );
    }
  }
}

async function correlateAlertToIncident(c: pg.PoolClient, a: { orgId: string; appId: string; envId: string; alertId: string; corrKey: string; title: string; severity: string; ruleId: string }) {
  // Upsert or lock open incident for (org, env, correlation_key)
  const existing = await c.query<{ id: string; severity: string; title: string }>(
    `select id, severity, title from incidents.incidents
     where organisation_id=$1 and environment_id=$2 and correlation_key=$3
       and status not in ('resolved','false_positive','benign')
     for update`,
    [a.orgId, a.envId, a.corrKey]);

  let incId: string;
  let becameCritical = false;
  let incTitle = a.title;
  if (existing.rows[0]) {
    incId = existing.rows[0].id;
    incTitle = existing.rows[0].title;
    const nextSev = maxSev(existing.rows[0].severity, a.severity);
    // Multiple correlated alerts on the same incident raise confidence to high
    await c.query(
      "update incidents.incidents set severity=$2, confidence='high', version=version+1, updated_at=now() where id=$1",
      [incId, nextSev],
    );
    if (nextSev !== existing.rows[0].severity && nextSev === "critical") becameCritical = true;
  } else {
    const initConf = ["RULE-02", "RULE-13", "RULE-14"].includes(a.ruleId) ? "high" : (a.severity === "high" || a.severity === "critical" ? "medium" : "low");
    const ins = await c.query<{ id: string; xmax: string }>(
      `insert into incidents.incidents (organisation_id,application_id,environment_id,correlation_key,title,severity,confidence,indicator_kind,status)
       values ($1,$2,$3,$4,$5,$6,$7,'suspicious_indicator','detected')
       on conflict (organisation_id, environment_id, correlation_key)
       where correlation_key is not null and status not in ('resolved','false_positive','benign')
       do update set updated_at=now()
       returning id, xmax::text`,
      [a.orgId, a.appId, a.envId, a.corrKey, a.title, a.severity, initConf]);
    incId = ins.rows[0]!.id;
    if (ins.rows[0]!.xmax === "0" && a.severity === "critical") becameCritical = true;
    await c.query(
      "insert into incidents.incident_status_history (organisation_id,incident_id,actor_id,from_status,to_status,note) values ($1,$2,'system',null,'detected','Auto-correlated from detection alert')",
      [a.orgId, incId]);
  }
  await c.query(
    "insert into incidents.incident_alerts (organisation_id,incident_id,alert_id) values ($1,$2,$3) on conflict do nothing",
    [a.orgId, incId, a.alertId]);

  if (becameCritical) {
    await enqueueCriticalIncidentNotifications(c, {
      orgId: a.orgId,
      envId: a.envId,
      incId,
      title: incTitle,
      severity: "critical",
      ruleId: a.ruleId,
    });
  }
}
