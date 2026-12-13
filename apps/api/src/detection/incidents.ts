import type pg from "pg";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";

export async function upsertContext(c: pg.PoolClient, a: {
  orgId: string; userId: string; appId: string; envId: string;
  knownActors: string[]; sensitiveResources: string[]; approvedIps: string[]; expectedPolicies: Record<string, unknown>; requestId?: string;
}) {
  const env = await c.query("select 1 from core.environments where organisation_id=$1 and application_id=$2 and id=$3", [a.orgId, a.appId, a.envId]);
  if (!env.rowCount) throw notFound();
  const prev = await c.query<{ v: number }>("select coalesce(max(version),0) v from core.context_snapshots where organisation_id=$1 and application_id=$2 and environment_id=$3", [a.orgId, a.appId, a.envId]);
  const version = prev.rows[0]!.v + 1;
  const r = await c.query(
    `insert into core.context_snapshots (organisation_id,application_id,environment_id,version,known_actors,sensitive_resources,approved_ips,expected_policies,created_by)
     values ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7::jsonb,$8::jsonb,$9) returning id, version, effective_at`,
    [a.orgId, a.appId, a.envId, version, JSON.stringify(a.knownActors), JSON.stringify(a.sensitiveResources), JSON.stringify(a.approvedIps), JSON.stringify(a.expectedPolicies), a.userId]);
  await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: "context.update", targetType: "environment", targetId: a.envId, result: "success", requestId: a.requestId, metadata: { version } });
  return r.rows[0];
}

export async function listRules(c: pg.PoolClient, orgId: string, envId?: string) {
  if (!envId) return (await c.query("select id, version, name, description, category, owasp_api_ref, mitre_attack_ref, default_severity, default_threshold, window_minutes from incidents.detection_rules order by id")).rows;
  return (await c.query(
    `select dr.id as rule_id, dr.name, dr.description, dr.category, dr.owasp_api_ref, dr.mitre_attack_ref, rc.id as config_id,
            coalesce(rc.version, dr.version) as version, coalesce(rc.enabled, true) as enabled,
            coalesce(rc.severity, dr.default_severity) as severity,
            coalesce(rc.threshold, dr.default_threshold) as threshold,
            coalesce(rc.window_minutes, dr.window_minutes) as window_minutes
     from incidents.detection_rules dr
     left join incidents.rule_configurations rc on rc.rule_id=dr.id and rc.organisation_id=$1 and rc.environment_id=$2
     order by dr.id`, [orgId, envId])).rows;
}

export async function updateRuleConfig(c: pg.PoolClient, a: {
  orgId: string; userId: string; envId: string; ruleId: string;
  enabled?: boolean; severity?: string; threshold?: number; windowMinutes?: number; requestId?: string;
}) {
  const dr = await c.query("select * from incidents.detection_rules where id=$1", [a.ruleId]);
  if (!dr.rows[0]) throw notFound();
  const base = dr.rows[0];
  const r = await c.query(
    `insert into incidents.rule_configurations (organisation_id,environment_id,rule_id,enabled,severity,threshold,window_minutes,version)
     values ($1,$2,$3,$4,$5,$6,$7,1)
     on conflict (organisation_id, environment_id, rule_id) do update
       set enabled = coalesce($4, incidents.rule_configurations.enabled),
           severity = coalesce($5, incidents.rule_configurations.severity),
           threshold = coalesce($6, incidents.rule_configurations.threshold),
           window_minutes = coalesce($7, incidents.rule_configurations.window_minutes),
           version = incidents.rule_configurations.version + 1,
           updated_at = now()
     returning *`,
    [a.orgId, a.envId, a.ruleId, a.enabled ?? true, a.severity ?? base.default_severity, a.threshold ?? base.default_threshold, a.windowMinutes ?? base.window_minutes]);
  await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: "rule.configure", targetType: "rule_configuration", targetId: r.rows[0].id, result: "success", requestId: a.requestId, metadata: { rule_id: a.ruleId, version: r.rows[0].version } });
  return r.rows[0];
}

export async function createSuppression(c: pg.PoolClient, a: { orgId: string; userId: string; configId: string; actorId?: string; reason: string; expiresAt: string; requestId?: string }) {
  const cfg = await c.query("select 1 from incidents.rule_configurations where organisation_id=$1 and id=$2", [a.orgId, a.configId]);
  if (!cfg.rowCount) throw notFound();
  const r = await c.query(
    "insert into incidents.rule_suppressions (organisation_id,rule_configuration_id,actor_id,reason,expires_at,created_by) values ($1,$2,$3,$4,$5,$6) returning id, expires_at",
    [a.orgId, a.configId, a.actorId ?? null, a.reason, a.expiresAt, a.userId]);
  await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: "rule.suppress", targetType: "rule_configuration", targetId: a.configId, result: "success", requestId: a.requestId, metadata: { reason: a.reason } });
  return r.rows[0];
}

export async function listAlerts(c: pg.PoolClient, orgId: string) {
  return (await c.query("select id, application_id, environment_id, rule_id, title, severity, status, actor_id, created_at from incidents.alerts where organisation_id=$1 order by created_at desc limit 100", [orgId])).rows;
}

export async function listIncidents(c: pg.PoolClient, orgId: string, status?: string) {
  const q = status
    ? "select id, application_id, environment_id, title, severity, confidence, indicator_kind, status, assignee_id, version, created_at, updated_at from incidents.incidents where organisation_id=$1 and status=$2 order by updated_at desc limit 100"
    : "select id, application_id, environment_id, title, severity, confidence, indicator_kind, status, assignee_id, version, created_at, updated_at from incidents.incidents where organisation_id=$1 order by updated_at desc limit 100";
  return (await c.query(q, status ? [orgId, status] : [orgId])).rows;
}

export async function updateIncidentIndicator(c: pg.PoolClient, a: {
  orgId: string; userId: string; id: string; indicatorKind: "suspicious_indicator" | "confirmed_attack"; confidence?: "low" | "medium" | "high"; requestId?: string;
}) {
  const r = await c.query(
    `update incidents.incidents
     set indicator_kind = $3, confidence = coalesce($4, confidence), version = version + 1, updated_at = now()
     where organisation_id = $1 and id = $2
     returning id, indicator_kind, confidence, version`,
    [a.orgId, a.id, a.indicatorKind, a.confidence ?? null],
  );
  if (!r.rows[0]) throw notFound();
  await writeAudit(c, {
    orgId: a.orgId, actorId: a.userId, action: "incident.classify_indicator", targetType: "incident", targetId: a.id,
    result: "success", requestId: a.requestId, metadata: { indicator_kind: a.indicatorKind, confidence: r.rows[0].confidence },
  });
  return r.rows[0];
}

export async function listBehaviourBaselines(c: pg.PoolClient, orgId: string, anomalousOnly = false) {
  const where = anomalousOnly ? "b.organisation_id=$1 and b.is_anomalous=true" : "b.organisation_id=$1";
  return (await c.query(
    `select b.id, b.application_id, a.name as application_name, b.environment_id, b.actor_id, b.event_type,
            b.sample_count, b.mean_hourly_rate, b.stddev_hourly_rate, b.last_hourly_count, b.last_z_score,
            b.is_anomalous, b.last_observed_at
     from incidents.behaviour_baselines b
     join core.applications a on a.organisation_id=b.organisation_id and a.id=b.application_id
     where ${where}
     order by b.is_anomalous desc, abs(b.last_z_score) desc, b.last_observed_at desc
     limit 100`,
    [orgId],
  )).rows;
}

export async function getIncident(c: pg.PoolClient, orgId: string, id: string) {
  const inc = await c.query("select * from incidents.incidents where organisation_id=$1 and id=$2", [orgId, id]);
  if (!inc.rows[0]) throw notFound();
  const alerts = (await c.query(
    `select a.id, a.rule_id, a.title, a.severity, a.status, a.actor_id, a.created_at, dm.evidence_event_ids
     from incidents.incident_alerts ia
     join incidents.alerts a on a.organisation_id=ia.organisation_id and a.id=ia.alert_id
     join incidents.detection_matches dm on dm.organisation_id=a.organisation_id and dm.id=a.match_id
     where ia.organisation_id=$1 and ia.incident_id=$2`, [orgId, id])).rows;
  const history = (await c.query("select actor_id, from_status, to_status, note, created_at from incidents.incident_status_history where organisation_id=$1 and incident_id=$2 order by created_at", [orgId, id])).rows;
  const comments = (await c.query("select id, author_id, body, created_at from incidents.incident_comments where organisation_id=$1 and incident_id=$2 order by created_at", [orgId, id])).rows;
  return { incident: inc.rows[0], alerts, history, comments };
}

export async function createIncident(c: pg.PoolClient, a: { orgId: string; userId: string; appId: string; envId: string; title: string; severity: string; requestId?: string }) {
  const env = await c.query("select 1 from core.environments where organisation_id=$1 and application_id=$2 and id=$3", [a.orgId, a.appId, a.envId]);
  if (!env.rowCount) throw notFound();
  const r = await c.query(
    "insert into incidents.incidents (organisation_id,application_id,environment_id,title,severity,status) values ($1,$2,$3,$4,$5,'detected') returning *",
    [a.orgId, a.appId, a.envId, a.title, a.severity]);
  const inc = r.rows[0];
  await c.query("insert into incidents.incident_status_history (organisation_id,incident_id,actor_id,from_status,to_status,note) values ($1,$2,$3,null,'detected','Manual incident creation')", [a.orgId, inc.id, a.userId]);
  await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: "incident.create", targetType: "incident", targetId: inc.id, result: "success", requestId: a.requestId });
  return inc;
}

export async function transitionIncident(c: pg.PoolClient, a: {
  orgId: string; userId: string; id: string; version: number; toStatus: string;
  rationale?: string; classification?: string; requestId?: string;
}) {
  const cur = await c.query("select status, version from incidents.incidents where organisation_id=$1 and id=$2 for update", [a.orgId, a.id]);
  if (!cur.rows[0]) throw notFound();
  if (cur.rows[0].version !== a.version) throw new AppError(409, "version_conflict", "Stale version");
  if (["resolved", "false_positive", "benign"].includes(a.toStatus) && (!a.rationale || a.rationale.trim().length < 3)) {
    throw new AppError(400, "rationale_required", "Closure requires a rationale");
  }
  await c.query(
    `update incidents.incidents set status=$2, closure_rationale=coalesce($3, closure_rationale),
       classification=coalesce($4, classification), version=version+1, updated_at=now() where id=$1`,
    [a.id, a.toStatus, a.rationale ?? null, a.classification ?? null]);
  await c.query(
    "insert into incidents.incident_status_history (organisation_id,incident_id,actor_id,from_status,to_status,note) values ($1,$2,$3,$4,$5,$6)",
    [a.orgId, a.id, a.userId, cur.rows[0].status, a.toStatus, a.rationale ?? null]);
  await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: `incident.${a.toStatus}`, targetType: "incident", targetId: a.id, result: "success", requestId: a.requestId });
}

export async function assignIncident(c: pg.PoolClient, a: { orgId: string; userId: string; id: string; assigneeId: string; version: number; requestId?: string }) {
  const mem = await c.query("select 1 from core.memberships where organisation_id=$1 and user_id=$2 and status='active'", [a.orgId, a.assigneeId]);
  if (!mem.rowCount) throw new AppError(400, "invalid_assignee", "Assignee must be an active member of this organisation");
  const r = await c.query("update incidents.incidents set assignee_id=$3, status=case when status='detected' then 'triaged' else status end, version=version+1, updated_at=now() where organisation_id=$1 and id=$2 and version=$4 returning id", [a.orgId, a.id, a.assigneeId, a.version]);
  if (!r.rowCount) {
    const ex = await c.query("select 1 from incidents.incidents where organisation_id=$1 and id=$2", [a.orgId, a.id]);
    throw ex.rowCount ? new AppError(409, "version_conflict", "Stale version") : notFound();
  }
  await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: "incident.assign", targetType: "incident", targetId: a.id, result: "success", requestId: a.requestId, metadata: { assignee_id: a.assigneeId } });
}

export async function addComment(c: pg.PoolClient, a: { orgId: string; userId: string; id: string; body: string }) {
  const ex = await c.query("select 1 from incidents.incidents where organisation_id=$1 and id=$2", [a.orgId, a.id]);
  if (!ex.rowCount) throw notFound();
  const r = await c.query("insert into incidents.incident_comments (organisation_id,incident_id,author_id,body) values ($1,$2,$3,$4) returning id, created_at", [a.orgId, a.id, a.userId, a.body]);
  return r.rows[0];
}

export async function mergeIncidents(c: pg.PoolClient, a: { orgId: string; userId: string; targetId: string; sourceId: string; version: number; requestId?: string }) {
  if (a.targetId === a.sourceId) throw new AppError(400, "invalid_merge", "Cannot merge an incident into itself");
  const rows = (await c.query("select id, environment_id, status, version from incidents.incidents where organisation_id=$1 and id in ($2,$3) for update", [a.orgId, a.targetId, a.sourceId])).rows;
  const tgt = rows.find((x) => x.id === a.targetId);
  const src = rows.find((x) => x.id === a.sourceId);
  if (!tgt || !src) throw notFound();
  if (tgt.environment_id !== src.environment_id) throw new AppError(409, "environment_mismatch", "Cannot merge incidents across environments");
  if (tgt.version !== a.version) throw new AppError(409, "version_conflict", "Stale version");
  await c.query("insert into incidents.incident_alerts (organisation_id,incident_id,alert_id) select organisation_id, $2, alert_id from incidents.incident_alerts where organisation_id=$1 and incident_id=$3 on conflict do nothing", [a.orgId, a.targetId, a.sourceId]);
  await c.query("update incidents.incidents set status='resolved', closure_rationale='Merged into ' || $2, version=version+1, updated_at=now() where id=$1", [a.sourceId, a.targetId]);
  await c.query("update incidents.incidents set version=version+1, updated_at=now() where id=$1", [a.targetId]);
  await c.query("insert into incidents.incident_relationships (organisation_id,source_incident_id,target_incident_id,relation,created_by) values ($1,$2,$3,'merged_into',$4)", [a.orgId, a.sourceId, a.targetId, a.userId]);
  await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: "incident.merge", targetType: "incident", targetId: a.targetId, result: "success", requestId: a.requestId, metadata: { source_id: a.sourceId } });
}

export async function splitIncident(c: pg.PoolClient, a: { orgId: string; userId: string; sourceId: string; alertIds: string[]; title: string; requestId?: string }) {
  const src = await c.query("select application_id, environment_id, severity from incidents.incidents where organisation_id=$1 and id=$2 for update", [a.orgId, a.sourceId]);
  if (!src.rows[0]) throw notFound();
  const newInc = await c.query("insert into incidents.incidents (organisation_id,application_id,environment_id,title,severity,status) values ($1,$2,$3,$4,$5,'triaged') returning id", [a.orgId, src.rows[0].application_id, src.rows[0].environment_id, a.title, src.rows[0].severity]);
  const newId = newInc.rows[0].id as string;
  await c.query("update incidents.incident_alerts set incident_id=$3 where organisation_id=$1 and incident_id=$2 and alert_id = any($4::uuid[])", [a.orgId, a.sourceId, newId, a.alertIds]);
  await c.query("insert into incidents.incident_relationships (organisation_id,source_incident_id,target_incident_id,relation,created_by) values ($1,$2,$3,'split_from',$4)", [a.orgId, newId, a.sourceId, a.userId]);
  await writeAudit(c, { orgId: a.orgId, actorId: a.userId, action: "incident.split", targetType: "incident", targetId: newId, result: "success", requestId: a.requestId, metadata: { source_id: a.sourceId } });
  return { id: newId };
}

export async function requireVisibleIncident(c: pg.PoolClient, orgId: string, id: string): Promise<void> {
  const result = await c.query("select 1 from incidents.incidents where organisation_id=$1 and id=$2", [orgId, id]);
  if (!result.rowCount) throw notFound();
}
