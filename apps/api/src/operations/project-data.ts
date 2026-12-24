import type pg from "pg";
import { AppError, notFound } from "../errors.js";

const project = "r.application_id = $2";
const environments = "SELECT id FROM core.environments WHERE organisation_id = $1 AND application_id = $2";
const integrations = "SELECT id FROM core.integrations WHERE organisation_id = $1 AND application_id = $2";
const incidents = "SELECT id FROM incidents.incidents WHERE organisation_id = $1 AND application_id = $2";
const events = "SELECT id FROM telemetry.security_events WHERE organisation_id = $1 AND application_id = $2";
const alerts = "SELECT id FROM incidents.alerts WHERE organisation_id = $1 AND application_id = $2";
const investigations = `SELECT id FROM intelligence.investigations WHERE organisation_id = $1 AND incident_id IN (${incidents})`;
const proposals = `SELECT id FROM governance.response_proposals WHERE organisation_id = $1 AND incident_id IN (${incidents})`;
const ruleConfigs = `SELECT id FROM incidents.rule_configurations WHERE organisation_id = $1 AND environment_id IN (${environments})`;
const threads = `SELECT id FROM intelligence.copilot_threads WHERE organisation_id = $1 AND
  (application_id = $2 OR environment_id IN (${environments}) OR incident_id IN (${incidents}))`;

type Dataset = {
  table: string;
  project?: string;
  redact?: string[];
  export?: boolean;
};

// Deletion order follows foreign keys. Predicates and identifiers are code constants.
const datasets: Dataset[] = [
  { table: "operations.job_outbox", project: `(r.payload->>'event_id' IN (SELECT id::text FROM (${events}) x)
    OR r.payload->>'investigation_id' IN (SELECT id::text FROM (${investigations}) x)
    OR r.payload->>'proposal_id' IN (SELECT id::text FROM (${proposals}) x))`, redact: ["fencing_token", "last_error"] },
  { table: "operations.email_deliveries", project: `(r.template_payload->>'incidentId' IN (SELECT id::text FROM (${incidents}) x)
    OR r.template_payload->>'integrationId' IN (SELECT id::text FROM (${integrations}) x)
    OR r.template_payload->>'proposalId' IN (SELECT id::text FROM (${proposals}) x))`, export: false },
  { table: "operations.notifications", project: `(
    (split_part(r.dedupe_key, ':', 1) IN ('crit_inc','resp_approval') AND
      split_part(r.dedupe_key, ':', 2) IN (SELECT id::text FROM (${incidents} UNION ${proposals}) x))
    OR (split_part(r.dedupe_key, ':', 1) IN ('int_hlth') AND
      split_part(r.dedupe_key, ':', 2) IN (SELECT id::text FROM (${integrations}) x)))`, export: false },
  { table: "operations.domain_changes", project: `(r.resource_id = $2::uuid::text OR r.resource_id IN (
    SELECT id::text FROM (${incidents} UNION ${alerts} UNION ${integrations} UNION ${events}) x))` },
  { table: "operations.reports", project: `(r.incident_id IN (${incidents}) OR (r.kind = 'org_data_export' AND
    (r.payload->'project' IS NULL OR r.payload->'project'->>'id' = $2::uuid::text)))`, redact: ["payload"] },
  { table: "intelligence.copilot_messages", project: `(r.thread_id IN (${threads}) OR r.access_scope->'source_app_ids' ? ($2::uuid::text))`, export: false },
  { table: "intelligence.copilot_threads", project: `r.id IN (${threads})`, export: false },
  { table: "governance.response_approvals", project: `r.proposal_id IN (${proposals})` },
  { table: "governance.response_executions", project: `r.proposal_id IN (${proposals})`, redact: ["execution_key"] },
  { table: "governance.response_proposals", project: `r.incident_id IN (${incidents})` },
  { table: "intelligence.investigation_tool_calls", project: `r.investigation_id IN (${investigations})` },
  { table: "intelligence.investigation_reports", project: `r.incident_id IN (${incidents})` },
  { table: "intelligence.investigations", project: `r.incident_id IN (${incidents})` },
  { table: "incidents.incident_relationships", project: `(r.source_incident_id IN (${incidents}) OR r.target_incident_id IN (${incidents}))` },
  { table: "incidents.incident_alerts", project: `(r.incident_id IN (${incidents}) OR r.alert_id IN (${alerts}))` },
  { table: "incidents.incident_comments", project: `r.incident_id IN (${incidents})` },
  { table: "incidents.incident_status_history", project: `r.incident_id IN (${incidents})` },
  { table: "incidents.incidents", project },
  { table: "incidents.alerts", project },
  { table: "incidents.detection_matches", project },
  { table: "incidents.rule_suppressions", project: `r.rule_configuration_id IN (${ruleConfigs})` },
  { table: "incidents.rule_configurations", project: `r.environment_id IN (${environments})` },
  { table: "incidents.behaviour_baselines", project },
  { table: "incidents.suppression_windows", project },
  { table: "incidents.custom_rules", project },
  { table: "telemetry.event_processing_state", project: `r.event_id IN (${events})` },
  { table: "telemetry.security_events", project },
  { table: "telemetry.event_receipts", project: `r.integration_id IN (${integrations})`, redact: ["payload_digest"] },
  { table: "operations.integration_usage_daily", project: `r.integration_id IN (${integrations})`, export: false },
  { table: "core.integration_credentials", project: `r.integration_id IN (${integrations})`, redact: ["key_digest"] },
  { table: "core.integration_health", project: `r.integration_id IN (${integrations})` },
  { table: "core.integrations", project },
  { table: "core.context_snapshots", project },
  // Supply chain, web security & DLP (project-scoped, before core.applications)
  { table: "security.remediation_pr_proposals", project: `r.repository_id IN (SELECT id FROM security.repositories WHERE organisation_id=$1 AND application_id=$2)` },
  { table: "security.repository_scans", project: `r.repository_id IN (SELECT id FROM security.repositories WHERE organisation_id=$1 AND application_id=$2)` },
  { table: "security.vulnerability_findings", project },
  { table: "security.sbom_components", project: `r.repository_id IN (SELECT id FROM security.repositories WHERE organisation_id=$1 AND application_id=$2)` },
  { table: "security.repositories", project },
  { table: "security.web_findings", project: `r.web_asset_id IN (SELECT id FROM security.web_assets WHERE organisation_id=$1 AND application_id=$2)` },
  { table: "security.web_audits", project: `r.web_asset_id IN (SELECT id FROM security.web_assets WHERE organisation_id=$1 AND application_id=$2)` },
  { table: "security.web_assets", project },
  { table: "security.dlp_classifications", project },
  { table: "security.dlp_policies", project },
  { table: "core.environments", project },
  { table: "core.application_grants", project },
  { table: "core.applications", project: "r.id = $2" },
  // Workspace-scoped 3.0-4.3 modules (endpoint, cloud, container, defensive, posture, ops)
  { table: "endpoint.doctor_check_results", export: false },
  { table: "endpoint.doctor_runs", export: false },
  { table: "endpoint.response_proposals", export: false },
  { table: "endpoint.os_findings", export: false },
  { table: "endpoint.software_inventory", export: false },
  { table: "endpoint.fim_baselines", export: false },
  { table: "endpoint.port_baselines", export: false },
  { table: "endpoint.events", export: false },
  { table: "endpoint.device_access_grants", export: false },
  { table: "endpoint.device_group_members", export: false },
  { table: "endpoint.device_groups", export: false },
  { table: "endpoint.device_credentials", export: false },
  { table: "endpoint.devices", export: false },
  { table: "endpoint.defensive_events", export: false },
  { table: "endpoint.scanner_health", export: false },
  { table: "incidents.cross_source_correlations", export: false },
  { table: "security.cloud_findings", export: false },
  { table: "security.cloud_assessments", export: false },
  { table: "security.cloud_accounts", export: false },
  { table: "security.container_findings", export: false },
  { table: "security.container_scans", export: false },
  { table: "security.posture_snapshots", export: false },
  { table: "operations.webhook_channels", export: false },
  { table: "intelligence.knowledge_documents" },
  { table: "governance.automation_freezes" },
  { table: "governance.policy_versions" },
  { table: "governance.security_policies" },
  { table: "governance.retention_policies" },
  { table: "operations.usage_quotas" },
  { table: "core.invitations", redact: ["token_digest"] },
  { table: "core.memberships" },
];

type NamedResource = { id: string; name: string };

export async function dataTarget(cl: pg.PoolClient, orgId: string, projectId?: string, lock = false) {
  const organisation = (await cl.query<NamedResource>(
    `select id,name from core.organisations where id=$1${lock ? " for update" : ""}`, [orgId])).rows[0];
  if (!organisation) throw notFound();
  if (!projectId) return { organisation };
  const application = (await cl.query<NamedResource>(
    `select id,name from core.applications where organisation_id=$1 and id=$2${lock ? " for update" : ""}`,
    [orgId, projectId])).rows[0];
  if (!application) throw notFound();
  return { organisation, project: application };
}

export async function exportData(cl: pg.PoolClient, orgId: string, projectId?: string) {
  const target = await dataTarget(cl, orgId, projectId);
  const sections = datasets.filter((d) => d.export !== false && (!projectId || d.project));
  const queries = sections.map((d) => {
    const rows = d.redact ? `to_jsonb(r) - ARRAY[${d.redact.map((column) => `'${column}'`).join(",")}]` : "to_jsonb(r)";
    const filter = projectId ? ` AND (${d.project})` : "";
    return `SELECT '${d.table}' AS name, coalesce(jsonb_agg(${rows}), '[]'::jsonb) AS records
       FROM ${d.table} r WHERE r.organisation_id = $1${filter}`;
  });
  if (!projectId) queries.push(`SELECT 'core.audit_records', coalesce(jsonb_agg(to_jsonb(r) ORDER BY r.seq),'[]'::jsonb)
    FROM core.audit_records r WHERE r.organisation_id=$1`);
  // One statement keeps the export coherent across tables. Refuse an oversized complete archive rather than truncating.
  const { rows } = await cl.query<{ payload: Record<string, unknown> | null }>(
    `select case when pg_column_size(payload) <= 16777216 then payload end as payload
     from (select jsonb_object_agg(name,records) as payload from (${queries.join(" UNION ALL ")}) sections) archive`,
    projectId ? [orgId, projectId] : [orgId],
  );
  if (!rows[0]?.payload) throw new AppError(413, "export_too_large", "The export exceeds 16 MiB. Export individual projects or contact your workspace operator.");
  return { version: 1, exported_at: new Date().toISOString(), ...target, records: rows[0].payload };
}

export async function eraseData(cl: pg.PoolClient, orgId: string, projectId?: string) {
  await cl.query("select set_config('app.workspace_deletion','1',true)");
  for (const dataset of datasets) {
    if (dataset.table === "core.memberships" || (projectId && !dataset.project)) continue;
    const filter = projectId ? ` and (${dataset.project})` : "";
    await cl.query(`delete from ${dataset.table} r where r.organisation_id=$1${filter}`,
      projectId ? [orgId, projectId] : [orgId]);
  }
  if (!projectId) {
    await cl.query(
      `update core.organisations set name='Deleted workspace', slug='deleted-' || replace(id::text,'-',''),
       status='deleted', version=version+1, updated_at=now() where id=$1`, [orgId]);
    await cl.query("delete from core.memberships where organisation_id=$1", [orgId]);
  }
}
