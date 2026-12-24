import { randomUUID } from "node:crypto";
import type pg from "pg";
import { notFound } from "../../errors.js";
import type { Principal } from "../../permissions.js";
import type {
  ApplicationRow,
  EndpointDeviceRow,
  EndpointFindingRow,
  IncidentPdfReportData,
  IncidentRow,
  RemediationRow,
  SecurityAssessmentReportData,
  SeverityCounts,
  SeverityLevel,
  TimelineEntry,
  VulnerabilityRow,
  WebAssetRow,
  WebFindingRow,
} from "./types.js";

const CLOSED_INCIDENT_STATUSES = new Set(["resolved", "false_positive", "benign"]);
const SEV_ORDER: Record<SeverityLevel, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function asSev(raw: unknown): SeverityLevel {
  const s = String(raw ?? "info").toLowerCase();
  if (s === "critical" || s === "high" || s === "medium" || s === "low") return s;
  return "info";
}

function emptyCounts(): SeverityCounts {
  return { critical: 0, high: 0, medium: 0, low: 0 };
}

function bumpCount(target: SeverityCounts, sev: SeverityLevel, n = 1) {
  if (sev === "critical" || sev === "high" || sev === "medium" || sev === "low") {
    target[sev] += n;
  }
}

export interface BuildAssessmentOptions {
  projectId?: string;
  scopeKind: "workspace" | "project" | "endpoint";
  runtimeContext: {
    profile: string;
    hostedBeta: boolean;
    aiProvider: string;
    responseExecutionEnabled: boolean;
  };
}

export async function buildAssessmentReportData(
  cl: pg.PoolClient,
  p: Principal,
  opts: BuildAssessmentOptions,
): Promise<SecurityAssessmentReportData> {
  const orgRow = (
    await cl.query<{ id: string; name: string }>("select id, name from core.organisations where id=$1", [p.orgId])
  ).rows[0];
  if (!orgRow) throw notFound();

  let projectRow: { id: string; name: string } | undefined;
  if (opts.projectId) {
    projectRow = (
      await cl.query<{ id: string; name: string }>(
        "select id, name from core.applications where organisation_id=$1 and id=$2",
        [p.orgId, opts.projectId],
      )
    ).rows[0];
    if (!projectRow) throw notFound();
  }

  const nowIso = new Date().toISOString();
  const reportId = `rpt-${randomUUID().slice(0, 12)}`;
  const appFilter = projectRow ? [p.orgId, projectRow.id] : [p.orgId];
  const appClause = projectRow ? "and application_id = $2" : "";

  const appsRes = await cl.query<{
    id: string;
    name: string;
    criticality: string;
    env_count: number;
    int_count: number;
    health_state: string | null;
    open_inc: number;
    open_vuln: number;
  }>(
    `select a.id, a.name, a.criticality,
            (select count(*)::int from core.environments e where e.organisation_id=a.organisation_id and e.application_id=a.id) as env_count,
            (select count(*)::int from core.integrations i where i.organisation_id=a.organisation_id and i.application_id=a.id) as int_count,
            (select ih.state from core.integrations i left join core.integration_health ih on ih.integration_id=i.id where i.organisation_id=a.organisation_id and i.application_id=a.id order by case ih.state when 'healthy' then 1 when 'degraded' then 2 when 'stale' then 3 else 4 end limit 1) as health_state,
            (select count(*)::int from incidents.incidents inc where inc.organisation_id=a.organisation_id and inc.application_id=a.id and inc.status not in ('resolved','false_positive','benign')) as open_inc,
            (select count(*)::int from security.vulnerability_findings vf where vf.organisation_id=a.organisation_id and vf.application_id=a.id and vf.status in ('open','in_progress')) as open_vuln
       from core.applications a
      where a.organisation_id=$1 ${projectRow ? "and a.id=$2" : ""}
      order by a.name asc
      limit 50`,
    appFilter,
  );
  const eventsRes = await cl.query<{ total: number; auth_total: number; auth_fail: number; api_denial: number }>(
    `select count(*)::int as total,
            count(*) filter (where event_type like 'authentication.%')::int as auth_total,
            count(*) filter (where event_type in ('authentication.failure','authentication.mfa_failure'))::int as auth_fail,
            count(*) filter (where event_type in ('authorization.denied','api.access_denied','api.rate_limit_exceeded','api.restricted_endpoint_access'))::int as api_denial
       from telemetry.security_events
      where organisation_id=$1 ${appClause}`,
    appFilter,
  );
  const alertsRes = await cl.query<{ n: number }>(
    `select count(*)::int as n from incidents.alerts where organisation_id=$1 ${appClause}`,
    appFilter,
  );
  const incSummaryRes = await cl.query<{ severity: string; status: string; n: number }>(
    `select severity, status, count(*)::int as n
       from incidents.incidents
      where organisation_id=$1 ${appClause}
      group by severity, status`,
    appFilter,
  );
  const incRecentRes = await cl.query<{
    id: string;
    title: string;
    severity: string;
    status: string;
    created_at: Date | string;
    updated_at: Date | string;
    app_name: string;
    env_name: string;
    inv_summary: string | null;
    rec_action: string | null;
  }>(
    `select i.id, i.title, i.severity, i.status, i.created_at, i.updated_at,
            a.name as app_name, e.name as env_name,
            (select ir.summary from intelligence.investigation_reports ir where ir.organisation_id=i.organisation_id and ir.incident_id=i.id order by ir.created_at desc limit 1) as inv_summary,
            (select ir.recommended_actions->>0 from intelligence.investigation_reports ir where ir.organisation_id=i.organisation_id and ir.incident_id=i.id order by ir.created_at desc limit 1) as rec_action
       from incidents.incidents i
       join core.applications a on a.organisation_id=i.organisation_id and a.id=i.application_id
       join core.environments e on e.organisation_id=i.organisation_id and e.id=i.environment_id
      where i.organisation_id=$1 ${projectRow ? "and i.application_id=$2" : ""}
      order by case i.severity when 'critical' then 1 when 'high' then 2 when 'medium' then 3 else 4 end, i.updated_at desc
      limit 25`,
    appFilter,
  );
  const propRes = await cl.query<{ n: number }>(
    projectRow
      ? `select count(*)::int as n
           from governance.response_proposals rp
           join incidents.incidents i on i.organisation_id=rp.organisation_id and i.id=rp.incident_id
          where rp.organisation_id=$1 and i.application_id=$2 and rp.status='pending_approval'`
      : `select count(*)::int as n from governance.response_proposals where organisation_id=$1 and status='pending_approval'`,
    appFilter,
  );
  const reposRes = await cl.query<{ total: number; scanned: number }>(
    `select count(*)::int as total, count(*) filter (where last_scan_at is not null)::int as scanned
       from security.repositories
      where organisation_id=$1 ${appClause}`,
    appFilter,
  );
  const sbomRes = await cl.query<{ n: number }>(
    projectRow
      ? `select count(*)::int as n
           from security.sbom_components sc
           join security.repositories r on r.organisation_id=sc.organisation_id and r.id=sc.repository_id
          where sc.organisation_id=$1 and r.application_id=$2`
      : `select count(*)::int as n from security.sbom_components where organisation_id=$1`,
    appFilter,
  );
  const vulnSummaryRes = await cl.query<{ severity: string; is_kev: boolean; status: string; n: number }>(
    `select severity, is_kev, status, count(*)::int as n
       from security.vulnerability_findings
      where organisation_id=$1 ${appClause}
      group by severity, is_kev, status`,
    appFilter,
  );
  const vulnRowsRes = await cl.query<{
    advisory_id: string | null;
    title: string;
    severity: string;
    source: string;
    app_name: string;
    component_name: string | null;
    installed_version: string | null;
    fixed_version: string | null;
    is_kev: boolean;
    status: string;
    remediation: string | null;
  }>(
    `select vf.advisory_id, vf.title, vf.severity, vf.source, a.name as app_name,
            vf.component_name, vf.installed_version, vf.fixed_version, vf.is_kev, vf.status, vf.remediation
       from security.vulnerability_findings vf
       join core.applications a on a.organisation_id=vf.organisation_id and a.id=vf.application_id
      where vf.organisation_id=$1 ${projectRow ? "and vf.application_id=$2" : ""}
        and vf.status in ('open','in_progress')
      order by vf.is_kev desc,
               case vf.severity when 'critical' then 1 when 'high' then 2 when 'medium' then 3 else 4 end,
               vf.last_observed_at desc
      limit 30`,
    appFilter,
  );
  const webAssetsRes = await cl.query<{
    hostname: string;
    app_name: string;
    verified_at: Date | string | null;
    last_audit_at: Date | string | null;
    last_audit_status: string | null;
    https_enforced: boolean | null;
    tls_days_remaining: number | null;
  }>(
    `select wa.hostname, a.name as app_name, wa.verified_at, wa.last_audit_at, wa.last_audit_status,
            au.https_enforced, au.tls_days_remaining
       from security.web_assets wa
       join core.applications a on a.organisation_id=wa.organisation_id and a.id=wa.application_id
       left join lateral (
         select https_enforced, tls_days_remaining from security.web_audits
          where organisation_id=wa.organisation_id and web_asset_id=wa.id
          order by created_at desc limit 1
       ) au on true
      where wa.organisation_id=$1 ${projectRow ? "and wa.application_id=$2" : ""}
      order by wa.hostname asc
      limit 30`,
    appFilter,
  );
  const webFindingsRes = await cl.query<{
    hostname: string;
    title: string;
    severity: string;
    status: string;
    evidence: string | null;
    remediation: string | null;
  }>(
    `select wa.hostname, wf.title, wf.severity, wf.status, wf.evidence, wf.remediation
       from security.web_findings wf
       join security.web_assets wa on wa.organisation_id=wf.organisation_id and wa.id=wf.web_asset_id
      where wf.organisation_id=$1 ${projectRow ? "and wa.application_id=$2" : ""} and wf.status='open'
      order by case wf.severity when 'critical' then 1 when 'high' then 2 when 'medium' then 3 else 4 end, wf.created_at desc
      limit 25`,
    appFilter,
  );
  const dlpPolRes = await cl.query<{ n: number }>(
    `select count(*)::int as n from security.dlp_policies where organisation_id=$1 ${appClause}`,
    appFilter,
  );
  const dlpClsRes = await cl.query<{ n: number }>(
    `select count(*)::int as n from security.dlp_classifications where organisation_id=$1 ${appClause}`,
    appFilter,
  );
  const postureHistRes =
    opts.scopeKind === "project"
      ? { rows: [] as Array<{ score: number; grade: string; recorded_at: Date | string }> }
      : await cl.query<{ score: number; grade: string; recorded_at: Date | string }>(
          `select score, grade, recorded_at from security.posture_snapshots
            where organisation_id=$1 order by recorded_at desc limit 14`,
          [p.orgId],
        );

  // Incident aggregates
  const openIncBySev = emptyCounts();
  let openIncCount = 0;
  let resolvedIncCount = 0;
  let totalIncCount = 0;
  for (const r of incSummaryRes.rows) {
    totalIncCount += r.n;
    if (CLOSED_INCIDENT_STATUSES.has(r.status)) resolvedIncCount += r.n;
    else {
      openIncCount += r.n;
      bumpCount(openIncBySev, asSev(r.severity), r.n);
    }
  }

  // Vulnerability aggregates
  const openVulnBySev = emptyCounts();
  let openVulnCount = 0;
  let resolvedVulnCount = 0;
  let kevCount = 0;
  for (const r of vulnSummaryRes.rows) {
    if (r.status === "resolved") resolvedVulnCount += r.n;
    else if (r.status === "open" || r.status === "in_progress") {
      openVulnCount += r.n;
      bumpCount(openVulnBySev, asSev(r.severity), r.n);
      if (r.is_kev) kevCount += r.n;
    }
  }

  // Web findings aggregates for explainable posture score
  const openWebBySev = emptyCounts();
  for (const wf of webFindingsRes.rows) bumpCount(openWebBySev, asSev(wf.severity), 1);

  const applications: ApplicationRow[] = appsRes.rows.map((a) => ({
    name: a.name,
    criticality: a.criticality,
    environments: a.env_count,
    integrations: a.int_count,
    healthState: a.health_state ?? (a.int_count > 0 ? "awaiting_events" : "no_integration"),
    openIncidents: a.open_inc,
    openVulns: a.open_vuln,
  }));
  const coveredApps = applications.filter((a) => a.integrations > 0).length;
  const telemetryCoveragePct = applications.length > 0 ? Math.round((coveredApps / applications.length) * 100) : 0;

  // Explainable deterministic posture scoring (matching src/security/posture.ts exactly)
  const dKev = Math.min(30, kevCount * 15);
  const dVuln = Math.min(
    25,
    openVulnBySev.critical * 8 + openVulnBySev.high * 4 + openVulnBySev.medium * 2 + openVulnBySev.low,
  );
  const dInc = Math.min(
    25,
    openIncBySev.critical * 12 + openIncBySev.high * 6 + openIncBySev.medium * 3 + openIncBySev.low,
  );
  const dWeb = Math.min(15, openWebBySev.critical * 8 + openWebBySev.high * 4 + openWebBySev.medium * 2 + openWebBySev.low);
  const dCov = applications.length === 0 ? 15 : Math.round(((100 - telemetryCoveragePct) / 100) * 15);
  const hasAnySignal = applications.length > 0 || totalIncCount > 0 || openVulnCount > 0;
  const postureScore = hasAnySignal ? Math.max(0, Math.min(100, 100 - (dKev + dVuln + dInc + dWeb + dCov))) : null;
  const postureGrade =
    postureScore === null ? null : postureScore >= 90 ? "A" : postureScore >= 75 ? "B" : postureScore >= 60 ? "C" : postureScore >= 40 ? "D" : "F";

  // Endpoints (workspace-level or endpoint scope only)
  const includeEndpoints = !projectRow;
  let devices: EndpointDeviceRow[] = [];
  let epFindings: EndpointFindingRow[] = [];
  let epByCategory: Array<{ category: string; count: number }> = [];
  let epBlindSpots: string[] = [];
  let epTotalFindings = 0;

  if (includeEndpoints) {
    const devRes = await cl.query<{
      hostname: string;
      display_name: string;
      os_family: string;
      os_version: string | null;
      architecture: string | null;
      agent_version: string | null;
      status: string;
      last_heartbeat_at: Date | string | null;
      blind_spots: unknown;
    }>(
      `select hostname, display_name, os_family, os_version, architecture, agent_version, status, last_heartbeat_at, blind_spots
         from endpoint.devices where organisation_id=$1 order by updated_at desc limit 40`,
      [p.orgId],
    );
    const epCatRes = await cl.query<{ category: string; n: number }>(
      `select category, count(*)::int as n from endpoint.os_findings where organisation_id=$1 and status='open' group by category order by n desc`,
      [p.orgId],
    );
    const epFRes = await cl.query<{
      hostname: string;
      category: string;
      check_code: string;
      title: string;
      severity: string;
      confidence: string;
      status: string;
      remediation: string | null;
      last_observed_at: Date | string;
    }>(
      `select d.hostname, f.category, f.check_code, f.title, f.severity, f.confidence, f.status, f.remediation, f.last_observed_at
         from endpoint.os_findings f
         join endpoint.devices d on d.id=f.device_id
        where f.organisation_id=$1 and f.status in ('open','acknowledged')
        order by case f.severity when 'critical' then 1 when 'high' then 2 when 'medium' then 3 when 'low' then 4 else 5 end,
                 f.last_observed_at desc
        limit 25`,
      [p.orgId],
    );
    devices = devRes.rows.map((d) => ({
      hostname: d.hostname,
      displayName: d.display_name,
      osFamily: d.os_family,
      osVersion: d.os_version ?? "",
      architecture: d.architecture ?? "",
      agentVersion: d.agent_version ?? "",
      status: d.status,
      lastHeartbeatAt: d.last_heartbeat_at ? new Date(d.last_heartbeat_at).toISOString() : null,
      blindSpots: Array.isArray(d.blind_spots) ? d.blind_spots.map(String) : [],
    }));
    epByCategory = epCatRes.rows.map((r) => ({ category: r.category, count: r.n }));
    epTotalFindings = epCatRes.rows.reduce((acc, r) => acc + r.n, 0);
    epFindings = epFRes.rows.map((f) => ({
      hostname: f.hostname,
      category: f.category,
      checkCode: f.check_code,
      title: f.title,
      severity: asSev(f.severity),
      confidence: f.confidence,
      status: f.status,
      remediation: f.remediation ?? "Review finding in Endpoints & Devices.",
      lastObservedAt: new Date(f.last_observed_at).toISOString(),
    }));
    epBlindSpots = Array.from(new Set(devices.flatMap((d) => d.blindSpots)));
  }

  const vulnerabilities: VulnerabilityRow[] = vulnRowsRes.rows.map((v) => ({
    advisoryId: v.advisory_id ?? "UNASSIGNED",
    title: v.title,
    severity: asSev(v.severity),
    source: v.source,
    applicationName: v.app_name,
    component: v.component_name ?? "unknown",
    installedVersion: v.installed_version ?? "?",
    fixedVersion: v.fixed_version ?? "none",
    isKev: v.is_kev,
    status: v.status,
    remediation: v.remediation ?? `Upgrade ${v.component_name ?? "package"} to ${v.fixed_version ?? "latest patched release"}.`,
  }));

  const incidents: IncidentRow[] = incRecentRes.rows.map((i) => ({
    id: i.id,
    title: i.title,
    severity: asSev(i.severity),
    status: i.status,
    applicationName: i.app_name,
    environmentName: i.env_name,
    createdAt: new Date(i.created_at).toISOString(),
    updatedAt: new Date(i.updated_at).toISOString(),
    summary: i.inv_summary ?? "No AI investigation completed yet; review raw alerts and events.",
    recommendedStep: i.rec_action ?? "Triage correlated alerts and confirm scope.",
  }));

  const webAssets: WebAssetRow[] = webAssetsRes.rows.map((w) => ({
    hostname: w.hostname,
    applicationName: w.app_name,
    verified: Boolean(w.verified_at),
    lastAuditAt: w.last_audit_at ? new Date(w.last_audit_at).toISOString() : null,
    lastAuditStatus: w.last_audit_status,
    httpsEnforced: w.https_enforced,
    tlsDaysRemaining: w.tls_days_remaining,
  }));

  const webFindings: WebFindingRow[] = webFindingsRes.rows.map((wf) => ({
    hostname: wf.hostname,
    title: wf.title,
    severity: asSev(wf.severity),
    status: wf.status,
    evidence: wf.evidence ?? "",
    remediation: wf.remediation ?? "Review response headers and TLS configuration.",
  }));

  // Build prioritized remediation plan across KEV/vulns, open incidents, endpoint findings, web findings
  const remediationPlan: Array<RemediationRow & { rank: number }> = [];
  for (const v of vulnerabilities) {
    remediationPlan.push({
      rank: (v.isKev ? -10 : 0) + SEV_ORDER[v.severity],
      priority: v.severity,
      finding: v.isKev ? `[KEV] ${v.advisoryId}: ${v.title}` : `${v.advisoryId}: ${v.title}`,
      affectedAsset: `${v.component} (${v.applicationName})`,
      remediation: v.remediation,
      status: v.status,
      verification: v.fixedVersion !== "none" ? `Rescan after upgrading to ${v.fixedVersion}.` : "Rescan repository after mitigation.",
    });
  }
  for (const inc of incidents.filter((i) => !CLOSED_INCIDENT_STATUSES.has(i.status))) {
    remediationPlan.push({
      rank: SEV_ORDER[inc.severity] + 0.2,
      priority: inc.severity,
      finding: inc.title,
      affectedAsset: `${inc.applicationName}/${inc.environmentName}`,
      remediation: inc.recommendedStep,
      status: inc.status,
      verification: "Verify related alerts stop and close with rationale.",
    });
  }
  for (const ef of epFindings.slice(0, 12)) {
    remediationPlan.push({
      rank: SEV_ORDER[ef.severity] + 0.4,
      priority: ef.severity,
      finding: ef.title,
      affectedAsset: `${ef.hostname} (${ef.category})`,
      remediation: ef.remediation,
      status: ef.status,
      verification: "Run sentinel_agent.py once and confirm finding resolves.",
    });
  }
  for (const wf of webFindings.slice(0, 10)) {
    remediationPlan.push({
      rank: SEV_ORDER[wf.severity] + 0.6,
      priority: wf.severity,
      finding: wf.title,
      affectedAsset: wf.hostname,
      remediation: wf.remediation,
      status: wf.status,
      verification: "Re-run passive audit under Web Security & Assets.",
    });
  }
  remediationPlan.sort((a, b) => a.rank - b.rank);
  const cappedRemediation = remediationPlan.slice(0, 25).map(({ rank: _r, ...row }) => row);

  const totalRepos = reposRes.rows[0]?.total ?? 0;
  const scannedRepos = reposRes.rows[0]?.scanned ?? 0;
  const evStats = eventsRes.rows[0] ?? { total: 0, auth_total: 0, auth_fail: 0, api_denial: 0 };
  const activeDevices = devices.filter((d) => d.status === "active").length;
  const offlineDevices = devices.filter((d) => d.status !== "active").length;

  const executiveSummary: string[] = [];
  if (postureScore !== null) {
    executiveSummary.push(
      `Based on currently ingested evidence, ${projectRow ? `project '${projectRow.name}'` : `workspace '${orgRow.name}'`} records an operational posture indicator of ${postureScore}/100 (Grade ${postureGrade}) with ${telemetryCoveragePct}% application telemetry coverage (${coveredApps}/${applications.length} apps).`,
    );
  } else {
    executiveSummary.push(
      `No applications, incidents, or vulnerability scans have been recorded in this scope yet. Security posture is marked Unassessed rather than 100/100.`,
    );
  }
  executiveSummary.push(
    `Active risk items: ${openIncCount} open incident(s) (${openIncBySev.critical} critical, ${openIncBySev.high} high), ${openVulnCount} open vulnerability finding(s) (${kevCount} CISA KEV), and ${propRes.rows[0]?.n ?? 0} pending human-approved response proposal(s).`,
  );
  if (includeEndpoints) {
    executiveSummary.push(
      `Endpoint posture: ${devices.length} enrolled device(s) (${activeDevices} active, ${offlineDevices} offline/paused) with ${epTotalFindings} open endpoint finding(s).`,
    );
  }

  const limitations: string[] = [];
  if (applications.length === 0) limitations.push("No applications are registered in this scope; application telemetry metrics are empty.");
  else if (telemetryCoveragePct < 100) limitations.push(`Telemetry coverage is ${telemetryCoveragePct}% (${applications.length - coveredApps} application(s) lack an active integration).`);
  if (totalRepos === 0) limitations.push("No repositories are registered or scanned; zero vulnerability findings does not imply dependency safety.");
  else if (scannedRepos < totalRepos) limitations.push(`${totalRepos - scannedRepos} registered repository(ies) have not yet ingested a scan.`);
  const unverifiedWeb = webAssets.filter((w) => !w.verified).length;
  if (webAssets.length === 0) limitations.push("No website origins are registered for passive HTTPS/header audits.");
  else if (unverifiedWeb > 0) limitations.push(`${unverifiedWeb} website asset(s) await ownership verification before auditing.`);
  if (includeEndpoints && devices.length === 0) limitations.push("No endpoint agents are enrolled in this workspace.");
  if (opts.runtimeContext.hostedBeta) limitations.push("Hosted beta runs on scale-to-zero free infrastructure without a 24/7 monitoring SLA; consequential response execution is disabled.");

  const truncationDisclosures: string[] = [];
  if (openVulnCount > vulnerabilities.length) truncationDisclosures.push(`Showing top ${vulnerabilities.length} of ${openVulnCount} open vulnerability findings. Export JSON for the full list.`);
  if (totalIncCount > incidents.length) truncationDisclosures.push(`Showing ${incidents.length} of ${totalIncCount} incidents. Export JSON for complete incident history.`);
  if (epTotalFindings > epFindings.length) truncationDisclosures.push(`Showing top ${epFindings.length} of ${epTotalFindings} open endpoint findings.`);
  if (remediationPlan.length > cappedRemediation.length) truncationDisclosures.push(`Remediation plan displays top ${cappedRemediation.length} of ${remediationPlan.length} prioritized items.`);

  const isEndpointKind = opts.scopeKind === "endpoint";
  return {
    meta: {
      reportId,
      title: isEndpointKind
        ? "Endpoint Security Assessment"
        : projectRow
          ? `Security Assessment - ${projectRow.name}`
          : "Security Assessment Report",
      assessmentType: isEndpointKind ? "Endpoint Assessment" : projectRow ? "Project Assessment" : "Executive Overview",
      organisationName: orgRow.name,
      scopeLabel: isEndpointKind ? "Enrolled Devices (Workspace)" : projectRow ? `Project: ${projectRow.name}` : "Entire Workspace",
      generatedAt: nowIso,
      timezone: "UTC",
      classification: "CONFIDENTIAL",
    },
    scopeKind: opts.scopeKind,
    executiveSummary,
    metrics: {
      postureScore,
      postureGrade,
      eventsTotal: evStats.total,
      alertsTotal: alertsRes.rows[0]?.n ?? 0,
      openIncidents: openIncCount,
      resolvedIncidents: resolvedIncCount,
      openVulnerabilities: openVulnCount,
      pendingResponses: propRes.rows[0]?.n ?? 0,
      monitoredDevices: includeEndpoints ? devices.length : null,
      activeDevices: includeEndpoints ? activeDevices : null,
      telemetryCoveragePct,
    },
    posture: {
      score: postureScore,
      grade: postureGrade,
      deductions: [
        { factor: "CISA KEV Vulnerabilities", impact: dKev, explanation: `15 pts per active KEV finding (cap 30); current KEV count: ${kevCount}.` },
        { factor: "Open Vulnerabilities", impact: dVuln, explanation: `8/4/2/1 pts for critical/high/medium/low (cap 25); open count: ${openVulnCount}.` },
        { factor: "Active Incidents", impact: dInc, explanation: `12/6/3/1 pts for critical/high/medium/low (cap 25); open count: ${openIncCount}.` },
        { factor: "Web Configuration Findings", impact: dWeb, explanation: `8/4/2/1 pts for open web audit findings (cap 15); shown: ${webFindings.length}.` },
        { factor: "Telemetry Coverage Gap", impact: dCov, explanation: `Proportional up to 15 pts for uncovered applications (${telemetryCoveragePct}% covered).` },
      ],
      history: postureHistRes.rows.reverse().map((h) => ({
        score: h.score,
        grade: h.grade,
        recordedAt: new Date(h.recorded_at).toISOString(),
      })),
      disclaimer:
        "Operational security posture indicator derived strictly from recorded telemetry, incidents, vulnerabilities, and web audits. Not a security guarantee or compliance certification.",
    },
    vulnerabilities: {
      available: true,
      totalCount: openVulnCount,
      resolvedCount: resolvedVulnCount,
      kevCount,
      sbomComponents: sbomRes.rows[0]?.n ?? 0,
      repositoriesTotal: totalRepos,
      repositoriesScanned: scannedRepos,
      bySeverity: openVulnBySev,
      findings: vulnerabilities,
    },
    incidents: {
      totalCount: totalIncCount,
      openCount: openIncCount,
      resolvedCount: resolvedIncCount,
      bySeverity: openIncBySev,
      recent: incidents,
    },
    endpoints: {
      includedInScope: includeEndpoints,
      note: includeEndpoints
        ? undefined
        : "Endpoint monitoring agents are bound to the workspace rather than an individual project.",
      totalDevices: devices.length,
      activeDevices,
      offlineDevices,
      totalFindings: epTotalFindings,
      byCategory: epByCategory,
      devices,
      findings: epFindings,
      blindSpots: epBlindSpots,
    },
    appAndWeb: {
      applications,
      authEventsCount: evStats.auth_total,
      authFailureCount: evStats.auth_fail,
      apiDenialCount: evStats.api_denial,
      webAssets,
      webFindings,
      dlpPoliciesCount: dlpPolRes.rows[0]?.n ?? 0,
      dlpClassificationsCount: dlpClsRes.rows[0]?.n ?? 0,
    },
    remediationPlan: cappedRemediation,
    limitations,
    truncationDisclosures,
    runtimeContext: opts.runtimeContext,
  };
}

export function buildIncidentReportDataFromPayload(
  orgName: string,
  reportId: string,
  rawPayload: Record<string, unknown>,
): IncidentPdfReportData {
  const inc = (rawPayload.incident ?? {}) as Record<string, unknown>;
  const inv = (rawPayload.investigation_report ?? null) as Record<string, unknown> | null;
  const alertsRaw = Array.isArray(rawPayload.alerts) ? rawPayload.alerts : [];
  const historyRaw = Array.isArray(rawPayload.status_history) ? rawPayload.status_history : [];
  const generatedAt = String(rawPayload.generated_at ?? new Date().toISOString());

  const alerts = alertsRaw.map((a) => {
    const row = a as Record<string, unknown>;
    return {
      ruleId: String(row.rule_id ?? "RULE"),
      title: String(row.title ?? "Security alert"),
      severity: asSev(row.severity),
      createdAt: row.created_at ? new Date(String(row.created_at)).toISOString() : generatedAt,
    };
  });

  const timeline: TimelineEntry[] = [];
  if (inc.created_at) {
    timeline.push({
      timestamp: new Date(String(inc.created_at)).toISOString(),
      title: "Incident Opened",
      detail: `${String(inc.title ?? "Incident")} (${asSev(inc.severity).toUpperCase()})`,
      kind: "observed",
    });
  }
  for (const a of alerts.slice(0, 15)) {
    timeline.push({
      timestamp: a.createdAt,
      title: `Alert: ${a.ruleId}`,
      detail: a.title,
      kind: "observed",
    });
  }
  for (const h of historyRaw.slice(0, 12)) {
    const hr = h as Record<string, unknown>;
    timeline.push({
      timestamp: hr.created_at ? new Date(String(hr.created_at)).toISOString() : generatedAt,
      title: `Status -> ${String(hr.to_status ?? hr.status ?? "updated")}`,
      detail: (hr.note ?? hr.rationale) ? String(hr.note ?? hr.rationale) : "Recorded workflow transition",
      kind: "status",
    });
  }
  if (inv?.created_at) {
    timeline.push({
      timestamp: new Date(String(inv.created_at)).toISOString(),
      title: "AI Investigation Completed",
      detail: `Validation: ${String(inv.validation_status ?? "unknown")}`,
      kind: "ai",
    });
  }
  timeline.sort((a, b) => a.timestamp.localeCompare(b.timestamp));

  const strList = (val: unknown): string[] =>
    Array.isArray(val) ? val.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).filter(Boolean) : [];

  return {
    meta: {
      reportId: `inc-rpt-${reportId.slice(0, 10)}`,
      title: String(inc.title ?? "Incident Investigation Report"),
      assessmentType: "Incident Report",
      organisationName: orgName,
      scopeLabel: `${String(inc.application_name ?? "Workspace")} / ${String(inc.environment_name ?? "Scope")}`,
      generatedAt,
      timezone: "UTC",
      classification: "CONFIDENTIAL",
    },
    incident: {
      id: String(inc.id ?? reportId),
      title: String(inc.title ?? "Security Incident"),
      severity: asSev(inc.severity),
      status: String(inc.status ?? "detected"),
      applicationName: String(inc.application_name ?? "—"),
      environmentName: String(inc.environment_name ?? "—"),
      createdAt: inc.created_at ? new Date(String(inc.created_at)).toISOString() : generatedAt,
      updatedAt: inc.updated_at ? new Date(String(inc.updated_at)).toISOString() : generatedAt,
      confidence: inc.confidence ? String(inc.confidence) : null,
      classification: inc.classification ? String(inc.classification) : null,
    },
    alerts,
    timeline: timeline.slice(0, 25),
    investigation: {
      available: Boolean(inv),
      validationStatus: inv?.validation_status ? String(inv.validation_status) : null,
      createdAt: inv?.created_at ? new Date(String(inv.created_at)).toISOString() : null,
      summary: inv?.summary ? String(inv.summary) : null,
      suspectedExplanation: inv?.suspected_explanation ? String(inv.suspected_explanation) : null,
      observedFacts: strList(inv?.observed_facts),
      alternatives: strList(inv?.alternatives),
      unknowns: strList(inv?.unknowns),
      recommendedActions: strList(inv?.recommended_actions),
      citations: strList(inv?.citations),
    },
    limitations: [
      "Saved incident report reflects the database state captured at generation time.",
      "AI-generated narrative sections are advisory interpretations separated from deterministic telemetry facts.",
      "No raw passwords, API keys, session tokens, or private request bodies are included.",
    ],
  };
}
