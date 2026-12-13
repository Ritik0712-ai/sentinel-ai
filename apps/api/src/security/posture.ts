import type { FastifyInstance } from "fastify";
import type pg from "pg";
import * as apps from "../org/apps.js";
import type { Ctx, ScopedFn } from "../org/routes.js";
import type { Principal } from "../permissions.js";

export interface PostureRecommendation {
  priority: "critical" | "high" | "medium" | "low";
  category: "vulnerabilities" | "incidents" | "web_security" | "telemetry" | "response" | "dlp";
  title: string;
  rationale: string;
  href: string;
}

export async function computeWorkspacePosture(cl: pg.PoolClient, p: Principal) {
  const allApps = await apps.listApps(cl, p);
  const appIds = allApps.map((a: { id: string }) => a.id);

  const [incRes, vulnRes, webRes, intRes, propRes, histRes] = await Promise.all([
    appIds.length
      ? cl.query<{ severity: string; n: number }>(
          `select severity, count(*)::int as n from incidents.incidents
           where organisation_id=$1 and application_id = any($2::uuid[]) and status in ('open','investigating')
           group by severity`, [p.orgId, appIds])
      : { rows: [] },
    appIds.length
      ? cl.query<{ severity: string; is_kev: boolean; status: string; n: number }>(
          `select vf.severity, vf.is_kev, vf.status, count(*)::int as n
           from security.vulnerability_findings vf
           join security.repositories r on r.organisation_id=vf.organisation_id and r.id=vf.repository_id
           where vf.organisation_id=$1 and r.application_id = any($2::uuid[])
           group by vf.severity, vf.is_kev, vf.status`, [p.orgId, appIds])
      : { rows: [] },
    appIds.length
      ? cl.query<{ severity: string; n: number }>(
          `select wf.severity, count(*)::int as n
           from security.web_findings wf
           join security.web_assets w on w.organisation_id=wf.organisation_id and w.id=wf.web_asset_id
           where wf.organisation_id=$1 and w.application_id = any($2::uuid[]) and wf.status='open'
           group by wf.severity`, [p.orgId, appIds])
      : { rows: [] },
    appIds.length
      ? cl.query<{ application_id: string; total: number }>(
          `select application_id, count(*)::int as total from core.integrations
           where organisation_id=$1 and application_id = any($2::uuid[]) group by application_id`, [p.orgId, appIds])
      : { rows: [] },
    cl.query<{ n: number }>(
      `select count(*)::int as n from governance.response_proposals where organisation_id=$1 and status='pending_approval'`,
      [p.orgId]),
    cl.query<{ score: number; grade: string; recorded_at: string }>(
      `select score, grade, recorded_at from security.posture_snapshots where organisation_id=$1 order by recorded_at desc limit 14`,
      [p.orgId]),
  ]);

  const openInc = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const r of incRes.rows) if (r.severity in openInc) (openInc as any)[r.severity] += r.n;

  const openVuln = { critical: 0, high: 0, medium: 0, low: 0, kev: 0, resolved: 0 };
  for (const r of vulnRes.rows) {
    if (r.status === "resolved") openVuln.resolved += r.n;
    else if (r.status === "open" || r.status === "in_progress") {
      if (r.severity in openVuln) (openVuln as any)[r.severity] += r.n;
      if (r.is_kev) openVuln.kev += r.n;
    }
  }

  const openWeb = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const r of webRes.rows) if (r.severity in openWeb) (openWeb as any)[r.severity] += r.n;

  const coveredApps = intRes.rows.length;
  const totalApps = allApps.length;
  const telemetryCoveragePct = totalApps > 0 ? Math.round((coveredApps / totalApps) * 100) : 0;
  const pendingApprovals = propRes.rows[0]?.n ?? 0;

  // Explainable, deterministic deduction model (operational indicator, NOT a security guarantee)
  const deductions = {
    kev_vulnerabilities: Math.min(30, openVuln.kev * 15),
    open_vulnerabilities: Math.min(25, openVuln.critical * 8 + openVuln.high * 4 + openVuln.medium * 2 + openVuln.low),
    active_incidents: Math.min(25, openInc.critical * 12 + openInc.high * 6 + openInc.medium * 3 + openInc.low),
    web_configuration: Math.min(15, openWeb.critical * 8 + openWeb.high * 4 + openWeb.medium * 2 + openWeb.low),
    telemetry_coverage_gap: totalApps === 0 ? 15 : Math.round(((100 - telemetryCoveragePct) / 100) * 15),
  };
  const totalDeduction = Object.values(deductions).reduce((a, b) => a + b, 0);
  const score = Math.max(0, Math.min(100, 100 - totalDeduction));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";

  const recommendations: PostureRecommendation[] = [];
  if (openVuln.kev > 0) {
    recommendations.push({
      priority: "critical", category: "vulnerabilities",
      title: `Remediate ${openVuln.kev} CISA Known Exploited Vulnerability finding(s)`,
      rationale: "KEV advisories have confirmed active exploitation in the wild.",
      href: `/app/${p.orgId}/vulnerabilities`,
    });
  }
  if (openInc.critical + openInc.high > 0) {
    recommendations.push({
      priority: "critical", category: "incidents",
      title: `Investigate ${openInc.critical + openInc.high} open Critical/High security incident(s)`,
      rationale: "Active high-severity incidents require analyst triage and evidence review.",
      href: `/app/${p.orgId}/copilot`,
    });
  }
  if (pendingApprovals > 0) {
    recommendations.push({
      priority: "high", category: "response",
      title: `Review ${pendingApprovals} pending response approval proposal(s)`,
      rationale: "Human approval is required before any containment proposal can expire or execute.",
      href: `/app/${p.orgId}/responses`,
    });
  }
  if (openWeb.critical + openWeb.high + openWeb.medium > 0) {
    recommendations.push({
      priority: "medium", category: "web_security",
      title: `Address ${openWeb.critical + openWeb.high + openWeb.medium} web security configuration finding(s)`,
      rationale: "Missing HTTPS/HSTS/CSP/cookie headers weaken browser-side protection.",
      href: `/app/${p.orgId}/web-security`,
    });
  }
  if (totalApps > 0 && telemetryCoveragePct < 100) {
    recommendations.push({
      priority: "medium", category: "telemetry",
      title: `Connect telemetry for ${totalApps - coveredApps} uncovered application(s)`,
      rationale: `Current telemetry coverage is ${telemetryCoveragePct}% (${coveredApps}/${totalApps} applications).`,
      href: `/app/${p.orgId}/integrations`,
    });
  }

  return {
    score,
    grade,
    disclaimer: "Operational security posture indicator derived from recorded telemetry, incidents, vulnerabilities, and web audits. Not a guarantee of absolute security or compliance certification.",
    deductions,
    metrics: {
      total_applications: totalApps,
      telemetry_coverage_pct: telemetryCoveragePct,
      open_incidents: openInc,
      vulnerabilities: openVuln,
      web_findings: openWeb,
      pending_response_approvals: pendingApprovals,
    },
    recommendations,
    history: histRes.rows.reverse(),
  };
}

export function registerPostureRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  app.route({ method: "GET", url: `${O}/:orgId/posture`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", (cl, p) => computeWorkspacePosture(cl, p)) });

  app.route({ method: "POST", url: `${O}/:orgId/posture/snapshot`, config: { access: "application.manage" }, handler: async (req, reply) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const posture = await computeWorkspacePosture(cl, p);
      const ins = await cl.query(
        `insert into security.posture_snapshots (organisation_id, score, grade, breakdown)
         values ($1,$2,$3,$4::jsonb) returning id, score, grade, recorded_at`,
        [p.orgId, posture.score, posture.grade, JSON.stringify({ deductions: posture.deductions, metrics: posture.metrics })],
      );
      return reply.code(201).send(ins.rows[0]);
    }) });

  /** Exportable Executive & Technical Security Posture Summary (Markdown + JSON). */
  app.route({ method: "GET", url: `${O}/:orgId/posture/report`, config: { access: "report.export" }, handler: async (req) =>
    scoped(c, req, "report.export", async (cl, p) => {
      const posture = await computeWorkspacePosture(cl, p);
      const orgName = (await cl.query<{ name: string }>("select name from core.organisations where id=$1", [p.orgId])).rows[0]?.name ?? p.orgId;
      const md = [
        `# Sentinel AI Security Posture Report — ${orgName}`,
        `Generated: ${new Date().toISOString()}`,
        ``,
        `> ${posture.disclaimer}`,
        ``,
        `## Overall Operational Posture: ${posture.score}/100 (Grade ${posture.grade})`,
        `- Applications monitored: ${posture.metrics.total_applications} (${posture.metrics.telemetry_coverage_pct}% telemetry coverage)`,
        `- Open Incidents: Critical=${posture.metrics.open_incidents.critical}, High=${posture.metrics.open_incidents.high}, Medium=${posture.metrics.open_incidents.medium}, Low=${posture.metrics.open_incidents.low}`,
        `- Open Vulnerabilities: Critical=${posture.metrics.vulnerabilities.critical}, High=${posture.metrics.vulnerabilities.high}, KEV=${posture.metrics.vulnerabilities.kev}, Resolved=${posture.metrics.vulnerabilities.resolved}`,
        `- Open Web Findings: Critical=${posture.metrics.web_findings.critical}, High=${posture.metrics.web_findings.high}, Medium=${posture.metrics.web_findings.medium}`,
        `- Pending Response Approvals: ${posture.metrics.pending_response_approvals}`,
        ``,
        `## Prioritised Remediation Recommendations`,
        ...(posture.recommendations.length
          ? posture.recommendations.map((r, i) => `${i + 1}. **[${r.priority.toUpperCase()}]** ${r.title} — ${r.rationale}`)
          : ["- No urgent posture gaps detected based on currently ingested evidence."]),
      ].join("\n");
      return { organisation: orgName, generated_at: new Date().toISOString(), posture, markdown: md };
    }) });
}
