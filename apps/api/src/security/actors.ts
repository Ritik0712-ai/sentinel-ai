import type { FastifyInstance } from "fastify";
import * as apps from "../org/apps.js";
import type { Ctx, ScopedFn } from "../org/routes.js";
import { computeWorkspacePosture } from "./posture.js";

export function registerActorSearchComplianceRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  /** Unified Actor Risk Profile for any pseudonymous actor (e.g. usr_<hmac>). */
  app.route({ method: "GET", url: `${O}/:orgId/actors/:actorId`, config: { access: "event.read" }, handler: async (req) =>
    scoped(c, req, "event.read", async (cl, p) => {
      const actorId = decodeURIComponent((req.params as { actorId: string }).actorId).slice(0, 200);
      const allApps = await apps.listApps(cl, p);
      const appIds = allApps.map((a: { id: string }) => a.id);
      if (appIds.length === 0) {
        return { actor_id: actorId, risk_level: "low", events: [], alerts: [], incidents: [], baselines: [], resources: [] };
      }

      const [evRes, alRes, blRes] = await Promise.all([
        cl.query<{ id: string; application_id: string; event_type: string; outcome: string; resource_id: string | null; occurred_at: string }>(
          `select id, application_id, event_type, outcome, resource_id, occurred_at::text
           from telemetry.security_events
           where organisation_id=$1 and application_id = any($2::uuid[]) and actor_id=$3
           order by occurred_at desc limit 50`,
          [p.orgId, appIds, actorId],
        ),
        cl.query<{ id: string; rule_id: string; severity: string; title: string; status: string; created_at: string }>(
          `select id, rule_id, severity, title, status, created_at::text
           from incidents.alerts
           where organisation_id=$1 and application_id = any($2::uuid[]) and actor_id=$3
           order by created_at desc limit 30`,
          [p.orgId, appIds, actorId],
        ),
        cl.query<{ event_type: string; sample_count: number; mean_hourly_rate: number; last_hourly_count: number; last_observed_at: string }>(
          `select event_type, sample_count, mean_hourly_rate, last_hourly_count, last_observed_at::text
           from incidents.behaviour_baselines
           where organisation_id=$1 and application_id = any($2::uuid[]) and actor_id=$3
           order by last_observed_at desc limit 20`,
          [p.orgId, appIds, actorId],
        ),
      ]);

      const alertIds = alRes.rows.map((a) => a.id);
      const incRes = alertIds.length
        ? await cl.query<{ id: string; title: string; severity: string; status: string; confidence: string | null; created_at: string }>(
            `select distinct i.id, i.title, i.severity, i.status, i.confidence, i.created_at::text
             from incidents.incidents i
             join incidents.incident_alerts ia on ia.organisation_id=i.organisation_id and ia.incident_id=i.id
             where i.organisation_id=$1 and ia.alert_id = any($2::uuid[])
             order by i.created_at desc limit 20`,
            [p.orgId, alertIds],
          )
        : { rows: [] };

      const hasCrit = incRes.rows.some((i) => i.severity === "critical") || alRes.rows.some((a) => a.severity === "critical");
      const hasHigh = incRes.rows.some((i) => i.severity === "high") || alRes.rows.some((a) => a.severity === "high");
      const risk_level = hasCrit ? "critical" : hasHigh ? "high" : alRes.rows.length > 0 ? "medium" : "low";
      const resources = [...new Set(evRes.rows.map((e) => e.resource_id).filter(Boolean))].slice(0, 20);

      return {
        actor_id: actorId,
        risk_level,
        event_count: evRes.rows.length,
        alert_count: alRes.rows.length,
        incident_count: incRes.rows.length,
        resources,
        events: evRes.rows,
        alerts: alRes.rows,
        incidents: incRes.rows,
        baselines: blRes.rows,
      };
    }) });

  /** Global Cross-Module Search for Cmd+K Command Palette (tenant & app-grant scoped). */
  app.route({ method: "GET", url: `${O}/:orgId/search`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const rawQ = String((req.query as { q?: string }).q ?? "").trim().slice(0, 120);
      if (rawQ.length < 2) return { results: [] };
      const pat = `%${rawQ}%`;
      const allApps = await apps.listApps(cl, p);
      const appIds = allApps.map((a: { id: string }) => a.id);

      const results: { kind: string; id: string; title: string; subtitle: string; href: string }[] = [];

      if (appIds.length > 0) {
        const [incs, vulns, webs, actors] = await Promise.all([
          cl.query<{ id: string; title: string; severity: string; status: string }>(
            `select id, title, severity, status from incidents.incidents
             where organisation_id=$1 and application_id = any($2::uuid[]) and title ilike $3
             order by created_at desc limit 6`,
            [p.orgId, appIds, pat],
          ),
          cl.query<{ id: string; advisory_id: string | null; title: string; severity: string }>(
            `select vf.id, vf.advisory_id, vf.title, vf.severity
             from security.vulnerability_findings vf
             join security.repositories r on r.organisation_id=vf.organisation_id and r.id=vf.repository_id
             where vf.organisation_id=$1 and r.application_id = any($2::uuid[])
               and (vf.title ilike $3 or coalesce(vf.advisory_id,'') ilike $3 or coalesce(vf.component_name,'') ilike $3)
             limit 6`,
            [p.orgId, appIds, pat],
          ),
          cl.query<{ id: string; hostname: string; verified_at: string | null }>(
            `select id, hostname, verified_at::text from security.web_assets
             where organisation_id=$1 and application_id = any($2::uuid[]) and hostname ilike $3 limit 5`,
            [p.orgId, appIds, pat],
          ),
          cl.query<{ actor_id: string; n: number }>(
            `select actor_id, count(*)::int as n from telemetry.security_events
             where organisation_id=$1 and application_id = any($2::uuid[]) and actor_id ilike $3
             group by actor_id order by n desc limit 5`,
            [p.orgId, appIds, pat],
          ),
        ]);

        for (const i of incs.rows) results.push({ kind: "incident", id: i.id, title: i.title, subtitle: `${i.severity} · ${i.status}`, href: `/app/${p.orgId}/incidents/${i.id}` });
        for (const v of vulns.rows) results.push({ kind: "vulnerability", id: v.id, title: `${v.advisory_id ?? "Finding"}: ${v.title}`, subtitle: v.severity, href: `/app/${p.orgId}/vulnerabilities` });
        for (const w of webs.rows) results.push({ kind: "web_asset", id: w.id, title: w.hostname, subtitle: w.verified_at ? "Verified" : "Unverified", href: `/app/${p.orgId}/web-security` });
        for (const a of actors.rows) results.push({ kind: "actor", id: a.actor_id, title: a.actor_id, subtitle: `${a.n} event(s)`, href: `/app/${p.orgId}/actors/${encodeURIComponent(a.actor_id)}` });
      }

      const rules = (await cl.query<{ id: string; name: string; default_severity: string }>(
        "select id, name, default_severity from incidents.detection_rules where id ilike $1 or name ilike $1 limit 5",
        [pat],
      )).rows;
      for (const r of rules) results.push({ kind: "rule", id: r.id, title: `${r.id}: ${r.name}`, subtitle: r.default_severity, href: `/app/${p.orgId}/rules` });

      return { results };
    }) });

  /** OWASP API Security Top 10 (2023) & NIST CSF 2.0 Self-Assessment Readiness Mapping. */
  app.route({ method: "GET", url: `${O}/:orgId/compliance/readiness`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const posture = await computeWorkspacePosture(cl, p);
      const whCount = (await cl.query<{ n: number }>("select count(*)::int as n from operations.webhook_channels where organisation_id=$1 and enabled=true", [p.orgId])).rows[0]?.n ?? 0;
      const dlpCount = (await cl.query<{ n: number }>("select count(*)::int as n from security.dlp_policies where organisation_id=$1 and enabled=true", [p.orgId])).rows[0]?.n ?? 0;
      const customRuleCount = (await cl.query<{ n: number }>("select count(*)::int as n from incidents.custom_rules where organisation_id=$1 and enabled=true", [p.orgId])).rows[0]?.n ?? 0;

      const checks = [
        {
          framework: "OWASP API Top 10 (2023)",
          control_id: "API1 / API5 — Broken Object & Function Level Authorization",
          status: posture.metrics.telemetry_coverage_pct >= 100 ? "implemented" : "partial",
          evidence: `Per-application grants, FORCE RLS, and authorization.denied rules active (${posture.metrics.telemetry_coverage_pct}% app telemetry coverage).`,
        },
        {
          framework: "OWASP API Top 10 (2023)",
          control_id: "API2 — Broken Authentication",
          status: "implemented",
          evidence: "TOTP MFA, step-up verification, DB-backed brute-force rate limiting, and RULE-01/RULE-02/RULE-09 detection.",
        },
        {
          framework: "OWASP API Top 10 (2023)",
          control_id: "API4 — Unrestricted Resource Consumption",
          status: posture.metrics.telemetry_coverage_pct > 0 ? "implemented" : "needs_attention",
          evidence: "Per-workspace & per-integration daily quotas, SDK rate limits, and RULE-16/RULE-19 API abuse detection.",
        },
        {
          framework: "OWASP API Top 10 (2023)",
          control_id: "API7 — Server Side Request Forgery (SSRF)",
          status: "implemented",
          evidence: "DNS-resolved private/loopback/link-local/metadata IP blocking on all web audits and outbound webhooks.",
        },
        {
          framework: "OWASP API Top 10 (2023)",
          control_id: "API8 — Security Misconfiguration",
          status: posture.metrics.web_findings.high + posture.metrics.web_findings.critical === 0 ? "implemented" : "needs_attention",
          evidence: `${posture.metrics.web_findings.critical} critical and ${posture.metrics.web_findings.high} high open web security header/TLS findings.`,
        },
        {
          framework: "NIST CSF 2.0",
          control_id: "GV / ID — Asset Inventory & Supply Chain Risk",
          status: posture.metrics.vulnerabilities.kev === 0 ? "implemented" : "needs_attention",
          evidence: `Central Asset Inventory, SBOM/OSV scanning, CISA KEV enrichment (${posture.metrics.vulnerabilities.kev} open KEV matches).`,
        },
        {
          framework: "NIST CSF 2.0",
          control_id: "DE — Continuous Monitoring & Anomaly Detection",
          status: "implemented",
          evidence: `22 built-in OWASP/MITRE rules + ${customRuleCount} custom rule(s) + Welford UEBA baselines + ${dlpCount} DLP policy(ies).`,
        },
        {
          framework: "NIST CSF 2.0",
          control_id: "RS — Human-Governed Incident Response & Alerting",
          status: whCount > 0 ? "implemented" : "partial",
          evidence: `Default-deny SOAR policy, separation of duties, immutable audit chain, and ${whCount} outbound webhook channel(s).`,
        },
      ];

      return {
        disclaimer: "Engineering self-assessment mapping based on currently recorded workspace controls and telemetry. Not a formal SOC 2, ISO 27001, or regulatory compliance certification.",
        posture_score: posture.score,
        controls: checks,
      };
    }) });
}
