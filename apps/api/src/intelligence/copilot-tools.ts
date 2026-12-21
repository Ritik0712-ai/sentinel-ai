import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import { computeWorkspacePosture } from "../security/posture.js";
import * as apps from "../org/apps.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const uuid = z.string().uuid();

/**
 * Translates natural-language event explorer questions into strictly typed,
 * read-only filter parameters (NEVER raw SQL).
 */
export function translateEventQueryToFilters(question: string): {
  event_types: string[];
  outcome?: "success" | "failure";
  hours: number;
  resource_contains?: string;
  actor_id?: string;
  explanation: string;
} {
  const q = question.toLowerCase();
  const types: string[] = [];

  if (/\b(fail|failed|brute|invalid login|wrong password)\b/.test(q)) types.push("authentication.failure");
  if (/\b(login|sign.?in|auth)\b/.test(q) && /\b(success|succeeded)\b/.test(q)) types.push("authentication.success");
  if (/\b(mfa|totp|2fa)\b/.test(q)) types.push("authentication.mfa_failure", "authentication.mfa_challenge");
  if (/\b(403s?|denied|forbidden|unauthori[sz]ed|permission)\b/.test(q)) types.push("authorization.denied", "api.access_denied");
  if (/\b(429|rate.?limit|throttl|abuse|burst)\b/.test(q)) types.push("api.rate_limit_exceeded", "api.abnormal_volume");
  if (/\b(5xx|500|error spike|crash)\b/.test(q)) types.push("api.error_spike");
  if (/\b(admin|restricted|probing)\b/.test(q)) types.push("api.restricted_endpoint_access");
  if (/\b(download|bulk|export|exfil)\b/.test(q)) types.push("resource.downloaded", "resource.bulk_export");
  if (/\b(share|public link)\b/.test(q)) types.push("resource.public_shared", "resource.sharing_changed");
  if (/\b(delete|deleted|destroy)\b/.test(q)) types.push("resource.deleted");
  if (/\b(tts|quota|consumption|usage)\b/.test(q)) types.push("api.resource_consumption");

  let outcome: "success" | "failure" | undefined;
  if (/\b(fail|failed|denied|403|401|429|5xx|error)\b/.test(q)) outcome = "failure";
  else if (/\b(success|succeeded|created|shared)\b/.test(q)) outcome = "success";

  let hours = 24;
  const hMatch = q.match(/(\d+)\s*(hours?|hrs?|h)\b/);
  const dMatch = q.match(/(\d+)\s*(days?|d)\b/);
  if (hMatch) hours = Math.min(720, Math.max(1, Number(hMatch[1])));
  else if (dMatch) hours = Math.min(720, Math.max(1, Number(dMatch[1]) * 24));
  else if (/\b(week|7\s*days)\b/.test(q)) hours = 168;

  let resource_contains: string | undefined;
  const pathMatch = q.match(/(\/[a-z0-9/_-]{2,60})/i);
  if (pathMatch) resource_contains = pathMatch[1];
  else if (/\badmin\b/.test(q)) resource_contains = "/admin";

  const actorMatch = question.match(/\b(usr_[0-9a-f]{8,32})\b/i);
  const actor_id = actorMatch?.[1];

  const deduped = [...new Set(types)];
  const parts = [
    deduped.length ? `types=[${deduped.join(", ")}]` : "all event types",
    outcome ? `outcome=${outcome}` : null,
    `window=last ${hours}h`,
    resource_contains ? `resource~"${resource_contains}"` : null,
    actor_id ? `actor=${actor_id}` : null,
  ].filter(Boolean);

  return {
    event_types: deduped,
    outcome,
    hours,
    resource_contains,
    actor_id,
    explanation: `Typed read-only filter: ${parts.join(" · ")}`,
  };
}

export function registerCopilotToolRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  /** Natural-language Event Explorer query translator (strictly typed, read-only filters). */
  app.route({ method: "POST", url: `${O}/:orgId/ai/translate-event-query`, config: { access: "event.read" }, handler: async (req) =>
    scoped(c, req, "event.read", async (cl, p) => {
      const b = z.object({ query: z.string().min(2).max(400) }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Query string required");
      const filters = translateEventQueryToFilters(b.data.query);

      const params: unknown[] = [p.orgId, filters.hours];
      let where = "organisation_id=$1 and occurred_at > now() - ($2 || ' hours')::interval";
      if (filters.event_types.length > 0) {
        params.push(filters.event_types);
        where += ` and event_type = any($${params.length}::text[])`;
      }
      if (filters.outcome) {
        params.push(filters.outcome);
        where += ` and outcome = $${params.length}`;
      }
      if (filters.resource_contains) {
        params.push(`%${filters.resource_contains}%`);
        where += ` and coalesce(resource_id,'') ilike $${params.length}`;
      }
      if (filters.actor_id) {
        params.push(filters.actor_id);
        where += ` and actor_id = $${params.length}`;
      }

      const rows = (await cl.query(
        `select id, application_id, event_type, outcome, actor_id, resource_id, occurred_at
         from telemetry.security_events where ${where}
         order by occurred_at desc limit 50`,
        params,
      )).rows;
      const visible = [];
      for (const r of rows) if (await apps.hasAppAccess(cl, p, r.application_id)) visible.push(r);
      return { filters, matched_count: visible.length, events: visible };
    }) });

  /** Drafts a schema-validated custom detection rule OR framework remediation snippet grounded in real workspace records. */
  app.route({ method: "POST", url: `${O}/:orgId/ai/draft-remediation`, config: { access: "investigation.read" }, handler: async (req) =>
    scoped(c, req, "investigation.read", async (cl, p) => {
      const b = z.object({
        kind: z.enum(["custom_rule", "code_fix"]),
        incident_id: uuid.optional(),
        vulnerability_id: uuid.optional(),
        framework: z.enum(["express", "spring_boot", "nextjs"]).default("express"),
      }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid draft request");

      if (b.data.kind === "custom_rule") {
        let evType: string = "authorization.denied";
        let severity: "low" | "medium" | "high" | "critical" = "high";
        let name = "Custom Repeated Denial Guard";
        let appId: string | null = null;
        if (b.data.incident_id) {
          const inc = (await cl.query<{ application_id: string; title: string; severity: string }>(
            "select application_id, title, severity from incidents.incidents where organisation_id=$1 and id=$2",
            [p.orgId, b.data.incident_id],
          )).rows[0];
          if (!inc || !(await apps.hasAppAccess(cl, p, inc.application_id))) throw notFound();
          appId = inc.application_id;
          name = `Guard: ${inc.title.slice(0, 60)}`;
          severity = (["low", "medium", "high", "critical"].includes(inc.severity) ? inc.severity : "high") as any;
          if (/auth|login/i.test(inc.title)) evType = "authentication.failure";
          else if (/rate|limit/i.test(inc.title)) evType = "api.rate_limit_exceeded";
          else if (/share|download|bulk/i.test(inc.title)) evType = "resource.public_shared";
        }
        return {
          kind: "custom_rule",
          draft_rule: {
            application_id: appId,
            name,
            description: "Evidence-grounded custom threshold rule drafted for human review before activation.",
            rule_kind: "threshold",
            event_type: evType,
            threshold_count: 4,
            window_minutes: 10,
            severity,
            owasp_api_ref: "API4:2023",
            mitre_attack_ref: "T1110",
          },
        };
      }

      // Framework-specific remediation snippet grounded in a vulnerability or incident
      let title = "Harden authentication & rate limiting";
      let pkgFix = "";
      if (b.data.vulnerability_id) {
        const v = (await cl.query<{ advisory_id: string | null; title: string; component_name: string | null; fixed_version: string | null }>(
          "select advisory_id, title, component_name, fixed_version from security.vulnerability_findings where organisation_id=$1 and id=$2",
          [p.orgId, b.data.vulnerability_id],
        )).rows[0];
        if (!v) throw notFound();
        title = `${v.advisory_id ?? "Advisory"}: ${v.title}`;
        if (v.component_name) {
          pkgFix = b.data.framework === "spring_boot"
            ? `<!-- pom.xml: upgrade ${v.component_name} to ${v.fixed_version ?? "latest patched version"} -->`
            : `# Upgrade ${v.component_name} to ${v.fixed_version ?? "latest patched version"}\npnpm up ${v.component_name}@${v.fixed_version ?? "latest"}`;
        }
      }
      const snippet = pkgFix || (b.data.framework === "spring_boot"
        ? "// Add strict method-level authorisation & rate limiting\n@PreAuthorize(\"hasRole('ADMIN')\")\n@GetMapping(\"/api/v1/admin/settings\")"
        : b.data.framework === "nextjs"
        ? "// Enforce server-side session + RBAC check before handling route\nif (!session || !['owner','admin'].includes(session.role)) return NextResponse.json({ error: 'Forbidden' }, { status: 403 });"
        : "// Apply stricter rate limit on sensitive auth/admin routes\nconst authLimiter = rateLimit({ windowMs: 15 * 60_000, max: 10, standardHeaders: true });\napp.use('/api/auth/login', authLimiter);");

      return { kind: "code_fix", title, framework: b.data.framework, snippet };
    }) });

  /** Generates an executive Weekly Security Posture Digest (Markdown + metrics, ready for email or export). */
  app.route({ method: "POST", url: `${O}/:orgId/reports/weekly-digest`, config: { access: "report.export" }, handler: async (req) =>
    scoped(c, req, "report.export", async (cl, p) => {
      const posture = await computeWorkspacePosture(cl, p);
      const orgName = (await cl.query<{ name: string }>("select name from core.organisations where id=$1", [p.orgId])).rows[0]?.name ?? "Workspace";
      const noisyRules = (await cl.query<{ rule_id: string; n: number }>(
        `select rule_id, count(*)::int as n from incidents.alerts
         where organisation_id=$1 and created_at > now() - interval '7 days'
         group by rule_id order by n desc limit 5`,
        [p.orgId],
      )).rows;

      const prevScore = posture.history.length >= 2 ? posture.history[posture.history.length - 2]?.score : null;
      const delta = prevScore !== null && prevScore !== undefined ? posture.score - prevScore : 0;
      const digestMarkdown = [
        `# Weekly Security Posture Digest — ${orgName}`,
        `Period: Past 7 days (Generated ${new Date().toISOString()})`,
        ``,
        `## Posture Score: ${posture.score}/100 (Grade ${posture.grade})${prevScore !== null ? ` · Delta: ${delta >= 0 ? "+" : ""}${delta}` : ""}`,
        `- Telemetry Coverage: ${posture.metrics.telemetry_coverage_pct}% across ${posture.metrics.total_applications} application(s)`,
        `- Open Incidents: Critical=${posture.metrics.open_incidents.critical}, High=${posture.metrics.open_incidents.high}, Medium=${posture.metrics.open_incidents.medium}`,
        `- Open Vulnerabilities: Critical=${posture.metrics.vulnerabilities.critical}, High=${posture.metrics.vulnerabilities.high}, CISA KEV=${posture.metrics.vulnerabilities.kev}`,
        `- Pending Human Approvals: ${posture.metrics.pending_response_approvals}`,
        ``,
        `## Top Triggered Rules (7d)`,
        ...(noisyRules.length ? noisyRules.map((r) => `- **${r.rule_id}**: ${r.n} alert(s)`) : ["- No rules triggered in the past 7 days."]),
        ``,
        `## Top Priorities`,
        ...(posture.recommendations.length
          ? posture.recommendations.map((r, i) => `${i + 1}. [${r.priority.toUpperCase()}] ${r.title}`)
          : ["- Maintain current controls and review integration health."]),
      ].join("\n");

      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "report.weekly_digest", targetType: "organisation", targetId: p.orgId, result: "success", requestId: req.id });
      return { organisation: orgName, score: posture.score, grade: posture.grade, delta, noisy_rules: noisyRules, markdown: digestMarkdown };
    }) });
}
