import { randomBytes } from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import * as apps from "../org/apps.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const uuid = z.string().uuid();
const DAILY_AUDIT_QUOTA = 10;
const REQUEST_TIMEOUT_MS = 8000;
const MAX_REDIRECTS = 3;

/** Returns true if an IPv4 or IPv6 address is loopback, private, link-local, CGNAT, multicast, or metadata. */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, "");
  // Unwrap IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
  const v4Mapped = ip.startsWith("::ffff:") ? ip.slice(7) : ip;
  if (net.isIPv4(v4Mapped)) {
    const parts = v4Mapped.split(".").map(Number);
    const a = parts[0] ?? 0;
    const b = parts[1] ?? 0;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a === 169 && b === 254) return true; // Link-local / cloud metadata 169.254.169.254
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 198 && (b === 18 || b === 19)) return true; // Benchmark
    if (a >= 224) return true; // Multicast / reserved
    return false;
  }
  if (net.isIPv6(ip)) {
    if (ip === "::" || ip === "::1") return true;
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true; // Unique local
    if (ip.startsWith("fe8") || ip.startsWith("fe9") || ip.startsWith("fea") || ip.startsWith("feb")) return true; // Link-local
    if (ip.startsWith("ff")) return true; // Multicast
    return false;
  }
  return true; // Unknown / unparseable -> fail closed
}

/** Validates a URL and resolves its DNS to ensure it strictly targets a public host (SSRF protection). */
export async function assertSafePublicUrl(rawUrl: string): Promise<{ url: URL; resolvedIps: string[] }> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new AppError(400, "invalid_url", "Invalid target URL");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new AppError(400, "invalid_scheme", "Only http:// and https:// URLs are permitted");
  }
  if (url.username || url.password) {
    throw new AppError(400, "invalid_url", "URL credentials are not allowed");
  }
  const host = url.hostname.toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".internal") || host.endsWith(".local")) {
    throw new AppError(400, "ssrf_blocked", "Local or internal hostnames are blocked");
  }
  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) throw new AppError(400, "ssrf_blocked", "Private or reserved IP addresses are blocked");
    return { url, resolvedIps: [host] };
  }
  let records: { address: string }[];
  try {
    records = await dns.lookup(host, { all: true });
  } catch {
    throw new AppError(400, "dns_failed", `Could not resolve hostname ${host}`);
  }
  if (!records.length) throw new AppError(400, "dns_failed", "Hostname resolved to no addresses");
  for (const r of records) {
    if (isPrivateOrReservedIp(r.address)) {
      throw new AppError(400, "ssrf_blocked", "Target resolves to a private or reserved network address");
    }
  }
  return { url, resolvedIps: records.map((r) => r.address) };
}

async function safeFetch(rawUrl: string): Promise<{ finalUrl: string; status: number; headers: Headers; bodySnippet: string; redirects: number }> {
  let current = rawUrl;
  let redirects = 0;
  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    await assertSafePublicUrl(current);
    const r = await fetch(current, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      headers: { "user-agent": "SentinelAI-WebAudit/2.0 (non-intrusive security header check)" },
    });
    if (r.status >= 300 && r.status < 400 && r.headers.get("location")) {
      redirects++;
      current = new URL(r.headers.get("location")!, current).toString();
      continue;
    }
    const text = (await r.text()).slice(0, 65536);
    return { finalUrl: current, status: r.status, headers: r.headers, bodySnippet: text, redirects };
  }
  throw new AppError(400, "too_many_redirects", "Target exceeded maximum safe redirect hops");
}

function inspectTls(hostname: string, port = 443): Promise<{ valid: boolean; expiresAt: string | null; daysRemaining: number | null; error?: string }> {
  return new Promise((resolve) => {
    const socket = tls.connect({ host: hostname, port, servername: hostname, rejectUnauthorized: false, timeout: 6000 }, () => {
      const cert = socket.getPeerCertificate();
      const authorized = socket.authorized;
      socket.end();
      if (!cert || !cert.valid_to) return resolve({ valid: false, expiresAt: null, daysRemaining: null, error: "No peer certificate" });
      const exp = new Date(cert.valid_to);
      const days = Math.floor((exp.getTime() - Date.now()) / 86400000);
      resolve({ valid: authorized && days > 0, expiresAt: exp.toISOString(), daysRemaining: days });
    });
    socket.on("error", (err) => resolve({ valid: false, expiresAt: null, daysRemaining: null, error: err.message }));
    socket.on("timeout", () => { socket.destroy(); resolve({ valid: false, expiresAt: null, daysRemaining: null, error: "TLS handshake timeout" }); });
  });
}

interface FindingDraft {
  check_code: string;
  title: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  evidence: string;
  remediation: string;
}

export function evaluateSecurityHeaders(headers: Headers, finalUrl: string, tlsInfo: { valid: boolean; daysRemaining: number | null } | null): FindingDraft[] {
  const findings: FindingDraft[] = [];
  const isHttps = finalUrl.startsWith("https://");
  if (!isHttps) {
    findings.push({
      check_code: "HTTPS_MISSING", title: "Application is not served over HTTPS", severity: "high",
      evidence: `Final URL resolved to ${finalUrl}`, remediation: "Enforce HTTPS and redirect all HTTP traffic to HTTPS with a 301/308 redirect.",
    });
  }
  if (tlsInfo) {
    if (!tlsInfo.valid) {
      findings.push({
        check_code: "TLS_INVALID", title: "TLS certificate failed validation", severity: "critical",
        evidence: "Peer TLS certificate is untrusted, expired, or mismatched.", remediation: "Install a valid CA-signed TLS certificate matching the hostname.",
      });
    } else if (tlsInfo.daysRemaining !== null && tlsInfo.daysRemaining <= 21) {
      findings.push({
        check_code: "TLS_EXPIRING_SOON", title: `TLS certificate expires in ${tlsInfo.daysRemaining} days`, severity: "medium",
        evidence: `Certificate expires in ${tlsInfo.daysRemaining} days.`, remediation: "Renew the TLS certificate before expiry or enable automated renewal.",
      });
    }
  }
  if (isHttps && !headers.get("strict-transport-security")) {
    findings.push({
      check_code: "HSTS_MISSING", title: "Missing Strict-Transport-Security (HSTS) header", severity: "medium",
      evidence: "No Strict-Transport-Security header returned on HTTPS response.", remediation: "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
    });
  }
  const csp = headers.get("content-security-policy");
  if (!csp) {
    findings.push({
      check_code: "CSP_MISSING", title: "Missing Content-Security-Policy header", severity: "medium",
      evidence: "No Content-Security-Policy header present.", remediation: "Define a strict Content-Security-Policy restricting script, object, and frame sources.",
    });
  }
  if (headers.get("x-content-type-options")?.toLowerCase() !== "nosniff") {
    findings.push({
      check_code: "XCTO_MISSING", title: "Missing X-Content-Type-Options: nosniff", severity: "low",
      evidence: `Observed value: ${headers.get("x-content-type-options") ?? "none"}`, remediation: "Set `X-Content-Type-Options: nosniff` on all responses.",
    });
  }
  if (!headers.get("referrer-policy")) {
    findings.push({
      check_code: "REFERRER_POLICY_MISSING", title: "Missing Referrer-Policy header", severity: "low",
      evidence: "No Referrer-Policy header present.", remediation: "Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
    });
  }
  if (!headers.get("permissions-policy")) {
    findings.push({
      check_code: "PERMISSIONS_POLICY_MISSING", title: "Missing Permissions-Policy header", severity: "info",
      evidence: "No Permissions-Policy header present.", remediation: "Set a Permissions-Policy disabling unused browser features (camera, microphone, geolocation).",
    });
  }
  const xfo = headers.get("x-frame-options");
  const hasFrameAncestors = Boolean(csp && /frame-ancestors\s+/i.test(csp));
  if (!xfo && !hasFrameAncestors) {
    findings.push({
      check_code: "CLICKJACKING_UNPROTECTED", title: "Missing clickjacking protection", severity: "medium",
      evidence: "Neither X-Frame-Options nor CSP frame-ancestors is configured.", remediation: "Set `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'`.",
    });
  }
  const acao = headers.get("access-control-allow-origin");
  const acac = headers.get("access-control-allow-credentials");
  if (acao === "*" && acac?.toLowerCase() === "true") {
    findings.push({
      check_code: "CORS_WILDCARD_CREDENTIALS", title: "Insecure CORS wildcard with credentials", severity: "high",
      evidence: "Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true.", remediation: "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
    });
  }
  const setCookie = headers.get("set-cookie");
  if (setCookie) {
    const lower = setCookie.toLowerCase();
    const missing: string[] = [];
    if (isHttps && !lower.includes("secure")) missing.push("Secure");
    if (!lower.includes("httponly")) missing.push("HttpOnly");
    if (!lower.includes("samesite=")) missing.push("SameSite");
    if (missing.length) {
      findings.push({
        check_code: "COOKIE_FLAGS_WEAK", title: `Observable cookie missing ${missing.join(", ")} attribute(s)`, severity: "medium",
        evidence: `Set-Cookie header lacked: ${missing.join(", ")} (cookie value redacted).`, remediation: "Set Secure, HttpOnly, and SameSite=Lax/Strict on session cookies.",
      });
    }
  }
  if (headers.get("x-powered-by")) {
    findings.push({
      check_code: "SERVER_BANNER_EXPOSED", title: "Technology fingerprint exposed via X-Powered-By", severity: "info",
      evidence: `X-Powered-By: ${headers.get("x-powered-by")}`, remediation: "Disable the X-Powered-By response header to reduce fingerprinting.",
    });
  }
  return findings;
}

export function registerWebSecurityRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  /** Central Asset Inventory across apps, envs, integrations, repos, and web domains. */
  app.route({ method: "GET", url: `${O}/:orgId/assets`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const appRows = (await cl.query<{ id: string; name: string; criticality: string; env_count: number; integration_count: number; repo_count: number; domain_count: number; open_incidents: number; open_vulns: number }>(
        `select a.id, a.name, a.criticality,
                (select count(*)::int from core.environments e where e.organisation_id=a.organisation_id and e.application_id=a.id) as env_count,
                (select count(*)::int from core.integrations i where i.organisation_id=a.organisation_id and i.application_id=a.id) as integration_count,
                (select count(*)::int from security.repositories r where r.organisation_id=a.organisation_id and r.application_id=a.id) as repo_count,
                (select count(*)::int from security.web_assets w where w.organisation_id=a.organisation_id and w.application_id=a.id) as domain_count,
                (select count(*)::int from incidents.incidents inc where inc.organisation_id=a.organisation_id and inc.application_id=a.id and inc.status in ('open','investigating')) as open_incidents,
                (select count(*)::int from security.vulnerability_findings vf join security.repositories r on r.id=vf.repository_id where vf.organisation_id=a.organisation_id and r.application_id=a.id and vf.status in ('open','in_progress')) as open_vulns
         from core.applications a where a.organisation_id=$1 order by a.created_at desc`,
        [p.orgId],
      )).rows;
      const visible = [];
      for (const a of appRows) if (await apps.hasAppAccess(cl, p, a.id)) visible.push(a);
      return {
        applications: visible,
        summary: {
          total_applications: visible.length,
          with_telemetry: visible.filter((a) => a.integration_count > 0).length,
          with_repositories: visible.filter((a) => a.repo_count > 0).length,
          with_web_assets: visible.filter((a) => a.domain_count > 0).length,
        },
      };
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/web-assets`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const rows = (await cl.query<{
        id: string; application_id: string; application_name: string; hostname: string; base_url: string;
        verification_method: string; verification_token: string; verified_at: string | null;
        last_audit_at: string | null; last_audit_status: string | null; open_findings: number;
      }>(
        `select w.id, w.application_id, a.name as application_name, w.hostname, w.base_url,
                w.verification_method, w.verification_token, w.verified_at, w.last_audit_at, w.last_audit_status,
                (select count(*)::int from security.web_findings wf where wf.organisation_id=w.organisation_id and wf.web_asset_id=w.id and wf.status='open') as open_findings
         from security.web_assets w
         join core.applications a on a.organisation_id=w.organisation_id and a.id=w.application_id
         where w.organisation_id=$1 order by w.created_at desc`,
        [p.orgId],
      )).rows;
      const visible = [];
      for (const r of rows) if (await apps.hasAppAccess(cl, p, r.application_id)) visible.push(r);
      return { web_assets: visible };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/web-assets`, config: { access: "application.manage" }, handler: async (req, reply) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const b = z.object({
        application_id: uuid,
        base_url: z.string().url().max(300),
        verification_method: z.enum(["http_well_known", "dns_txt"]).default("http_well_known"),
      }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Valid application_id and base_url required");
      if (!(await apps.hasAppAccess(cl, p, b.data.application_id))) throw notFound();
      const { url } = await assertSafePublicUrl(b.data.base_url);
      const token = `sentinel-verify=${randomBytes(16).toString("hex")}`;
      const ins = await cl.query(
        `insert into security.web_assets (organisation_id,application_id,hostname,base_url,verification_method,verification_token,created_by)
         values ($1,$2,$3,$4,$5,$6,$7)
         on conflict (organisation_id, hostname) do update set base_url=excluded.base_url, verification_method=excluded.verification_method, updated_at=now()
         returning id, application_id, hostname, base_url, verification_method, verification_token, verified_at`,
        [p.orgId, b.data.application_id, url.hostname.toLowerCase(), url.origin, b.data.verification_method, token, p.userId],
      );
      await writeAudit(cl, {
        orgId: p.orgId, actorId: p.userId, action: "web_asset.register", targetType: "web_asset", targetId: ins.rows[0].id,
        result: "success", requestId: req.id, metadata: { hostname: url.hostname },
      });
      return reply.code(201).send(ins.rows[0]);
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/web-assets/:assetId/verify`, config: { access: "application.manage" }, handler: async (req) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const assetId = uuid.safeParse((req.params as { assetId: string }).assetId);
      if (!assetId.success) throw notFound();
      const row = (await cl.query<{ id: string; application_id: string; hostname: string; base_url: string; verification_method: string; verification_token: string }>(
        "select id,application_id,hostname,base_url,verification_method,verification_token from security.web_assets where organisation_id=$1 and id=$2",
        [p.orgId, assetId.data],
      )).rows[0];
      if (!row || !(await apps.hasAppAccess(cl, p, row.application_id))) throw notFound();

      let verified = false;
      if (row.verification_method === "dns_txt") {
        try {
          const txt = await dns.resolveTxt(`_sentinel-verify.${row.hostname}`);
          verified = txt.flat().some((v) => v.includes(row.verification_token));
        } catch { verified = false; }
      } else {
        try {
          const res = await safeFetch(`${row.base_url}/.well-known/sentinel-verify.txt`);
          verified = res.status >= 200 && res.status < 300 && res.bodySnippet.includes(row.verification_token);
        } catch { verified = false; }
      }
      if (!verified) {
        throw new AppError(422, "verification_failed", `Ownership token not found via ${row.verification_method}. Place "${row.verification_token}" at ${row.verification_method === "dns_txt" ? `TXT _sentinel-verify.${row.hostname}` : `${row.base_url}/.well-known/sentinel-verify.txt`}.`);
      }
      await cl.query("update security.web_assets set verified_at=now(), updated_at=now() where organisation_id=$1 and id=$2", [p.orgId, row.id]);
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "web_asset.verify", targetType: "web_asset", targetId: row.id, result: "success", requestId: req.id });
      return { verified: true, hostname: row.hostname };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/web-assets/:assetId/audit`, config: { access: "application.manage" }, handler: async (req, reply) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const assetId = uuid.safeParse((req.params as { assetId: string }).assetId);
      if (!assetId.success) throw notFound();
      const row = (await cl.query<{ id: string; application_id: string; hostname: string; base_url: string; verified_at: string | null }>(
        "select id,application_id,hostname,base_url,verified_at from security.web_assets where organisation_id=$1 and id=$2",
        [p.orgId, assetId.data],
      )).rows[0];
      if (!row || !(await apps.hasAppAccess(cl, p, row.application_id))) throw notFound();
      if (!row.verified_at) {
        throw new AppError(403, "ownership_unverified", "Domain ownership must be verified before initiating a security audit.");
      }
      const quota = (await cl.query<{ n: number }>(
        "select count(*)::int as n from security.web_audits where organisation_id=$1 and created_at > now() - interval '24 hours'",
        [p.orgId],
      )).rows[0]?.n ?? 0;
      if (quota >= DAILY_AUDIT_QUOTA) {
        throw new AppError(429, "audit_quota_exceeded", `Daily web security audit quota (${DAILY_AUDIT_QUOTA}/day) reached.`);
      }

      const res = await safeFetch(row.base_url);
      const finalParsed = new URL(res.finalUrl);
      const tlsInfo = finalParsed.protocol === "https:" ? await inspectTls(finalParsed.hostname, finalParsed.port ? Number(finalParsed.port) : 443) : null;
      const findings = evaluateSecurityHeaders(res.headers, res.finalUrl, tlsInfo);

      const audit = (await cl.query<{ id: string }>(
        `insert into security.web_audits (organisation_id,web_asset_id,status,http_status,https_enforced,tls_valid,tls_expires_at,tls_days_remaining,summary,triggered_by)
         values ($1,$2,'completed',$3,$4,$5,$6,$7,$8,$9) returning id`,
        [p.orgId, row.id, res.status, finalParsed.protocol === "https:", tlsInfo?.valid ?? null, tlsInfo?.expiresAt ?? null, tlsInfo?.daysRemaining ?? null, JSON.stringify({ redirects: res.redirects, findings_count: findings.length }), p.userId],
      )).rows[0]!;

      await cl.query("update security.web_findings set status='resolved' where organisation_id=$1 and web_asset_id=$2 and status='open'", [p.orgId, row.id]);
      for (const f of findings) {
        await cl.query(
          `insert into security.web_findings (organisation_id,web_asset_id,audit_id,check_code,title,severity,evidence,remediation)
           values ($1,$2,$3,$4,$5,$6,$7,$8)`,
          [p.orgId, row.id, audit.id, f.check_code, f.title, f.severity, f.evidence, f.remediation],
        );
      }
      await cl.query("update security.web_assets set last_audit_at=now(), last_audit_status='completed', updated_at=now() where organisation_id=$1 and id=$2", [p.orgId, row.id]);
      await writeAudit(cl, {
        orgId: p.orgId, actorId: p.userId, action: "web_asset.audit", targetType: "web_asset", targetId: row.id,
        result: "success", requestId: req.id, metadata: { audit_id: audit.id, findings: findings.length },
      });
      return reply.code(201).send({ audit_id: audit.id, http_status: res.status, https_enforced: finalParsed.protocol === "https:", tls: tlsInfo, findings_count: findings.length });
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/web-findings`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const rows = (await cl.query<{
        id: string; web_asset_id: string; hostname: string; application_id: string; check_code: string;
        title: string; severity: string; status: string; evidence: string | null; remediation: string | null; created_at: string;
      }>(
        `select wf.id, wf.web_asset_id, w.hostname, w.application_id, wf.check_code, wf.title, wf.severity, wf.status, wf.evidence, wf.remediation, wf.created_at
         from security.web_findings wf
         join security.web_assets w on w.organisation_id=wf.organisation_id and w.id=wf.web_asset_id
         where wf.organisation_id=$1 and wf.status='open'
         order by case wf.severity when 'critical' then 1 when 'high' then 2 when 'medium' then 3 when 'low' then 4 else 5 end, wf.created_at desc
         limit 200`,
        [p.orgId],
      )).rows;
      const visible = [];
      for (const r of rows) if (await apps.hasAppAccess(cl, p, r.application_id)) visible.push(r);
      return { findings: visible };
    }) });

  /** Shadow-API & Endpoint Discovery catalog derived from observed security telemetry. */
  app.route({ method: "GET", url: `${O}/:orgId/api-discovery`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const allApps = await apps.listApps(cl, p);
      const appIds = allApps.map((a: { id: string }) => a.id);
      if (appIds.length === 0) return { endpoints: [] };
      const rows = (await cl.query<{
        application_id: string; application_name: string; endpoint: string; method: string;
        total_events: number; auth_denials: number; rate_limits: number; server_errors: number; last_seen: string;
      }>(
        `select e.application_id, a.name as application_name,
                e.resource_id as endpoint,
                coalesce(e.attributes->>'method', 'ANY') as method,
                count(*)::int as total_events,
                count(*) filter (where e.event_type in ('authentication.failure','authorization.denied','api.access_denied','api.restricted_endpoint_access'))::int as auth_denials,
                count(*) filter (where e.event_type = 'api.rate_limit_exceeded')::int as rate_limits,
                count(*) filter (where e.event_type = 'api.error_spike')::int as server_errors,
                max(e.occurred_at)::text as last_seen
         from telemetry.security_events e
         join core.applications a on a.organisation_id=e.organisation_id and a.id=e.application_id
         where e.organisation_id=$1 and e.application_id = any($2::uuid[])
           and e.resource_id is not null and e.resource_id like '/%'
         group by e.application_id, a.name, e.resource_id, coalesce(e.attributes->>'method', 'ANY')
         order by total_events desc limit 100`,
        [p.orgId, appIds],
      )).rows;
      return { endpoints: rows };
    }) });
}
