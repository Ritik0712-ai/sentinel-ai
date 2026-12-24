import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import { sanitizeFindingText } from "./vulnerabilities.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const uuid = z.string().uuid();
const SENSITIVE_KEY_RE = /(SECRET|PASSWORD|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|DATABASE_URL|ACCESS_KEY)/i;
const RISKY_PORTS = new Set([22, 2375, 2376, 3306, 5432, 6379, 27017]);

const scanSchema = z.object({
  image_ref: z.string().min(2).max(200),
  container_name: z.string().max(120).optional().nullable(),
  trivy_available: z.boolean().default(false),
  authorization_attested: z.literal(true),
  config: z.object({
    privileged: z.boolean().default(false),
    user: z.string().max(80).default(""),
    host_network: z.boolean().default(false),
    host_pid: z.boolean().default(false),
    mounts: z.array(z.string().max(300)).max(80).default([]),
    exposed_ports: z.array(z.number().int().min(1).max(65535)).max(60).default([]),
    env_keys: z.array(z.string().max(200)).max(120).default([]),
  }).strict(),
  trivy_vulnerabilities: z.array(z.object({
    vulnerability_id: z.string().min(3).max(80),
    pkg_name: z.string().min(1).max(160),
    installed_version: z.string().max(80).default("unknown"),
    fixed_version: z.string().max(80).optional().nullable(),
    severity: z.enum(["low", "medium", "high", "critical"]),
    title: z.string().max(260).optional(),
  }).strict()).max(150).default([]),
  sbom_count: z.number().int().min(0).max(10000).default(0),
}).strict();

/** Strips any accidental KEY=VALUE suffix so raw env values are never persisted. */
export function sanitizeEnvKeyNames(keys: string[]): string[] {
  return [...new Set(keys.map((raw) => raw.split("=")[0]?.trim() ?? "").filter(Boolean))].slice(0, 120);
}

export function registerContainerSecurityRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  app.route({
    method: "GET",
    url: `${O}/:orgId/containers/overview`,
    config: { access: "application.read" },
    handler: async (req) =>
      scoped(c, req, "application.read", async (cl, p) => {
        const scans = (await cl.query(
          `select * from security.container_scans where organisation_id=$1 order by created_at desc limit 30`,
          [p.orgId],
        )).rows;
        const findings = (await cl.query(
          `select * from security.container_findings where organisation_id=$1
            order by case severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end, created_at desc limit 100`,
          [p.orgId],
        )).rows;
        return {
          scans,
          findings,
          summary: {
            scans: scans.length,
            privileged_containers: scans.filter((s) => s.privileged).length,
            docker_sock_exposed: scans.filter((s) => s.docker_sock_mounted).length,
            open_findings: findings.filter((f) => f.status === "open").length,
          },
        };
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/containers/scans`,
    config: { access: "application.manage" },
    handler: async (req, reply) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const parsed = scanSchema.safeParse(req.body);
        if (!parsed.success) throw new AppError(400, "invalid_body", "Valid container scan metadata and authorization_attested=true required.");
        const d = parsed.data;
        const envKeys = sanitizeEnvKeyNames(d.config.env_keys);
        const runsAsRoot = !d.config.user || d.config.user === "0" || d.config.user.toLowerCase() === "root";
        const dockerSockMounted = d.config.mounts.some((m) => m.includes("docker.sock"));
        const findings: Array<{ category: "config" | "vulnerability" | "exposure" | "secret_risk"; code: string; title: string; severity: "low" | "medium" | "high" | "critical"; evidence: string; remediation: string }> = [];

        if (d.config.privileged) {
          findings.push({
            category: "config", code: "CNT-PRIVILEGED", title: "Container runs in privileged mode", severity: "critical",
            evidence: "HostConfig.Privileged=true", remediation: "Disable --privileged and grant only strictly required Linux capabilities.",
          });
        }
        if (dockerSockMounted) {
          findings.push({
            category: "config", code: "CNT-DOCKER-SOCK", title: "Docker socket (/var/run/docker.sock) is mounted into container", severity: "critical",
            evidence: "Mount references docker.sock", remediation: "Remove Docker socket mount to prevent host container-escape privileges.",
          });
        }
        if (d.config.host_network || d.config.host_pid) {
          findings.push({
            category: "config", code: "CNT-HOST-NS", title: "Container shares host network or PID namespace", severity: "high",
            evidence: `host_network=${d.config.host_network}, host_pid=${d.config.host_pid}`, remediation: "Use isolated bridge networking and container PID namespace.",
          });
        }
        if (runsAsRoot) {
          findings.push({
            category: "config", code: "CNT-ROOT-USER", title: "Container runs as root (UID 0)", severity: "medium",
            evidence: `user=${d.config.user || "default(root)"}`, remediation: "Set a non-root USER instruction in the Dockerfile.",
          });
        }
        const riskyPorts = d.config.exposed_ports.filter((port) => RISKY_PORTS.has(port));
        if (riskyPorts.length > 0) {
          findings.push({
            category: "exposure", code: "CNT-RISKY-PORTS", title: `Sensitive service port(s) exposed: ${riskyPorts.join(", ")}`, severity: "high",
            evidence: `exposed_ports=${riskyPorts.join(",")}`, remediation: "Bind database/daemon ports to internal networks or loopback only.",
          });
        }
        const sensitiveEnvKeys = envKeys.filter((k) => SENSITIVE_KEY_RE.test(k));
        if (sensitiveEnvKeys.length > 0) {
          findings.push({
            category: "secret_risk", code: "CNT-SENSITIVE-ENV-KEYS", title: `${sensitiveEnvKeys.length} sensitive environment variable key name(s) detected`, severity: "medium",
            evidence: `Key names only (values stripped): ${sensitiveEnvKeys.join(", ")}`, remediation: "Move secrets to a dedicated secret manager or mounted read-only secret files.",
          });
        }
        for (const v of d.trivy_vulnerabilities) {
          findings.push({
            category: "vulnerability",
            code: v.vulnerability_id,
            title: sanitizeFindingText(v.title || `${v.vulnerability_id} in ${v.pkg_name}`, 260) ?? v.vulnerability_id,
            severity: v.severity,
            evidence: `${v.pkg_name}@${v.installed_version}`,
            remediation: v.fixed_version ? `Upgrade ${v.pkg_name} to ${v.fixed_version} and rebuild image.` : `Rebuild base image and track upstream fix for ${v.vulnerability_id}.`,
          });
        }

        const sIns = await cl.query<{ id: string }>(
          `insert into security.container_scans (
             organisation_id, image_ref, container_name, scanner_used, trivy_available,
             privileged, runs_as_root, host_network, docker_sock_mounted, sbom_count,
             findings_count, exposed_ports, env_key_names, triggered_by
           ) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13::jsonb,$14) returning id`,
          [
            p.orgId, d.image_ref, d.container_name ?? null, d.trivy_available ? "config+trivy" : "config_only", d.trivy_available,
            d.config.privileged, runsAsRoot, d.config.host_network, dockerSockMounted, d.sbom_count,
            findings.length, JSON.stringify(d.config.exposed_ports), JSON.stringify(envKeys), p.userId,
          ],
        );
        const scanId = sIns.rows[0]!.id;
        for (const f of findings) {
          await cl.query(
            `insert into security.container_findings (organisation_id, scan_id, image_ref, category, check_code, title, severity, status, evidence, remediation)
             values ($1,$2,$3,$4,$5,$6,$7,'open',$8,$9)`,
            [p.orgId, scanId, d.image_ref, f.category, f.code, f.title, f.severity, sanitizeFindingText(f.evidence, 800), sanitizeFindingText(f.remediation, 800) ?? f.remediation],
          );
        }
        await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "container.scan.ingest", targetType: "container_scan", targetId: scanId, result: "success", requestId: req.id, metadata: { image_ref: d.image_ref, findings: findings.length } });
        return reply.code(201).send({ scan_id: scanId, findings_count: findings.length, env_keys_stored: envKeys, recommendation_only: true });
      }),
  });

  app.route({
    method: "PATCH",
    url: `${O}/:orgId/containers/findings/:id`,
    config: { access: "application.manage" },
    handler: async (req) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const id = uuid.safeParse((req.params as { id: string }).id);
        const b = z.object({ status: z.enum(["open", "acknowledged", "resolved", "accepted_risk"]) }).strict().safeParse(req.body);
        if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid finding update");
        const upd = await cl.query(`update security.container_findings set status=$3 where organisation_id=$1 and id=$2 returning *`, [p.orgId, id.data, b.data.status]);
        if (!upd.rows[0]) throw notFound();
        return upd.rows[0];
      }),
  });
}
