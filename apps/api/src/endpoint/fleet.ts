import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const uuid = z.string().uuid();

export function registerFleetRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  app.route({
    method: "GET",
    url: `${O}/:orgId/fleet/overview`,
    config: { access: "application.read" },
    handler: async (req) =>
      scoped(c, req, "application.read", async (cl, p) => {
        const q = req.query as { os_family?: string; group_id?: string };
        const osFilter = q.os_family && ["macos", "linux", "windows"].includes(q.os_family) ? q.os_family : null;
        const groupFilter = q.group_id && uuid.safeParse(q.group_id).success ? q.group_id : null;

        const params: unknown[] = [p.orgId];
        const clauses = ["d.organisation_id=$1"];
        if (osFilter) { params.push(osFilter); clauses.push(`d.os_family=$${params.length}`); }
        if (groupFilter) {
          params.push(groupFilter);
          clauses.push(`exists (select 1 from endpoint.device_group_members gm where gm.organisation_id=d.organisation_id and gm.device_id=d.id and gm.group_id=$${params.length})`);
        }

        const devicesRes = await cl.query<{
          id: string; hostname: string; display_name: string; os_family: string; os_version: string | null;
          agent_version: string | null; status: string; last_heartbeat_at: string | null;
          open_findings: number; critical_high: number;
          latest_doctor_score: number | null; latest_doctor_coverage: number | null;
        }>(
          `select d.id, d.hostname, d.display_name, d.os_family, d.os_version, d.agent_version, d.status, d.last_heartbeat_at,
                  (select count(*)::int from endpoint.os_findings f where f.organisation_id=d.organisation_id and f.device_id=d.id and f.status in ('open','acknowledged')) as open_findings,
                  (select count(*)::int from endpoint.os_findings f where f.organisation_id=d.organisation_id and f.device_id=d.id and f.status in ('open','acknowledged') and f.severity in ('critical','high')) as critical_high,
                  (select dr.score from endpoint.doctor_runs dr where dr.organisation_id=d.organisation_id and dr.device_id=d.id order by dr.created_at desc limit 1) as latest_doctor_score,
                  (select dr.coverage_pct from endpoint.doctor_runs dr where dr.organisation_id=d.organisation_id and dr.device_id=d.id order by dr.created_at desc limit 1) as latest_doctor_coverage
             from endpoint.devices d
            where ${clauses.join(" and ")}
            order by d.display_name asc`,
          params,
        );

        const nowMs = Date.now();
        const devices = devicesRes.rows.map((d) => {
          const lastMs = d.last_heartbeat_at ? new Date(d.last_heartbeat_at).getTime() : 0;
          const isOffline = d.status === "offline" || (d.last_heartbeat_at !== null && nowMs - lastMs > 15 * 60 * 1000);
          return { ...d, is_offline: isOffline };
        });

        const groupsRes = await cl.query(
          `select g.*,
                  (select count(*)::int from endpoint.device_group_members gm where gm.organisation_id=g.organisation_id and gm.group_id=g.id) as device_count
             from endpoint.device_groups g where g.organisation_id=$1 order by g.name asc`,
          [p.orgId],
        );

        const versionMap = new Map<string, number>();
        for (const d of devices) {
          const v = d.agent_version || "unreported";
          versionMap.set(v, (versionMap.get(v) ?? 0) + 1);
        }

        const severityRes = await cl.query<{ severity: string; status: string; n: number }>(
          `select severity, status, count(*)::int as n from endpoint.os_findings where organisation_id=$1 group by severity, status`,
          [p.orgId],
        );

        const grantsRes = await cl.query(
          `select g.id, g.device_id, d.display_name as device_name, g.user_id, g.permission, g.created_at
             from endpoint.device_access_grants g
             join endpoint.devices d on d.organisation_id=g.organisation_id and d.id=g.device_id
            where g.organisation_id=$1 order by g.created_at desc`,
          [p.orgId],
        );

        return {
          devices,
          groups: groupsRes.rows,
          access_grants: grantsRes.rows,
          agent_versions: [...versionMap.entries()].map(([version, count]) => ({ version, count })),
          finding_breakdown: severityRes.rows,
          summary: {
            total_devices: devices.length,
            offline_devices: devices.filter((d) => d.is_offline).length,
            groups_count: groupsRes.rows.length,
            open_findings: devices.reduce((acc, d) => acc + d.open_findings, 0),
          },
          remote_exec_disabled: true,
        };
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/fleet/groups`,
    config: { access: "application.manage" },
    handler: async (req, reply) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const b = z.object({
          name: z.string().min(2).max(80),
          description: z.string().max(240).optional(),
          monitoring_interval_sec: z.number().int().min(30).max(3600).default(60),
          offline_threshold_minutes: z.number().int().min(5).max(1440).default(15),
          notify_min_severity: z.enum(["low", "medium", "high", "critical"]).default("medium"),
        }).strict().safeParse(req.body);
        if (!b.success) throw new AppError(400, "invalid_body", "Invalid device group policy");
        const ins = await cl.query(
          `insert into endpoint.device_groups (organisation_id, name, description, monitoring_interval_sec, offline_threshold_minutes, notify_min_severity, created_by)
           values ($1,$2,$3,$4,$5,$6,$7) returning *`,
          [p.orgId, b.data.name.trim(), b.data.description ?? null, b.data.monitoring_interval_sec, b.data.offline_threshold_minutes, b.data.notify_min_severity, p.userId],
        );
        await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "fleet.group.create", targetType: "device_group", targetId: ins.rows[0].id, result: "success", requestId: req.id });
        return reply.code(201).send(ins.rows[0]);
      }),
  });

  app.route({
    method: "PATCH",
    url: `${O}/:orgId/fleet/groups/:groupId`,
    config: { access: "application.manage" },
    handler: async (req) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const gid = uuid.safeParse((req.params as { groupId: string }).groupId);
        const b = z.object({
          monitoring_interval_sec: z.number().int().min(30).max(3600).optional(),
          offline_threshold_minutes: z.number().int().min(5).max(1440).optional(),
          notify_min_severity: z.enum(["low", "medium", "high", "critical"]).optional(),
        }).strict().safeParse(req.body);
        if (!gid.success || !b.success) throw new AppError(400, "invalid_body", "Invalid group update");
        const upd = await cl.query(
          `update endpoint.device_groups
              set monitoring_interval_sec=coalesce($3, monitoring_interval_sec),
                  offline_threshold_minutes=coalesce($4, offline_threshold_minutes),
                  notify_min_severity=coalesce($5, notify_min_severity),
                  updated_at=now()
            where organisation_id=$1 and id=$2 returning *`,
          [p.orgId, gid.data, b.data.monitoring_interval_sec ?? null, b.data.offline_threshold_minutes ?? null, b.data.notify_min_severity ?? null],
        );
        if (!upd.rows[0]) throw notFound();
        return upd.rows[0];
      }),
  });

  app.route({
    method: "DELETE",
    url: `${O}/:orgId/fleet/groups/:groupId`,
    config: { access: "application.manage" },
    handler: async (req, reply) => {
      await scoped(c, req, "application.manage", async (cl, p) => {
        const gid = uuid.safeParse((req.params as { groupId: string }).groupId);
        if (!gid.success) throw notFound();
        await cl.query(`delete from endpoint.device_groups where organisation_id=$1 and id=$2`, [p.orgId, gid.data]);
      });
      return reply.code(204).send();
    },
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/fleet/groups/:groupId/devices`,
    config: { access: "application.manage" },
    handler: async (req, reply) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const gid = uuid.safeParse((req.params as { groupId: string }).groupId);
        const b = z.object({ device_id: uuid }).strict().safeParse(req.body);
        if (!gid.success || !b.success) throw new AppError(400, "invalid_body", "Invalid device assignment");
        const okG = (await cl.query("select id from endpoint.device_groups where organisation_id=$1 and id=$2", [p.orgId, gid.data])).rows[0];
        const okD = (await cl.query("select id from endpoint.devices where organisation_id=$1 and id=$2", [p.orgId, b.data.device_id])).rows[0];
        if (!okG || !okD) throw notFound();
        await cl.query(
          `insert into endpoint.device_group_members (organisation_id, group_id, device_id) values ($1,$2,$3) on conflict do nothing`,
          [p.orgId, gid.data, b.data.device_id],
        );
        return reply.code(201).send({ ok: true });
      }),
  });

  app.route({
    method: "DELETE",
    url: `${O}/:orgId/fleet/groups/:groupId/devices/:deviceId`,
    config: { access: "application.manage" },
    handler: async (req, reply) => {
      await scoped(c, req, "application.manage", async (cl, p) => {
        const pr = req.params as { groupId: string; deviceId: string };
        const gid = uuid.safeParse(pr.groupId);
        const did = uuid.safeParse(pr.deviceId);
        if (!gid.success || !did.success) throw notFound();
        await cl.query(`delete from endpoint.device_group_members where organisation_id=$1 and group_id=$2 and device_id=$3`, [p.orgId, gid.data, did.data]);
      });
      return reply.code(204).send();
    },
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/fleet/access-grants`,
    config: { access: "membership.manage" },
    handler: async (req, reply) =>
      scoped(c, req, "membership.manage", async (cl, p) => {
        const b = z.object({ device_id: uuid, user_id: z.string().min(1).max(120), permission: z.enum(["read", "triage"]).default("read") }).strict().safeParse(req.body);
        if (!b.success) throw new AppError(400, "invalid_body", "Invalid device grant");
        const okD = (await cl.query("select id from endpoint.devices where organisation_id=$1 and id=$2", [p.orgId, b.data.device_id])).rows[0];
        if (!okD) throw notFound();
        const ins = await cl.query(
          `insert into endpoint.device_access_grants (organisation_id, device_id, user_id, permission, granted_by)
           values ($1,$2,$3,$4,$5)
           on conflict (organisation_id, device_id, user_id) do update set permission=excluded.permission
           returning *`,
          [p.orgId, b.data.device_id, b.data.user_id, b.data.permission, p.userId],
        );
        return reply.code(201).send(ins.rows[0]);
      }),
  });

  app.route({
    method: "DELETE",
    url: `${O}/:orgId/fleet/access-grants/:grantId`,
    config: { access: "membership.manage" },
    handler: async (req, reply) => {
      await scoped(c, req, "membership.manage", async (cl, p) => {
        const id = uuid.safeParse((req.params as { grantId: string }).grantId);
        if (!id.success) throw notFound();
        await cl.query(`delete from endpoint.device_access_grants where organisation_id=$1 and id=$2`, [p.orgId, id.data]);
      });
      return reply.code(204).send();
    },
  });

  /** Unified 6-Domain Security Overview combining Endpoints, Applications, Web, Supply Chain, Containers, and Cloud. */
  app.route({
    method: "GET",
    url: `${O}/:orgId/unified-overview`,
    config: { access: "application.read" },
    handler: async (req) =>
      scoped(c, req, "application.read", async (cl, p) => {
        const ep = (await cl.query<{ devices: number; findings: number; crit: number }>(
          `select (select count(*)::int from endpoint.devices where organisation_id=$1) as devices,
                  (select count(*)::int from endpoint.os_findings where organisation_id=$1 and status in ('open','acknowledged')) as findings,
                  (select count(*)::int from endpoint.os_findings where organisation_id=$1 and status in ('open','acknowledged') and severity in ('critical','high')) as crit`,
          [p.orgId],
        )).rows[0]!;
        const inc = (await cl.query<{ open: number; crit: number }>(
          `select count(*) filter (where status not in ('resolved','false_positive','benign'))::int as open,
                  count(*) filter (where status not in ('resolved','false_positive','benign') and severity in ('critical','high'))::int as crit
             from incidents.incidents where organisation_id=$1`,
          [p.orgId],
        )).rows[0]!;
        const web = (await cl.query<{ assets: number; findings: number }>(
          `select (select count(*)::int from security.web_assets where organisation_id=$1) as assets,
                  (select count(*)::int from security.web_findings where organisation_id=$1 and status='open') as findings`,
          [p.orgId],
        )).rows[0]!;
        const vuln = (await cl.query<{ open: number; kev: number }>(
          `select count(*) filter (where status in ('open','in_progress'))::int as open,
                  count(*) filter (where status in ('open','in_progress') and is_kev)::int as kev
             from security.vulnerability_findings where organisation_id=$1`,
          [p.orgId],
        )).rows[0]!;
        const cnt = (await cl.query<{ scans: number; findings: number }>(
          `select (select count(*)::int from security.container_scans where organisation_id=$1) as scans,
                  (select count(*)::int from security.container_findings where organisation_id=$1 and status='open') as findings`,
          [p.orgId],
        )).rows[0]!;
        const cld = (await cl.query<{ accounts: number; findings: number }>(
          `select (select count(*)::int from security.cloud_accounts where organisation_id=$1) as accounts,
                  (select count(*)::int from security.cloud_findings where organisation_id=$1 and status='open') as findings`,
          [p.orgId],
        )).rows[0]!;
        const def = (await cl.query<{ sources: number; correlations: number }>(
          `select (select count(*)::int from endpoint.scanner_health where organisation_id=$1) as sources,
                  (select count(*)::int from incidents.cross_source_correlations where organisation_id=$1 and not suppressed) as correlations`,
          [p.orgId],
        )).rows[0]!;
        const doc = (await cl.query<{ score: number | null; coverage_pct: number | null }>(
          `select score, coverage_pct from endpoint.doctor_runs where organisation_id=$1 order by created_at desc limit 1`,
          [p.orgId],
        )).rows[0];

        return {
          domains: {
            endpoints: { devices: ep.devices, open_findings: ep.findings, high_critical: ep.crit, doctor_score: doc?.score ?? null, doctor_coverage_pct: doc?.coverage_pct ?? null },
            applications: { open_incidents: inc.open, high_critical: inc.crit },
            websites: { registered_assets: web.assets, open_findings: web.findings },
            repositories: { open_vulnerabilities: vuln.open, kev_matches: vuln.kev },
            containers: { scans: cnt.scans, open_findings: cnt.findings },
            cloud: { accounts: cld.accounts, open_findings: cld.findings },
            defensive_telemetry: { active_sources: def.sources, active_correlations: def.correlations },
          },
          total_open_risk_items: ep.findings + inc.open + web.findings + vuln.open + cnt.findings + cld.findings,
        };
      }),
  });
}
