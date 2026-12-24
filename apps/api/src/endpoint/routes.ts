import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import type { Ctx, ScopedFn } from "../org/routes.js";
import { ENDPOINT_RESPONSE_ACTIONS, endpointIngestBatchSchema } from "./schema.js";
import * as svc from "./service.js";

const uuid = z.string().uuid();

export function registerEndpointRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  // --- Device-Scoped Ingestion Endpoint (separate from application SDK /api/v1/ingest/events) ---
  app.route({
    method: "POST",
    url: "/api/v1/endpoint/ingest",
    config: { access: "device_ingest" },
    handler: async (req, reply) => {
      const h = req.headers.authorization;
      if (!h || !h.startsWith("Bearer ")) {
        throw new AppError(401, "unauthenticated", "Device Bearer credential (snt_dev_*) required");
      }
      const principal = await svc.authenticateDeviceKey(c.pool, h.slice(7).trim());
      if (!principal) {
        throw new AppError(401, "invalid_device_credential", "Invalid, expired, or revoked device credential");
      }
      const parsed = endpointIngestBatchSchema.safeParse(req.body);
      if (!parsed.success) {
        throw new AppError(
          400,
          "invalid_body",
          "Invalid endpoint telemetry batch",
          parsed.error.issues.map((i) => ({ field: i.path.join("."), reason: i.message })),
        );
      }
      // Reject cross-device spoofing if device_id was explicitly provided
      if (parsed.data.device_id && parsed.data.device_id !== principal.deviceId) {
        throw new AppError(403, "device_scope_mismatch", "Device credential is strictly scoped to its own registered device_id");
      }
      const result = await svc.ingestEndpointBatch(c.pool, principal, {
        agentVersion: parsed.data.agent_version,
        events: parsed.data.events,
      });
      return reply.code(202).send(result);
    },
  });

  // --- Endpoint Security Overview ---
  app.route({
    method: "GET",
    url: `${O}/:orgId/endpoint/overview`,
    config: { access: "application.read" },
    handler: async (req) =>
      scoped(c, req, "application.read", async (cl, p) => {
        const [devices, findings, recentEvents, proposals, software, latestSnapshots] = await Promise.all([
          cl.query("select * from endpoint.devices where organisation_id=$1 order by updated_at desc", [p.orgId]),
          cl.query(
            `select f.*, d.hostname, d.display_name as device_name
               from endpoint.os_findings f
               join endpoint.devices d on d.id = f.device_id
              where f.organisation_id=$1
              order by case f.severity when 'critical' then 1 when 'high' then 2 when 'medium' then 3 when 'low' then 4 else 5 end,
                       case when f.category = 'vulnerability' then 2 else 1 end,
                       f.last_observed_at desc
              limit 250`,
            [p.orgId],
          ),
          cl.query(
            `select e.id, e.device_id, d.hostname, e.event_type, e.severity, e.summary, e.occurred_at, e.payload
               from endpoint.events e
               join endpoint.devices d on d.id = e.device_id
              where e.organisation_id=$1
              order by e.occurred_at desc
              limit 50`,
            [p.orgId],
          ),
          cl.query(
            `select rp.*, d.hostname
               from endpoint.response_proposals rp
               join endpoint.devices d on d.id = rp.device_id
              where rp.organisation_id=$1
              order by rp.created_at desc
              limit 50`,
            [p.orgId],
          ),
          cl.query(
            `select s.id, s.device_id, d.hostname, s.package_name, s.installed_version, s.ecosystem, s.last_seen_at
               from endpoint.software_inventory s
               join endpoint.devices d on d.id = s.device_id
              where s.organisation_id=$1
              order by s.package_name asc
              limit 120`,
            [p.orgId],
          ),
          cl.query(
            `select distinct on (e.device_id, e.event_type)
                    e.device_id, d.hostname, e.event_type, e.occurred_at, e.payload
               from endpoint.events e
               join endpoint.devices d on d.id = e.device_id
              where e.organisation_id=$1
                and e.event_type in ('network.ports_snapshot', 'network.connections_snapshot', 'process.snapshot')
              order by e.device_id, e.event_type, e.occurred_at desc`,
            [p.orgId],
          ),
        ]);

        const openFindings = findings.rows.filter((f) => f.status === "open");
        const activeDevices = devices.rows.filter((d) => d.status === "active").length;
        const offlineDevices = devices.rows.filter((d) => d.status === "offline").length;

        const latestPorts: Array<Record<string, unknown>> = [];
        const latestConnections: Array<Record<string, unknown>> = [];
        const latestProcesses: Array<Record<string, unknown>> = [];
        for (const snap of latestSnapshots.rows) {
          const payload = (snap.payload ?? {}) as Record<string, unknown>;
          if (snap.event_type === "network.ports_snapshot" && Array.isArray(payload.ports)) {
            for (const item of payload.ports) {
              if (item && typeof item === "object") latestPorts.push({ ...(item as Record<string, unknown>), device_id: snap.device_id, hostname: snap.hostname, observed_at: snap.occurred_at });
            }
          } else if (snap.event_type === "network.connections_snapshot" && Array.isArray(payload.connections)) {
            for (const item of payload.connections) {
              if (item && typeof item === "object") latestConnections.push({ ...(item as Record<string, unknown>), device_id: snap.device_id, hostname: snap.hostname, observed_at: snap.occurred_at });
            }
          } else if (snap.event_type === "process.snapshot" && Array.isArray(payload.processes)) {
            for (const item of payload.processes) {
              if (item && typeof item === "object") latestProcesses.push({ ...(item as Record<string, unknown>), device_id: snap.device_id, hostname: snap.hostname, observed_at: snap.occurred_at });
            }
          }
        }

        return {
          summary: {
            total_devices: devices.rows.length,
            active_devices: activeDevices,
            offline_devices: offlineDevices,
            open_findings: openFindings.length,
            critical_or_high_findings: openFindings.filter((f) => f.severity === "critical" || f.severity === "high").length,
            pending_responses: proposals.rows.filter((r) => r.status === "pending_approval").length,
            listening_ports: latestPorts.length,
            active_connections: latestConnections.length,
            software_packages: software.rows.length,
          },
          devices: devices.rows,
          findings: findings.rows,
          recent_events: recentEvents.rows,
          response_proposals: proposals.rows,
          latest_ports: latestPorts.slice(0, 120),
          latest_connections: latestConnections.slice(0, 120),
          latest_processes: latestProcesses.slice(0, 80),
          software_inventory: software.rows,
          ingest_endpoint: `${c.baseUrl.replace(/\/+$/, "")}/api/v1/endpoint/ingest`,
        };
      }),
  });

  // --- Devices CRUD & Enrollment ---
  app.route({
    method: "GET",
    url: `${O}/:orgId/endpoint/devices`,
    config: { access: "application.read" },
    handler: async (req) =>
      scoped(c, req, "application.read", async (cl, p) => {
        const r = await cl.query("select * from endpoint.devices where organisation_id=$1 order by updated_at desc", [p.orgId]);
        return { devices: r.rows };
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/endpoint/devices`,
    config: { access: "application.manage" },
    handler: async (req, reply) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const b = z.object({
          hostname: z.string().min(2).max(120),
          display_name: z.string().min(2).max(120),
          os_family: z.enum(["macos", "linux", "windows"]),
          os_version: z.string().max(80).optional(),
          architecture: z.string().max(40).optional(),
          hardware_model: z.string().max(80).optional(),
          ownership_attested: z.boolean(),
        }).strict().safeParse(req.body);
        if (!b.success) throw new AppError(400, "invalid_body", "Invalid device enrollment payload");
        const device = await svc.enrollDevice(cl, {
          orgId: p.orgId,
          userId: p.userId,
          hostname: b.data.hostname,
          displayName: b.data.display_name,
          osFamily: b.data.os_family,
          osVersion: b.data.os_version,
          architecture: b.data.architecture,
          hardwareModel: b.data.hardware_model,
          ownershipAttested: b.data.ownership_attested,
          requestId: req.id,
        });
        return reply.code(201).send(device);
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/endpoint/devices/:deviceId/credentials`,
    config: { access: "credential.manage" },
    handler: async (req, reply) => {
      const cred = await scoped(c, req, "credential.manage", async (cl, p) => {
        const deviceId = uuid.safeParse((req.params as { deviceId: string }).deviceId);
        const b = z.object({ expires_in_days: z.number().int().min(1).max(365).optional() }).strict().safeParse(req.body ?? {});
        if (!deviceId.success || !b.success) throw new AppError(400, "invalid_body", "Invalid credential request");
        return svc.mintDeviceCredential(cl, {
          orgId: p.orgId,
          userId: p.userId,
          deviceId: deviceId.data,
          expiresInDays: b.data.expires_in_days,
          requestId: req.id,
        });
      });
      return reply.code(201).send(cred);
    },
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/endpoint/devices/:deviceId/credentials/rotate`,
    config: { access: "credential.manage" },
    handler: async (req, reply) => {
      const cred = await scoped(c, req, "credential.manage", async (cl, p) => {
        const deviceId = uuid.safeParse((req.params as { deviceId: string }).deviceId);
        const b = z.object({ expires_in_days: z.number().int().min(1).max(365).optional() }).strict().safeParse(req.body ?? {});
        if (!deviceId.success || !b.success) throw new AppError(400, "invalid_body", "Invalid credential rotation request");
        return svc.rotateDeviceCredential(cl, {
          orgId: p.orgId,
          userId: p.userId,
          deviceId: deviceId.data,
          expiresInDays: b.data.expires_in_days,
          requestId: req.id,
        });
      });
      return reply.code(201).send(cred);
    },
  });

  app.route({
    method: "PATCH",
    url: `${O}/:orgId/endpoint/devices/:deviceId/status`,
    config: { access: "application.manage" },
    handler: async (req) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const deviceId = uuid.safeParse((req.params as { deviceId: string }).deviceId);
        const b = z.object({ status: z.enum(["active", "paused"]) }).strict().safeParse(req.body);
        if (!deviceId.success || !b.success) throw new AppError(400, "invalid_body", "Invalid status update");
        const r = await cl.query(
          "update endpoint.devices set status=$3, updated_at=now() where id=$1 and organisation_id=$2 and status <> 'revoked' returning *",
          [deviceId.data, p.orgId, b.data.status],
        );
        if (!r.rows[0]) throw notFound();
        return r.rows[0];
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/endpoint/devices/:deviceId/revoke`,
    config: { access: "credential.manage" },
    handler: async (req) =>
      scoped(c, req, "credential.manage", async (cl, p) => {
        const deviceId = uuid.safeParse((req.params as { deviceId: string }).deviceId);
        if (!deviceId.success) throw notFound();
        await svc.revokeDevice(cl, { orgId: p.orgId, userId: p.userId, deviceId: deviceId.data, requestId: req.id });
        return { ok: true };
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/endpoint/devices/check-availability`,
    config: { access: "application.manage" },
    handler: async (req) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const b = z.object({ stale_minutes: z.number().int().min(1).max(1440).default(15) }).strict().safeParse(req.body ?? {});
        if (!b.success) throw new AppError(400, "invalid_body", "Invalid threshold");
        return svc.checkDeviceAvailability(cl, p.orgId, b.data.stale_minutes);
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/endpoint/devices/:deviceId/osv-check`,
    config: { access: "application.manage" },
    handler: async (req) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const deviceId = uuid.safeParse((req.params as { deviceId: string }).deviceId);
        if (!deviceId.success) throw notFound();
        return svc.runDeviceOsvCheck(cl, p.orgId, deviceId.data);
      }),
  });

  // --- Port Baselines ---
  app.route({
    method: "GET",
    url: `${O}/:orgId/endpoint/devices/:deviceId/port-baselines`,
    config: { access: "application.read" },
    handler: async (req) =>
      scoped(c, req, "application.read", async (cl, p) => {
        const deviceId = uuid.safeParse((req.params as { deviceId: string }).deviceId);
        if (!deviceId.success) throw notFound();
        const r = await cl.query(
          "select * from endpoint.port_baselines where device_id=$1 and organisation_id=$2 order by port asc",
          [deviceId.data, p.orgId],
        );
        return { baselines: r.rows };
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/endpoint/devices/:deviceId/port-baselines`,
    config: { access: "application.manage" },
    handler: async (req, reply) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const deviceId = uuid.safeParse((req.params as { deviceId: string }).deviceId);
        const b = z.object({
          protocol: z.enum(["tcp", "udp"]).default("tcp"),
          port: z.number().int().min(1).max(65535),
          process_name: z.string().max(120).optional(),
          bind_scope: z.enum(["loopback", "specific_interface", "all_interfaces"]).default("loopback"),
          notes: z.string().max(300).optional(),
        }).strict().safeParse(req.body);
        if (!deviceId.success || !b.success) throw new AppError(400, "invalid_body", "Invalid port baseline");
        const r = await cl.query(
          `insert into endpoint.port_baselines
            (organisation_id, device_id, protocol, port, process_name, bind_scope, approved, notes, created_by)
           values ($1,$2,$3,$4,$5,$6,true,$7,$8)
           on conflict (device_id, protocol, port) do update
             set approved = true, process_name = excluded.process_name, bind_scope = excluded.bind_scope, notes = excluded.notes
           returning *`,
          [p.orgId, deviceId.data, b.data.protocol, b.data.port, b.data.process_name ?? null, b.data.bind_scope, b.data.notes ?? null, p.userId],
        );
        // Resolve matching unapproved port finding automatically
        await cl.query(
          `update endpoint.os_findings set status='resolved', last_observed_at=now()
            where device_id=$1 and organisation_id=$2 and category='port' and check_code=$3`,
          [deviceId.data, p.orgId, `unapproved_port_${b.data.protocol}_${b.data.port}`],
        );
        return reply.code(201).send(r.rows[0]);
      }),
  });

  // --- Findings Triage ---
  app.route({
    method: "PATCH",
    url: `${O}/:orgId/endpoint/findings/:findingId`,
    config: { access: "incident.manage" },
    handler: async (req) =>
      scoped(c, req, "incident.manage", async (cl, p) => {
        const findingId = uuid.safeParse((req.params as { findingId: string }).findingId);
        const b = z.object({ status: z.enum(["open", "acknowledged", "resolved", "false_positive"]) }).strict().safeParse(req.body);
        if (!findingId.success || !b.success) throw new AppError(400, "invalid_body", "Invalid finding status");
        const r = await cl.query(
          "update endpoint.os_findings set status=$3, last_observed_at=now() where id=$1 and organisation_id=$2 returning *",
          [findingId.data, p.orgId, b.data.status],
        );
        if (!r.rows[0]) throw notFound();
        return r.rows[0];
      }),
  });

  // --- Safe Governed Endpoint Response Proposals (R3.8) ---
  app.route({
    method: "POST",
    url: `${O}/:orgId/endpoint/responses`,
    config: { access: "response.propose" },
    handler: async (req, reply) =>
      scoped(c, req, "response.propose", async (cl, p) => {
        const b = z.object({
          device_id: uuid,
          finding_id: uuid.optional(),
          action: z.enum(ENDPOINT_RESPONSE_ACTIONS),
          target_ref: z.string().min(1).max(200),
          execution_mode: z.enum(["recommendation_only", "synthetic_lab"]).default("recommendation_only"),
          rollback_note: z.string().max(300).optional(),
        }).strict().safeParse(req.body);
        if (!b.success) throw new AppError(400, "invalid_body", "Invalid endpoint response proposal");
        const created = await svc.createEndpointResponseProposal(cl, {
          orgId: p.orgId,
          userId: p.userId,
          deviceId: b.data.device_id,
          findingId: b.data.finding_id,
          action: b.data.action,
          targetRef: b.data.target_ref,
          executionMode: b.data.execution_mode,
          rollbackNote: b.data.rollback_note,
          requestId: req.id,
        });
        return reply.code(201).send(created);
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/endpoint/responses/:proposalId/approve`,
    config: { access: "response.approve" },
    handler: async (req) =>
      scoped(c, req, "response.approve", async (cl, p) => {
        const proposalId = uuid.safeParse((req.params as { proposalId: string }).proposalId);
        if (!proposalId.success) throw notFound();
        return svc.decideEndpointResponseProposal(cl, {
          orgId: p.orgId,
          userId: p.userId,
          proposalId: proposalId.data,
          decision: "approve",
          requestId: req.id,
        });
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/endpoint/responses/:proposalId/reject`,
    config: { access: "response.approve" },
    handler: async (req) =>
      scoped(c, req, "response.approve", async (cl, p) => {
        const proposalId = uuid.safeParse((req.params as { proposalId: string }).proposalId);
        if (!proposalId.success) throw notFound();
        return svc.decideEndpointResponseProposal(cl, {
          orgId: p.orgId,
          userId: p.userId,
          proposalId: proposalId.data,
          decision: "reject",
          requestId: req.id,
        });
      }),
  });
}
