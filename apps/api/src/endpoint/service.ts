import { createHash, randomBytes } from "node:crypto";
import type pg from "pg";
import { withTenant } from "../db.js";
import { writeAudit } from "../audit.js";
import { AppError, notFound } from "../errors.js";
import {
  sanitizeEndpointPayload,
  type EndpointEventType,
  type EndpointResponseAction,
} from "./schema.js";

export interface DevicePrincipal {
  organisationId: string;
  deviceId: string;
  credentialId: string;
  hostname: string;
  status: string;
}

export function sha256Hex(raw: string): string {
  return createHash("sha256").update(raw).digest("hex");
}

/** Authenticate an snt_dev_* bearer credential scoped strictly to one device_id. */
export async function authenticateDeviceKey(pool: pg.Pool, rawKey: string): Promise<DevicePrincipal | null> {
  if (!rawKey.startsWith("snt_dev_") || rawKey.length < 24 || rawKey.length > 128) return null;
  const digest = sha256Hex(rawKey);
  const cl = await pool.connect();
  try {
    await cl.query("begin");
    await cl.query(
      "select set_config('app.organisation_id','',true), set_config('app.device_credential_digest',$1,true)",
      [digest],
    );
    const cred = await cl.query<{
      id: string;
      organisation_id: string;
      device_id: string;
      status: string;
      expires_at: Date | null;
      capabilities: string[];
    }>(
      `select id, organisation_id, device_id, status, expires_at, capabilities
         from endpoint.device_credentials
        where key_digest = $1 and status = 'active' and revoked_at is null`,
      [digest],
    );
    const row = cred.rows[0];
    if (!row) {
      await cl.query("commit");
      return null;
    }
    if (row.expires_at && row.expires_at.getTime() <= Date.now()) {
      await cl.query("commit");
      return null;
    }
    if (!row.capabilities.includes("device:ingest")) {
      await cl.query("commit");
      return null;
    }
    await cl.query("select set_config('app.organisation_id',$1,true)", [row.organisation_id]);
    const dev = await cl.query<{ hostname: string; status: string }>(
      "select hostname, status from endpoint.devices where id = $1 and organisation_id = $2",
      [row.device_id, row.organisation_id],
    );
    await cl.query("commit");
    const d = dev.rows[0];
    if (!d) return null;
    return {
      organisationId: row.organisation_id,
      deviceId: row.device_id,
      credentialId: row.id,
      hostname: d.hostname,
      status: d.status,
    };
  } catch (err) {
    await cl.query("rollback").catch(() => {});
    throw err;
  } finally {
    cl.release();
  }
}

export async function enrollDevice(
  cl: pg.PoolClient,
  input: {
    orgId: string;
    userId: string;
    hostname: string;
    displayName: string;
    osFamily: "macos" | "linux" | "windows";
    osVersion?: string;
    architecture?: string;
    hardwareModel?: string;
    ownershipAttested: boolean;
    requestId?: string;
  },
) {
  if (!input.ownershipAttested) {
    throw new AppError(400, "ownership_required", "Explicit ownership or authorization attestation is required before enrolling a device.");
  }
  const r = await cl.query(
    `insert into endpoint.devices
      (organisation_id, hostname, display_name, os_family, os_version, architecture, hardware_model, ownership_attested, enrolled_by)
     values ($1,$2,$3,$4,$5,$6,$7,$8,$9)
     on conflict (organisation_id, hostname) do update
       set display_name = excluded.display_name,
           os_family = excluded.os_family,
           os_version = coalesce(excluded.os_version, endpoint.devices.os_version),
           architecture = coalesce(excluded.architecture, endpoint.devices.architecture),
           hardware_model = coalesce(excluded.hardware_model, endpoint.devices.hardware_model),
           status = case when endpoint.devices.status = 'revoked' then 'active' else endpoint.devices.status end,
           updated_at = now()
     returning *`,
    [
      input.orgId,
      input.hostname,
      input.displayName,
      input.osFamily,
      input.osVersion ?? null,
      input.architecture ?? null,
      input.hardwareModel ?? null,
      true,
      input.userId,
    ],
  );
  const device = r.rows[0];
  await writeAudit(cl, {
    orgId: input.orgId,
    actorId: input.userId,
    action: "endpoint.device.enroll",
    targetType: "endpoint_device",
    targetId: device.id,
    result: "success",
    requestId: input.requestId,
    metadata: { hostname: input.hostname, os_family: input.osFamily },
  });
  return device;
}

export async function mintDeviceCredential(
  cl: pg.PoolClient,
  input: { orgId: string; userId: string; deviceId: string; expiresInDays?: number; requestId?: string },
) {
  const dev = await cl.query("select id, status from endpoint.devices where id=$1 and organisation_id=$2", [input.deviceId, input.orgId]);
  if (!dev.rows[0]) throw notFound();
  if (dev.rows[0].status === "revoked") {
    throw new AppError(409, "device_revoked", "Cannot mint credentials for a revoked device");
  }
  const rawKey = `snt_dev_${randomBytes(24).toString("hex")}`;
  const prefix = rawKey.slice(0, 14);
  const digest = sha256Hex(rawKey);
  const expiresAt = input.expiresInDays
    ? new Date(Date.now() + input.expiresInDays * 86400 * 1000)
    : new Date(Date.now() + 90 * 86400 * 1000);
  const r = await cl.query(
    `insert into endpoint.device_credentials
      (organisation_id, device_id, key_prefix, key_digest, capabilities, expires_at, created_by)
     values ($1,$2,$3,$4,$5,$6,$7)
     returning id, device_id, key_prefix, capabilities, status, expires_at, created_at`,
    [input.orgId, input.deviceId, prefix, digest, ["device:ingest"], expiresAt, input.userId],
  );
  await writeAudit(cl, {
    orgId: input.orgId,
    actorId: input.userId,
    action: "endpoint.credential.create",
    targetType: "endpoint_device",
    targetId: input.deviceId,
    result: "success",
    requestId: input.requestId,
    metadata: { key_prefix: prefix, capabilities: ["device:ingest"] },
  });
  return { ...r.rows[0], raw_key: rawKey };
}

export async function rotateDeviceCredential(
  cl: pg.PoolClient,
  input: { orgId: string; userId: string; deviceId: string; expiresInDays?: number; requestId?: string },
) {
  const dev = await cl.query("select id, status from endpoint.devices where id=$1 and organisation_id=$2", [input.deviceId, input.orgId]);
  if (!dev.rows[0]) throw notFound();
  if (dev.rows[0].status === "revoked") {
    throw new AppError(409, "device_revoked", "Cannot rotate credentials for a revoked device");
  }
  const rev = await cl.query(
    "update endpoint.device_credentials set status='revoked', revoked_at=now() where device_id=$1 and organisation_id=$2 and status='active'",
    [input.deviceId, input.orgId],
  );
  const rawKey = `snt_dev_${randomBytes(24).toString("hex")}`;
  const prefix = rawKey.slice(0, 14);
  const digest = sha256Hex(rawKey);
  const expiresAt = input.expiresInDays
    ? new Date(Date.now() + input.expiresInDays * 86400 * 1000)
    : new Date(Date.now() + 90 * 86400 * 1000);
  const r = await cl.query(
    `insert into endpoint.device_credentials
      (organisation_id, device_id, key_prefix, key_digest, capabilities, expires_at, created_by)
     values ($1,$2,$3,$4,$5,$6,$7)
     returning id, device_id, key_prefix, capabilities, status, expires_at, created_at`,
    [input.orgId, input.deviceId, prefix, digest, ["device:ingest"], expiresAt, input.userId],
  );
  const revokedCount = rev.rowCount ?? 0;
  await writeAudit(cl, {
    orgId: input.orgId,
    actorId: input.userId,
    action: "endpoint.credential.rotate",
    targetType: "endpoint_device",
    targetId: input.deviceId,
    result: "success",
    requestId: input.requestId,
    metadata: { key_prefix: prefix, revoked_count: revokedCount },
  });
  return { ...r.rows[0], raw_key: rawKey, revoked_count: revokedCount };
}

export async function revokeDevice(
  cl: pg.PoolClient,
  input: { orgId: string; userId: string; deviceId: string; requestId?: string },
) {
  const r = await cl.query(
    "update endpoint.devices set status='revoked', updated_at=now() where id=$1 and organisation_id=$2 returning id",
    [input.deviceId, input.orgId],
  );
  if (!r.rows[0]) throw notFound();
  await cl.query(
    "update endpoint.device_credentials set status='revoked', revoked_at=now() where device_id=$1 and organisation_id=$2 and status='active'",
    [input.deviceId, input.orgId],
  );
  await writeAudit(cl, {
    orgId: input.orgId,
    actorId: input.userId,
    action: "endpoint.device.revoke",
    targetType: "endpoint_device",
    targetId: input.deviceId,
    result: "success",
    requestId: input.requestId,
  });
}

async function upsertFinding(
  cl: pg.PoolClient,
  input: {
    orgId: string;
    deviceId: string;
    category: "config" | "vulnerability" | "port" | "process" | "fim" | "availability";
    checkCode: string;
    advisoryId?: string | null;
    title: string;
    severity: "info" | "low" | "medium" | "high" | "critical";
    confidence: "low" | "medium" | "high";
    evidence: Record<string, unknown>;
    remediation: string;
    mitreAttackRef?: string | null;
    feedUpdatedAt?: Date | null;
  },
) {
  await cl.query(
    `insert into endpoint.os_findings
      (organisation_id, device_id, category, check_code, advisory_id, title, severity, confidence, status, evidence, remediation, mitre_attack_ref, feed_updated_at)
     values ($1,$2,$3,$4,$5,$6,$7,$8,'open',$9::jsonb,$10,$11,$12)
     on conflict (device_id, category, check_code) do update
       set title = excluded.title,
           severity = excluded.severity,
           confidence = excluded.confidence,
           evidence = excluded.evidence,
           remediation = excluded.remediation,
           mitre_attack_ref = coalesce(excluded.mitre_attack_ref, endpoint.os_findings.mitre_attack_ref),
           feed_updated_at = coalesce(excluded.feed_updated_at, endpoint.os_findings.feed_updated_at),
           status = case when endpoint.os_findings.status = 'resolved' then 'open' else endpoint.os_findings.status end,
           last_observed_at = now()`,
    [
      input.orgId,
      input.deviceId,
      input.category,
      input.checkCode,
      input.advisoryId ?? null,
      input.title,
      input.severity,
      input.confidence,
      JSON.stringify(input.evidence),
      input.remediation,
      input.mitreAttackRef ?? null,
      input.feedUpdatedAt ?? null,
    ],
  );
}

/** Deterministic, offline-capable endpoint event ingestion & detection engine. */
export async function ingestEndpointBatch(
  pool: pg.Pool,
  principal: DevicePrincipal,
  input: {
    agentVersion?: string;
    events: Array<{
      external_event_id: string;
      schema_version: "1.0";
      occurred_at: string;
      event_type: EndpointEventType;
      severity: "info" | "low" | "medium" | "high" | "critical";
      summary: string;
      payload: Record<string, unknown>;
    }>;
  },
) {
  if (principal.status === "paused" || principal.status === "revoked") {
    throw new AppError(403, "device_inactive", `Device is ${principal.status}; telemetry ingestion is disabled.`);
  }

  return withTenant(pool, { orgId: principal.organisationId }, async (cl) => {
    let accepted = 0;
    let deduplicated = 0;
    let findingsTriggered = 0;
    const triggeredAlerts: Array<{ category: string; check_code: string; severity: string; title: string }> = [];
    const recordAlert = (category: string, checkCode: string, severity: string, title: string) => {
      findingsTriggered++;
      if (triggeredAlerts.length < 20) {
        triggeredAlerts.push({ category, check_code: checkCode, severity, title });
      }
    };

    // Load approved port baselines for this device once per batch
    const baselineRows = await cl.query<{ protocol: string; port: number; bind_scope: string; approved: boolean }>(
      "select protocol, port, bind_scope, approved from endpoint.port_baselines where device_id=$1 and organisation_id=$2",
      [principal.deviceId, principal.organisationId],
    );
    const approvedPorts = new Set(
      baselineRows.rows.filter((b) => b.approved).map((b) => `${b.protocol}:${b.port}`),
    );

    // Resolve any stale availability finding since the device is now actively reporting
    await cl.query(
      `update endpoint.os_findings set status='resolved', last_observed_at=now()
        where device_id=$1 and organisation_id=$2 and category='availability' and check_code='agent_offline' and status='open'`,
      [principal.deviceId, principal.organisationId],
    );

    for (const ev of input.events) {
      const safePayload = sanitizeEndpointPayload(ev.payload) as Record<string, unknown>;
      const ins = await cl.query(
        `insert into endpoint.events
          (organisation_id, device_id, external_event_id, schema_version, occurred_at, event_type, severity, summary, payload)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)
         on conflict (device_id, external_event_id) do nothing
         returning id`,
        [
          principal.organisationId,
          principal.deviceId,
          ev.external_event_id,
          ev.schema_version,
          ev.occurred_at,
          ev.event_type,
          ev.severity,
          ev.summary,
          JSON.stringify(safePayload),
        ],
      );
      if (!ins.rows[0]) {
        deduplicated++;
        continue;
      }
      accepted++;

      // --- Deterministic Endpoint Detection Rules (works 100% offline, without Ollama) ---

      if (ev.event_type === "device.heartbeat") {
        await cl.query(
          `update endpoint.devices
              set last_heartbeat_at = now(),
                  status = 'active',
                  os_version = coalesce($3, os_version),
                  kernel_version = coalesce($4, kernel_version),
                  architecture = coalesce($5, architecture),
                  hardware_model = coalesce($6, hardware_model),
                  agent_version = coalesce($7, agent_version),
                  capabilities = coalesce($8::jsonb, capabilities),
                  blind_spots = coalesce($9::jsonb, blind_spots),
                  updated_at = now()
            where id = $1 and organisation_id = $2`,
          [
            principal.deviceId,
            principal.organisationId,
            typeof safePayload.os_version === "string" ? safePayload.os_version : null,
            typeof safePayload.kernel_version === "string" ? safePayload.kernel_version : null,
            typeof safePayload.architecture === "string" ? safePayload.architecture : null,
            typeof safePayload.hardware_model === "string" ? safePayload.hardware_model : null,
            input.agentVersion ?? (typeof safePayload.agent_version === "string" ? safePayload.agent_version : null),
            safePayload.capabilities ? JSON.stringify(safePayload.capabilities) : null,
            Array.isArray(safePayload.blind_spots) ? JSON.stringify(safePayload.blind_spots) : null,
          ],
        );
      }

      // EP-01: Unapproved Listening Port/Service
      if (ev.event_type === "network.ports_snapshot" && Array.isArray(safePayload.ports)) {
        const observedPortCodes = new Set<string>();
        for (const rawPort of safePayload.ports) {
          if (!rawPort || typeof rawPort !== "object") continue;
          const p = rawPort as Record<string, unknown>;
          const proto = p.protocol === "udp" ? "udp" : "tcp";
          const portNum = Number(p.port);
          if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) continue;
          const key = `${proto}:${portNum}`;
          const checkCode = `unapproved_port_${proto}_${portNum}`;
          if (approvedPorts.has(key)) continue;
          observedPortCodes.add(checkCode);

          const bindScope =
            p.bind_scope === "all_interfaces" || p.bind_scope === "specific_interface"
              ? p.bind_scope
              : "loopback";
          const severity =
            bindScope === "all_interfaces" ? "high" : bindScope === "specific_interface" ? "medium" : "low";
          const procName = typeof p.process_name === "string" ? p.process_name : "unknown";

          const portTitle = `Unapproved ${proto.toUpperCase()} listener on port ${portNum} (${procName}, ${bindScope})`;
          await upsertFinding(cl, {
            orgId: principal.organisationId,
            deviceId: principal.deviceId,
            category: "port",
            checkCode,
            title: portTitle,
            severity,
            confidence: "high",
            evidence: {
              protocol: proto,
              port: portNum,
              bind_address: p.bind_address ?? "unknown",
              bind_scope: bindScope,
              process_name: procName,
              pid: p.pid ?? null,
              reachability: bindScope === "loopback" ? "loopback_only" : "unknown_external_reachability",
              note: "An open port is not automatically a vulnerability; verify whether this service is expected and approve it to baseline if legitimate.",
            },
            remediation:
              bindScope === "all_interfaces"
                ? `Verify whether '${procName}' should listen on all interfaces (port ${portNum}). Restrict binding to 127.0.0.1, stop the service, or approve it in Port Baselines.`
                : `Verify '${procName}' on port ${portNum}. If expected for local development, click 'Approve to Baseline' in Sentinel AI.`,
            mitreAttackRef: "T1571",
          });
          recordAlert("port", checkCode, severity, portTitle);
        }

        // Resolve port findings that are no longer listening
        const openPorts = await cl.query<{ id: string; check_code: string }>(
          "select id, check_code from endpoint.os_findings where device_id=$1 and organisation_id=$2 and category='port' and status='open'",
          [principal.deviceId, principal.organisationId],
        );
        for (const row of openPorts.rows) {
          if (!observedPortCodes.has(row.check_code)) {
            await cl.query("update endpoint.os_findings set status='resolved', last_observed_at=now() where id=$1", [row.id]);
          }
        }
      }

      // EP-02: Suspicious Process Snapshot Behaviour
      if (ev.event_type === "process.snapshot" && Array.isArray(safePayload.processes)) {
        for (const rawProc of safePayload.processes) {
          if (!rawProc || typeof rawProc !== "object") continue;
          const pr = rawProc as Record<string, unknown>;
          const name = typeof pr.name === "string" ? pr.name : "unknown";
          const exePath = typeof pr.executable_path === "string" ? pr.executable_path : "";
          const cpuPct = typeof pr.cpu_pct === "number" ? pr.cpu_pct : 0;
          const memPct = typeof pr.mem_pct === "number" ? pr.mem_pct : 0;
          const isTempExec = /^(\/tmp\/|\/var\/tmp\/|\/private\/tmp\/)/i.test(exePath);

          if (isTempExec) {
            const pCode = `temp_exec_${name.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 40)}`;
            const pTitle = `Process running from temporary directory: ${name}`;
            await upsertFinding(cl, {
              orgId: principal.organisationId,
              deviceId: principal.deviceId,
              category: "process",
              checkCode: pCode,
              title: pTitle,
              severity: "high",
              confidence: "medium",
              evidence: {
                pid: pr.pid ?? null,
                name,
                executable_path: exePath,
                privilege_level: pr.privilege_level ?? "unknown",
                collection_mode: "periodic_snapshot",
              },
              remediation: `Inspect process '${name}' executing from '${exePath}'. Confirm whether it is a known temporary build tool or unexpected binary.`,
              mitreAttackRef: "T1059",
            });
            recordAlert("process", pCode, "high", pTitle);
          } else if (cpuPct >= 95 || memPct >= 85) {
            const rCode = `resource_spike_${name.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 40)}`;
            const rTitle = `Abnormal resource consumption by ${name} (CPU ${cpuPct}%, MEM ${memPct}%)`;
            await upsertFinding(cl, {
              orgId: principal.organisationId,
              deviceId: principal.deviceId,
              category: "process",
              checkCode: rCode,
              title: rTitle,
              severity: "medium",
              confidence: "low",
              evidence: { pid: pr.pid ?? null, name, cpu_pct: cpuPct, mem_pct: memPct, collection_mode: "periodic_snapshot" },
              remediation: `Check whether '${name}' is performing an expected heavy workload or behaving abnormally.`,
              mitreAttackRef: "T1496",
            });
            recordAlert("process", rCode, "medium", rTitle);
          }
        }
      }

      // EP-03: File Integrity Monitoring (FIM)
      if (
        ev.event_type === "fim.created" ||
        ev.event_type === "fim.modified" ||
        ev.event_type === "fim.deleted" ||
        ev.event_type === "fim.permission_changed"
      ) {
        const filePath = typeof safePayload.file_path === "string" ? safePayload.file_path : "unknown";
        const checkCode = `fim_${ev.event_type.replace("fim.", "")}_${sha256Hex(filePath).slice(0, 16)}`;
        const severity = ev.event_type === "fim.created" ? "medium" : "high";
        const fimTitle = `File integrity change (${ev.event_type.replace("fim.", "")}): ${filePath}`;
        await upsertFinding(cl, {
          orgId: principal.organisationId,
          deviceId: principal.deviceId,
          category: "fim",
          checkCode,
          title: fimTitle,
          severity,
          confidence: "high",
          evidence: {
            event_type: ev.event_type,
            file_path: filePath,
            previous_sha256: safePayload.previous_sha256 ?? null,
            current_sha256: safePayload.current_sha256 ?? null,
            previous_mode: safePayload.previous_mode ?? null,
            current_mode: safePayload.current_mode ?? null,
          },
          remediation: `Verify whether the change to '${filePath}' was authorized. If legitimate, update the FIM baseline; otherwise restore from backup.`,
          mitreAttackRef: "T1565.001",
        });
        recordAlert("fim", checkCode, severity, fimTitle);
      }

      // EP-04: OS Security Configuration Assessment
      if (ev.event_type === "config.security_snapshot") {
        const checks: Array<{ key: string; code: string; title: string; severity: "medium" | "high"; remediation: string; mitre?: string }> = [
          {
            key: "firewall_enabled",
            code: "os_firewall_disabled",
            title: "Host Application Firewall is disabled",
            severity: "high",
            remediation: "Enable the OS firewall (macOS: System Settings > Network > Firewall; Ubuntu: sudo ufw enable).",
            mitre: "T1562.004",
          },
          {
            key: "disk_encryption_enabled",
            code: "os_disk_encryption_disabled",
            title: "Full-disk encryption (FileVault / LUKS / BitLocker) is disabled",
            severity: "high",
            remediation: "Enable full-disk encryption to protect local security telemetry and credentials if the device is lost or stolen.",
          },
          {
            key: "gatekeeper_enabled",
            code: "os_gatekeeper_disabled",
            title: "macOS Gatekeeper app verification is disabled",
            severity: "high",
            remediation: "Re-enable macOS Gatekeeper (System Settings > Privacy & Security) to verify signed applications.",
            mitre: "T1553.001",
          },
        ];

        for (const chk of checks) {
          const val = safePayload[chk.key];
          if (val === false) {
            await upsertFinding(cl, {
              orgId: principal.organisationId,
              deviceId: principal.deviceId,
              category: "config",
              checkCode: chk.code,
              title: chk.title,
              severity: chk.severity,
              confidence: "high",
              evidence: { check: chk.key, observed_value: false, raw_status: safePayload },
              remediation: chk.remediation,
              mitreAttackRef: chk.mitre ?? null,
            });
            recordAlert("config", chk.code, chk.severity, chk.title);
          } else if (val === true) {
            await cl.query(
              "update endpoint.os_findings set status='resolved', last_observed_at=now() where device_id=$1 and organisation_id=$2 and category='config' and check_code=$3 and status='open'",
              [principal.deviceId, principal.organisationId, chk.code],
            );
          }
        }
      }

      // Software Inventory Sync
      if (ev.event_type === "software.inventory_snapshot" && Array.isArray(safePayload.packages)) {
        for (const rawPkg of safePayload.packages.slice(0, 200)) {
          if (!rawPkg || typeof rawPkg !== "object") continue;
          const pk = rawPkg as Record<string, unknown>;
          const pkgName = typeof pk.name === "string" ? pk.name.slice(0, 120) : null;
          const pkgVer = typeof pk.version === "string" ? pk.version.slice(0, 64) : null;
          const eco = typeof pk.ecosystem === "string" ? pk.ecosystem.slice(0, 40) : "Homebrew";
          if (!pkgName || !pkgVer) continue;
          await cl.query(
            `insert into endpoint.software_inventory
              (organisation_id, device_id, package_name, installed_version, ecosystem, last_seen_at)
             values ($1,$2,$3,$4,$5,now())
             on conflict (device_id, ecosystem, package_name) do update
               set installed_version = excluded.installed_version, last_seen_at = now()`,
            [principal.organisationId, principal.deviceId, pkgName, pkgVer, eco],
          );
        }
      }
    }

    // Always bump last_heartbeat_at when any valid batch arrives
    await cl.query(
      "update endpoint.devices set last_heartbeat_at = now(), status = 'active', updated_at = now() where id = $1 and organisation_id = $2",
      [principal.deviceId, principal.organisationId],
    );

    return { accepted, deduplicated, findings_triggered: findingsTriggered, triggered_alerts: triggeredAlerts, device_id: principal.deviceId };
  });
}

/** EP-05: Detect offline/disconnected agents and raise availability findings. */
export async function checkDeviceAvailability(
  cl: pg.PoolClient,
  orgId: string,
  staleMinutes = 15,
) {
  const stale = await cl.query<{ id: string; hostname: string; last_heartbeat_at: Date | null }>(
    `select id, hostname, last_heartbeat_at
       from endpoint.devices
      where organisation_id = $1
        and status = 'active'
        and (last_heartbeat_at is null or last_heartbeat_at < now() - ($2::text || ' minutes')::interval)`,
    [orgId, String(staleMinutes)],
  );
  for (const dev of stale.rows) {
    await cl.query("update endpoint.devices set status='offline', updated_at=now() where id=$1", [dev.id]);
    await upsertFinding(cl, {
      orgId,
      deviceId: dev.id,
      category: "availability",
      checkCode: "agent_offline",
      title: `Endpoint agent offline or heartbeat overdue: ${dev.hostname}`,
      severity: "medium",
      confidence: "high",
      evidence: {
        hostname: dev.hostname,
        last_heartbeat_at: dev.last_heartbeat_at?.toISOString() ?? null,
        threshold_minutes: staleMinutes,
      },
      remediation: "Check whether the machine is powered off, paused, or if the Sentinel endpoint agent stopped unexpectedly (`sentinel_agent.py status`).",
      mitreAttackRef: "T1562.001",
    });
  }
  return { checked: stale.rows.length, offline_device_ids: stale.rows.map((d) => d.id) };
}

/** EP-06: Check device software inventory against free OSV API; never claim 'clean' when offline. */
export async function runDeviceOsvCheck(
  cl: pg.PoolClient,
  orgId: string,
  deviceId: string,
) {
  const dev = await cl.query("select id, hostname from endpoint.devices where id=$1 and organisation_id=$2", [deviceId, orgId]);
  if (!dev.rows[0]) throw notFound();

  const pkgs = await cl.query<{ package_name: string; installed_version: string; ecosystem: string }>(
    "select package_name, installed_version, ecosystem from endpoint.software_inventory where device_id=$1 and organisation_id=$2 limit 50",
    [deviceId, orgId],
  );
  if (pkgs.rows.length === 0) {
    return {
      feed_status: "no_inventory",
      checked_packages: 0,
      vulnerabilities_found: 0,
      feed_updated_at: null,
      note: "No installed software inventory has been reported by this device yet.",
    };
  }

  // Only query ecosystems recognized by OSV (PyPI, npm, Debian, Ubuntu, Alpine, Go, crates.io); Homebrew packages are mapped best-effort without ecosystem lock when applicable.
  const queries = pkgs.rows.map((p) => {
    const ecoMap: Record<string, string | undefined> = {
      PyPI: "PyPI",
      npm: "npm",
      Debian: "Debian",
      Ubuntu: "Ubuntu",
      Go: "Go",
    };
    const mapped = ecoMap[p.ecosystem];
    return mapped
      ? { version: p.installed_version, package: { name: p.package_name, ecosystem: mapped } }
      : { version: p.installed_version, package: { name: p.package_name } };
  });

  const checkedAt = new Date();
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    const res = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ queries }),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) {
      return {
        feed_status: "feed_unavailable",
        checked_packages: pkgs.rows.length,
        vulnerabilities_found: null,
        feed_updated_at: null,
        note: `OSV feed returned HTTP ${res.status}. Vulnerability status is UNKNOWN — never assume zero vulnerabilities when the feed is unavailable.`,
      };
    }
    const data = (await res.json()) as { results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }> };
    const results = data.results ?? [];
    let vulnCount = 0;
    for (let i = 0; i < Math.min(results.length, pkgs.rows.length); i++) {
      const vulns = results[i]?.vulns ?? [];
      const pkg = pkgs.rows[i]!;
      for (const v of vulns.slice(0, 5)) {
        vulnCount++;
        await upsertFinding(cl, {
          orgId,
          deviceId,
          category: "vulnerability",
          checkCode: `osv_${pkg.package_name}_${v.id}`.slice(0, 120),
          advisoryId: v.id,
          title: `Known advisory ${v.id} affecting ${pkg.package_name}@${pkg.installed_version}`,
          severity: "high",
          confidence: pkg.ecosystem === "Homebrew" ? "medium" : "high",
          evidence: {
            package: pkg.package_name,
            installed_version: pkg.installed_version,
            ecosystem: pkg.ecosystem,
            advisory_id: v.id,
            source: "OSV (api.osv.dev)",
          },
          remediation: `Upgrade ${pkg.package_name} (currently ${pkg.installed_version}) using your package manager and verify resolution on the next inventory snapshot.`,
          feedUpdatedAt: checkedAt,
        });
      }
    }
    return {
      feed_status: "fresh",
      checked_packages: pkgs.rows.length,
      vulnerabilities_found: vulnCount,
      feed_updated_at: checkedAt.toISOString(),
      note: "Checked against free public OSV advisory feed. Ecosystem coverage for Homebrew is best-effort.",
    };
  } catch {
    return {
      feed_status: "offline_or_stale",
      checked_packages: pkgs.rows.length,
      vulnerabilities_found: null,
      feed_updated_at: null,
      note: "OSV feed is unreachable (offline mode). Vulnerability status is UNKNOWN — Sentinel AI will never report 'no vulnerabilities found' when feeds are offline.",
    };
  }
}

/** R3.8: Create a safe, typed, default-deny endpoint response proposal with mandatory dry-run preview. */
export async function createEndpointResponseProposal(
  cl: pg.PoolClient,
  input: {
    orgId: string;
    userId: string;
    deviceId: string;
    findingId?: string;
    action: EndpointResponseAction;
    targetRef: string;
    executionMode: "recommendation_only" | "synthetic_lab";
    rollbackNote?: string;
    requestId?: string;
  },
) {
  const dev = await cl.query("select id, hostname from endpoint.devices where id=$1 and organisation_id=$2", [input.deviceId, input.orgId]);
  if (!dev.rows[0]) throw notFound();

  const isLabAction = input.action === "lab_stop_test_process" || input.action === "lab_quarantine_test_file";
  if (isLabAction && input.executionMode !== "synthetic_lab") {
    throw new AppError(400, "lab_mode_required", "Lab actions require execution_mode='synthetic_lab' and a synthetic target prefixed with 'lab:'.");
  }
  if (isLabAction && !input.targetRef.startsWith("lab:")) {
    throw new AppError(403, "unsafe_target_blocked", "Refused: lab response actions may ONLY target explicitly synthetic targets prefixed with 'lab:'. Real system processes and personal files are protected.");
  }

  const dryRunPreview = isLabAction
    ? `[DRY RUN — SYNTHETIC LAB ONLY] Would execute '${input.action}' against synthetic target '${input.targetRef}' on device '${dev.rows[0].hostname}'. No production OS processes or user files will be touched.`
    : `[RECOMMENDATION ONLY — NO HOST MUTATION] Guided human review action '${input.action}' for '${input.targetRef}' on '${dev.rows[0].hostname}'.`;

  // Check if workspace has a distinct second approver (owner/security_manager) to uphold separation of duties
  const approvers = await cl.query<{ user_id: string }>(
    `select user_id from core.memberships
      where organisation_id = $1 and role in ('owner', 'security_manager') and user_id <> $2`,
    [input.orgId, input.userId],
  );
  const status = input.executionMode === "recommendation_only" || approvers.rows.length === 0
    ? "recommendation_only"
    : "pending_approval";

  const r = await cl.query(
    `insert into endpoint.response_proposals
      (organisation_id, device_id, finding_id, action, target_ref, dry_run_preview, execution_mode, status, proposer_kind, proposer_id, rollback_note)
     values ($1,$2,$3,$4,$5,$6,$7,$8,'human',$9,$10)
     returning *`,
    [
      input.orgId,
      input.deviceId,
      input.findingId ?? null,
      input.action,
      input.targetRef,
      dryRunPreview,
      input.executionMode,
      status,
      input.userId,
      input.rollbackNote ?? "Revert configuration change or restore synthetic lab fixture.",
    ],
  );
  await writeAudit(cl, {
    orgId: input.orgId,
    actorId: input.userId,
    action: "endpoint.response.propose",
    targetType: "endpoint_response",
    targetId: r.rows[0].id,
    result: "success",
    requestId: input.requestId,
    metadata: { action: input.action, execution_mode: input.executionMode, status },
  });
  return {
    ...r.rows[0],
    separation_of_duties_note:
      approvers.rows.length === 0
        ? "Single-operator workspace detected: proposal stays in recommendation_only mode to preserve separation of duties."
        : "Requires approval from a distinct owner or security_manager before execution.",
  };
}

export async function decideEndpointResponseProposal(
  cl: pg.PoolClient,
  input: { orgId: string; userId: string; proposalId: string; decision: "approve" | "reject"; requestId?: string },
) {
  const cur = await cl.query<{
    id: string;
    status: string;
    proposer_id: string;
    expires_at: Date;
    execution_mode: string;
  }>(
    "select id, status, proposer_id, expires_at, execution_mode from endpoint.response_proposals where id=$1 and organisation_id=$2",
    [input.proposalId, input.orgId],
  );
  const row = cur.rows[0];
  if (!row) throw notFound();
  if (row.status !== "pending_approval") {
    throw new AppError(409, "invalid_state", `Proposal is in '${row.status}' state and cannot be ${input.decision}d.`);
  }
  if (input.decision === "approve") {
    if (row.proposer_id === input.userId) {
      await writeAudit(cl, {
        orgId: input.orgId,
        actorId: input.userId,
        action: "endpoint.response.approve",
        targetType: "endpoint_response",
        targetId: row.id,
        result: "denied",
        requestId: input.requestId,
        metadata: { reason: "separation_of_duties_violation" },
      });
      throw new AppError(403, "separation_of_duties", "Proposer cannot approve their own endpoint response proposal.");
    }
    if (row.expires_at.getTime() <= Date.now()) {
      throw new AppError(409, "proposal_expired", "Response proposal approval window has expired.");
    }
  }
  const nextStatus = input.decision === "approve" ? "approved" : "rejected";
  const r = await cl.query(
    "update endpoint.response_proposals set status=$3, approver_id=$4, updated_at=now() where id=$1 and organisation_id=$2 returning *",
    [row.id, input.orgId, nextStatus, input.userId],
  );
  await writeAudit(cl, {
    orgId: input.orgId,
    actorId: input.userId,
    action: `endpoint.response.${input.decision}`,
    targetType: "endpoint_response",
    targetId: row.id,
    result: "success",
    requestId: input.requestId,
  });
  return r.rows[0];
}
