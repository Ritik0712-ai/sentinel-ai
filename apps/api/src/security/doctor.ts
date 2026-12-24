import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const uuid = z.string().uuid();
const STALE_MS = 24 * 60 * 60 * 1000;

export type DoctorCheckStatus = "pass" | "fail" | "unknown" | "inaccessible" | "unsupported" | "stale";
export type DoctorCategory =
  | "ports"
  | "firewall"
  | "encryption"
  | "os_security"
  | "vulnerabilities"
  | "processes"
  | "fim"
  | "agent_health";

interface DraftCheck {
  deviceId: string | null;
  deviceName: string;
  checkCode: string;
  category: DoctorCategory;
  title: string;
  status: DoctorCheckStatus;
  severity: "info" | "low" | "medium" | "high" | "critical";
  confidence: "low" | "medium" | "high";
  evidence: Record<string, unknown>;
  explanation: string;
  recommendedRemediation: string;
  remediationSteps: string[];
  expectedEffect: string;
  potentialConsequences: string;
  verificationInstructions: string;
}

interface DeviceRow {
  id: string;
  hostname: string;
  display_name: string;
  os_family: string;
  os_version: string | null;
  status: string;
  last_heartbeat_at: Date | string | null;
  blind_spots: unknown;
  capabilities: Record<string, unknown> | null;
}

function gradeFromScore(score: number | null): "A" | "B" | "C" | "D" | "F" | null {
  if (score === null) return null;
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

function isStale(ts: Date | string | null | undefined, nowMs: number): boolean {
  if (!ts) return true;
  const d = new Date(ts).getTime();
  return !Number.isFinite(d) || nowMs - d > STALE_MS;
}

function remediationForCategory(cat: DoctorCategory, osFamily: string): {
  steps: string[];
  expected: string;
  consequences: string;
  verify: string;
} {
  if (cat === "ports") {
    return {
      steps: [
        "Inspect the unexpected listening socket and confirm which process owns it.",
        "If the service is unnecessary, stop or reconfigure it to bind only to 127.0.0.1.",
        "If the service is authorized and expected, record it in Port Baselines under Endpoints & Devices.",
      ],
      expected: "Reduces unintended network or local attack surface from exposed sockets.",
      consequences: "Stopping an active service may interrupt local development tools or applications using that port.",
      verify: "Run a fresh Security Check and confirm the listening port check transitions to Pass.",
    };
  }
  if (cat === "firewall") {
    const cmd = osFamily === "macos"
      ? "Open System Settings → Network → Firewall and enable the firewall."
      : osFamily === "linux"
        ? "Review host firewall rules (ufw status or nft list ruleset) and allow only required ports."
        : "Open Windows Security → Firewall & network protection and enable Domain/Private/Public profiles.";
    return {
      steps: [cmd, "Confirm inbound exceptions match only explicitly authorized applications."],
      expected: "Blocks unsolicited inbound connections from untrusted local networks.",
      consequences: "Misconfigured inbound rules can block LAN file sharing, SSH, or local test servers.",
      verify: "Re-run the Sentinel agent snapshot and Security Doctor check.",
    };
  }
  if (cat === "encryption") {
    const cmd = osFamily === "macos"
      ? "Open System Settings → Privacy & Security → FileVault and confirm full-disk encryption is On."
      : osFamily === "linux"
        ? "Verify LUKS disk encryption status with lsblk -f."
        : "Open Settings → Privacy & security → Device encryption / BitLocker.";
    return {
      steps: [cmd, "Ensure the recovery key is stored offline in an approved vault before enabling."],
      expected: "Protects data at rest if the device is lost or stolen.",
      consequences: "Initial encryption takes time; losing both password and recovery key causes permanent data loss.",
      verify: "Confirm the OS configuration snapshot reports encryption enabled and rescan.",
    };
  }
  if (cat === "os_security") {
    return {
      steps: [
        "Review the flagged OS security setting in the host's native security console.",
        "Enable recommended protections (e.g., Gatekeeper/SIP on macOS, unattended upgrades on Linux, Defender/SmartScreen on Windows).",
      ],
      expected: "Strengthens operating-system baseline defenses against unauthorized code or tampering.",
      consequences: "Unsigned developer binaries may require explicit allowlisting once enforced.",
      verify: "Collect a fresh agent config snapshot and run Security Doctor again.",
    };
  }
  if (cat === "vulnerabilities") {
    return {
      steps: [
        "Review affected packages and advisory identifiers under Endpoints & Devices → Software.",
        "Upgrade vulnerable packages to the fixed versions via your OS package manager (e.g., brew upgrade / apt upgrade).",
        "Restart affected applications after updating shared libraries.",
      ],
      expected: "Eliminates known exploitable vulnerabilities in installed host software.",
      consequences: "Major package upgrades may introduce breaking API or CLI flag changes.",
      verify: "Wait for updated software inventory telemetry, run OSV check, and rescan Security Doctor.",
    };
  }
  if (cat === "processes") {
    return {
      steps: [
        "Inspect the flagged process name and owner using your OS activity monitor.",
        "Confirm whether the binary belongs to an authorized workflow or recent install.",
        "If unexpected, isolate the host manually before investigating further.",
      ],
      expected: "Ensures suspicious execution indicators are triaged by a human operator.",
      consequences: "Terminating system or active user processes prematurely can cause unsaved work loss.",
      verify: "Re-collect a process snapshot and confirm the finding is resolved or documented.",
    };
  }
  if (cat === "fim") {
    return {
      steps: [
        "Compare the modified file's SHA-256 hash and modification time against your change log.",
        "If the edit was unauthorized, restore the file from a verified backup.",
        "If intentional, update the approved FIM baseline hash.",
      ],
      expected: "Detects unauthorized edits to monitored configuration and policy files.",
      consequences: "Blindly updating baselines without review can hide real tampering.",
      verify: "Trigger an agent FIM check and rescan Security Doctor.",
    };
  }
  return {
    steps: [
      "Verify the Sentinel endpoint agent is running (`python3 agents/sentinel-agent/sentinel_agent.py status`).",
      "Check connectivity and confirm the device credential has not been paused or revoked.",
    ],
    expected: "Restores continuous telemetry so checks remain fresh and accurate.",
    consequences: "While offline, Security Doctor marks telemetry-dependent checks as stale.",
    verify: "Confirm last heartbeat updates within the last 5 minutes and rescan.",
  };
}

export function classifyAssessmentStatus(verified: number, coveragePct: number): "unassessed" | "partial" | "complete" {
  if (verified === 0) return "unassessed";
  if (coveragePct < 75) return "partial";
  return "complete";
}

export function buildCoverageWarning(status: "unassessed" | "partial" | "complete", coveragePct: number, total: number, verified: number): string | null {
  const unverified = Math.max(0, total - verified);
  if (status === "unassessed") {
    return "No checks could be verified yet. Enroll a device and collect fresh telemetry before relying on Security Doctor.";
  }
  if (status === "partial") {
    return `Partial assessment (${coveragePct}% coverage): ${unverified} of ${total} checks could not be verified (unknown, inaccessible, unsupported, or stale) and are excluded from this score. Do not treat this as a complete system security assessment.`;
  }
  return null;
}

export function computeDoctorSummary(checks: Array<{ status: DoctorCheckStatus }>) {
  const counts = {
    pass: 0,
    fail: 0,
    unknown: 0,
    inaccessible: 0,
    unsupported: 0,
    stale: 0,
  };
  for (const c of checks) counts[c.status] += 1;
  const total = checks.length;
  const verified = counts.pass + counts.fail;
  const coveragePct = total > 0 ? Math.round((verified / total) * 100) : 0;
  const score = verified > 0 ? Math.round((counts.pass / verified) * 100) : null;
  const assessmentStatus = classifyAssessmentStatus(verified, coveragePct);
  // Never award a reassuring letter grade on a partial (<75% coverage) assessment
  const grade = assessmentStatus === "complete" ? gradeFromScore(score) : null;
  const coverageWarning = buildCoverageWarning(assessmentStatus, coveragePct, total, verified);
  return { counts, total, verified, unverified: Math.max(0, total - verified), coveragePct, score, grade, assessmentStatus, coverageWarning };
}

export function registerSecurityDoctorRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  app.route({
    method: "GET",
    url: `${O}/:orgId/doctor/overview`,
    config: { access: "application.read" },
    handler: async (req) =>
      scoped(c, req, "application.read", async (cl, p) => {
        const q = req.query as { device_id?: string };
        const deviceFilter = q.device_id && uuid.safeParse(q.device_id).success ? q.device_id : null;
        const devicesRes = await cl.query<{ id: string; hostname: string; display_name: string; os_family: string; status: string; last_heartbeat_at: string | null }>(
          `select id, hostname, display_name, os_family, status, last_heartbeat_at
             from endpoint.devices
            where organisation_id=$1
            order by display_name asc`,
          [p.orgId],
        );
        const runsRes = await cl.query<{
          id: string;
          device_id: string | null;
          scope_label: string;
          score: number | null;
          grade: string | null;
          coverage_pct: number;
          total_checks: number;
          verified_checks: number;
          passed_count: number;
          failed_count: number;
          unknown_count: number;
          inaccessible_count: number;
          unsupported_count: number;
          stale_count: number;
          limitations: string[];
          scoring_methodology: string;
          ai_explanation: string | null;
          created_at: string;
        }>(
          `select id, device_id, scope_label, score, grade, coverage_pct, total_checks, verified_checks,
                  passed_count, failed_count, unknown_count, inaccessible_count, unsupported_count, stale_count,
                  limitations, scoring_methodology, ai_explanation, created_at
             from endpoint.doctor_runs
            where organisation_id=$1 ${deviceFilter ? "and device_id=$2" : ""}
            order by created_at desc
            limit 10`,
          deviceFilter ? [p.orgId, deviceFilter] : [p.orgId],
        );
        const enrichedRuns = runsRes.rows.map((r) => {
          const assessmentStatus = classifyAssessmentStatus(r.verified_checks, r.coverage_pct);
          return {
            ...r,
            grade: assessmentStatus === "complete" ? r.grade : null,
            assessment_status: assessmentStatus,
            unverified_count: Math.max(0, r.total_checks - r.verified_checks),
            coverage_warning: buildCoverageWarning(assessmentStatus, r.coverage_pct, r.total_checks, r.verified_checks),
          };
        });
        const latestRun = enrichedRuns[0] ?? null;
        const checksRes = latestRun
          ? await cl.query(
              `select id, run_id, device_id, device_name, check_code, category, title, status, severity,
                      confidence, resolution_state, dismissal_reason, evidence, explanation,
                      recommended_remediation, remediation_steps, expected_effect, potential_consequences,
                      verification_instructions, observed_at, updated_at
                 from endpoint.doctor_check_results
                where organisation_id=$1 and run_id=$2
                order by case status when 'fail' then 0 when 'inaccessible' then 1 when 'stale' then 2 when 'unknown' then 3 when 'unsupported' then 4 else 5 end,
                         case severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 when 'low' then 3 else 4 end,
                         title asc`,
              [p.orgId, latestRun.id],
            )
          : { rows: [] };
        return {
          devices: devicesRes.rows,
          latest_run: latestRun,
          runs: enrichedRuns,
          checks: checksRes.rows,
        };
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/doctor/run`,
    config: { access: "incident.manage" },
    handler: async (req, reply) =>
      scoped(c, req, "incident.manage", async (cl, p) => {
        const parsed = z.object({ device_id: uuid.optional() }).strict().safeParse(req.body ?? {});
        if (!parsed.success) throw new AppError(400, "invalid_body", "Invalid request body");
        const deviceId = parsed.data.device_id ?? null;

        const devRes = await cl.query<DeviceRow>(
          `select id, hostname, display_name, os_family, os_version, status, last_heartbeat_at, blind_spots, capabilities
             from endpoint.devices
            where organisation_id=$1 ${deviceId ? "and id=$2" : ""}
            order by display_name asc`,
          deviceId ? [p.orgId, deviceId] : [p.orgId],
        );
        if (deviceId && devRes.rows.length === 0) throw notFound();

        const nowMs = Date.now();
        const drafts: DraftCheck[] = [];
        const limitations: string[] = [];

        if (devRes.rows.length === 0) {
          limitations.push("No enrolled devices found. Enroll an authorized host under Endpoints & Devices to run host checks.");
          const rem = remediationForCategory("agent_health", "macos");
          drafts.push({
            deviceId: null,
            deviceName: "Workspace",
            checkCode: "DOC-COVERAGE-00",
            category: "agent_health",
            title: "Endpoint telemetry coverage unavailable",
            status: "unknown",
            severity: "info",
            confidence: "high",
            evidence: { enrolled_devices: 0 },
            explanation: "Zero devices are enrolled in this workspace, so host security posture cannot be measured yet.",
            recommendedRemediation: "Enroll an authorized machine using the Python endpoint agent.",
            remediationSteps: rem.steps,
            expectedEffect: rem.expected,
            potentialConsequences: rem.consequences,
            verificationInstructions: rem.verify,
          });
        } else {
          for (const d of devRes.rows) {
            const devLabel = d.display_name || d.hostname;
            const heartbeatStale = isStale(d.last_heartbeat_at, nowMs);
            const blindSpots = Array.isArray(d.blind_spots) ? d.blind_spots.map(String) : [];
            if (blindSpots.length > 0) {
              limitations.push(`${devLabel}: ${blindSpots[0]}`);
            }

            // Load device telemetry sequentially (single pg.PoolClient)
            const openFindingsRes = await cl.query<{
              category: string;
              check_code: string;
              title: string;
              severity: string;
              confidence: string;
              evidence: Record<string, unknown>;
              remediation: string | null;
            }>(
              `select category, check_code, title, severity, confidence, evidence, remediation
                 from endpoint.os_findings
                where organisation_id=$1 and device_id=$2 and status in ('open','acknowledged')`,
              [p.orgId, d.id],
            );
            const fimCountRes = await cl.query<{ n: number }>(
              `select count(*)::int as n from endpoint.fim_baselines where organisation_id=$1 and device_id=$2`,
              [p.orgId, d.id],
            );
            const swCountRes = await cl.query<{ n: number }>(
              `select count(*)::int as n from endpoint.software_inventory where organisation_id=$1 and device_id=$2`,
              [p.orgId, d.id],
            );
            const portBaseRes = await cl.query<{ n: number }>(
              `select count(*)::int as n from endpoint.port_baselines where organisation_id=$1 and device_id=$2`,
              [p.orgId, d.id],
            );
            const latestConfigEvtRes = await cl.query<{ payload: Record<string, unknown>; occurred_at: string }>(
              `select payload, occurred_at from endpoint.events
                where organisation_id=$1 and device_id=$2 and event_type='config.security_snapshot'
                order by occurred_at desc limit 1`,
              [p.orgId, d.id],
            );
            const latestPortsEvtRes = await cl.query<{ occurred_at: string }>(
              `select occurred_at from endpoint.events
                where organisation_id=$1 and device_id=$2 and event_type='network.ports_snapshot'
                order by occurred_at desc limit 1`,
              [p.orgId, d.id],
            );
            const latestProcEvtRes = await cl.query<{ occurred_at: string }>(
              `select occurred_at from endpoint.events
                where organisation_id=$1 and device_id=$2 and event_type='process.snapshot'
                order by occurred_at desc limit 1`,
              [p.orgId, d.id],
            );

            const byCat = (cat: string) => openFindingsRes.rows.filter((f) => f.category === cat);
            const cfgPayload = latestConfigEvtRes.rows[0]?.payload ?? {};
            const cfgChecks = Array.isArray((cfgPayload as { checks?: unknown[] }).checks)
              ? ((cfgPayload as { checks: Array<Record<string, unknown>> }).checks)
              : [];
            const cfgStale = isStale(latestConfigEvtRes.rows[0]?.occurred_at, nowMs);

            // 1. Agent health & heartbeat freshness
            {
              const rem = remediationForCategory("agent_health", d.os_family);
              const healthy = d.status === "active" && !heartbeatStale;
              drafts.push({
                deviceId: d.id,
                deviceName: devLabel,
                checkCode: "DOC-HEALTH-01",
                category: "agent_health",
                title: "Endpoint agent health and telemetry freshness",
                status: healthy ? "pass" : d.last_heartbeat_at ? "stale" : "unknown",
                severity: healthy ? "info" : "medium",
                confidence: "high",
                evidence: { device_status: d.status, last_heartbeat_at: d.last_heartbeat_at, blind_spot_count: blindSpots.length },
                explanation: healthy
                  ? `Agent is active and reported within the past 24 hours (${blindSpots.length} blind spot disclosure(s)).`
                  : d.last_heartbeat_at
                    ? "Agent heartbeat is older than 24 hours or device is paused/offline; checks may reflect stale state."
                    : "Device is enrolled but has not transmitted a heartbeat yet.",
                recommendedRemediation: healthy ? "No action required; keep periodic heartbeats enabled." : rem.steps[0]!,
                remediationSteps: rem.steps,
                expectedEffect: rem.expected,
                potentialConsequences: rem.consequences,
                verificationInstructions: rem.verify,
              });
            }

            // 2. Unexpected listening services (ports)
            {
              const rem = remediationForCategory("ports", d.os_family);
              const portFindings = byCat("port");
              const hasPorts = Boolean(latestPortsEvtRes.rows[0]);
              const status: DoctorCheckStatus = !hasPorts
                ? "unknown"
                : isStale(latestPortsEvtRes.rows[0]?.occurred_at, nowMs)
                  ? "stale"
                  : portFindings.length > 0
                    ? "fail"
                    : "pass";
              drafts.push({
                deviceId: d.id,
                deviceName: devLabel,
                checkCode: "DOC-PORTS-01",
                category: "ports",
                title: "Unexpected listening network services",
                status,
                severity: portFindings.length > 0 ? "high" : "info",
                confidence: hasPorts ? "high" : "low",
                evidence: { open_port_findings: portFindings.length, baselined_ports: portBaseRes.rows[0]?.n ?? 0 },
                explanation:
                  status === "fail"
                    ? `${portFindings.length} unapproved listening service finding(s) detected on ${devLabel}.`
                    : status === "pass"
                      ? "All observed listening ports match approved baselines or safe defaults."
                      : status === "stale"
                        ? "Port snapshot is older than 24 hours; run a fresh agent collection cycle."
                        : "No listening-port snapshot has been received from this device yet.",
                recommendedRemediation: status === "fail" ? (portFindings[0]?.remediation ?? rem.steps[0]!) : "Maintain minimal listening services and review baselines periodically.",
                remediationSteps: rem.steps,
                expectedEffect: rem.expected,
                potentialConsequences: rem.consequences,
                verificationInstructions: rem.verify,
              });
            }

            // 3. Firewall configuration
            {
              const rem = remediationForCategory("firewall", d.os_family);
              const fw = cfgChecks.find((x) => String(x.name ?? x.code ?? "").toLowerCase().includes("firewall"));
              const fwState = fw ? String(fw.status ?? fw.state ?? "").toLowerCase() : "";
              let status: DoctorCheckStatus = "unknown";
              if (!latestConfigEvtRes.rows[0]) status = "unknown";
              else if (cfgStale) status = "stale";
              else if (fwState === "inaccessible" || fwState === "permission_denied") status = "inaccessible";
              else if (fwState === "unsupported") status = "unsupported";
              else if (fwState === "enabled" || fwState === "pass" || fwState === "on" || fw?.passed === true) status = "pass";
              else if (fwState === "disabled" || fwState === "fail" || fwState === "off" || fw?.passed === false) status = "fail";
              else if (blindSpots.some((b) => b.toLowerCase().includes("firewall"))) status = "inaccessible";
              drafts.push({
                deviceId: d.id,
                deviceName: devLabel,
                checkCode: "DOC-FIREWALL-01",
                category: "firewall",
                title: "Host firewall configuration",
                status,
                severity: status === "fail" ? "high" : "info",
                confidence: status === "pass" || status === "fail" ? "high" : "low",
                evidence: { os_family: d.os_family, reported: fw ?? null },
                explanation:
                  status === "pass"
                    ? "Host firewall is reported enabled."
                    : status === "fail"
                      ? "Host firewall is disabled, allowing unsolicited inbound traffic."
                      : status === "inaccessible"
                        ? "Agent lacks elevation to read the OS firewall state (non-root blind spot)."
                        : status === "stale"
                          ? "Latest OS configuration snapshot is older than 24 hours."
                          : "Firewall telemetry is unavailable for this device.",
                recommendedRemediation: rem.steps[0]!,
                remediationSteps: rem.steps,
                expectedEffect: rem.expected,
                potentialConsequences: rem.consequences,
                verificationInstructions: rem.verify,
              });
            }

            // 4. Full-disk encryption
            {
              const rem = remediationForCategory("encryption", d.os_family);
              const enc = cfgChecks.find((x) => {
                const k = String(x.name ?? x.code ?? "").toLowerCase();
                return k.includes("filevault") || k.includes("encrypt") || k.includes("bitlocker") || k.includes("luks");
              });
              const encState = enc ? String(enc.status ?? enc.state ?? "").toLowerCase() : "";
              let status: DoctorCheckStatus = "unknown";
              if (!latestConfigEvtRes.rows[0]) status = "unknown";
              else if (cfgStale) status = "stale";
              else if (encState === "enabled" || encState === "pass" || encState === "on" || enc?.passed === true) status = "pass";
              else if (encState === "disabled" || encState === "fail" || encState === "off" || enc?.passed === false) status = "fail";
              else if (encState === "inaccessible") status = "inaccessible";
              else if (encState === "unsupported") status = "unsupported";
              drafts.push({
                deviceId: d.id,
                deviceName: devLabel,
                checkCode: "DOC-ENCRYPT-01",
                category: "encryption",
                title: "Full-disk encryption status",
                status,
                severity: status === "fail" ? "critical" : "info",
                confidence: status === "pass" || status === "fail" ? "high" : "low",
                evidence: { os_family: d.os_family, reported: enc ?? null },
                explanation:
                  status === "pass"
                    ? "Disk encryption is enabled on this host."
                    : status === "fail"
                      ? "Disk encryption appears disabled; physical loss risks full data exposure."
                      : "Disk encryption status could not be verified from collected telemetry.",
                recommendedRemediation: rem.steps[0]!,
                remediationSteps: rem.steps,
                expectedEffect: rem.expected,
                potentialConsequences: rem.consequences,
                verificationInstructions: rem.verify,
              });
            }

            // 5. OS security configuration findings
            {
              const rem = remediationForCategory("os_security", d.os_family);
              const cfgFindings = byCat("config");
              const status: DoctorCheckStatus = !latestConfigEvtRes.rows[0]
                ? "unknown"
                : cfgStale
                  ? "stale"
                  : cfgFindings.length > 0
                    ? "fail"
                    : "pass";
              drafts.push({
                deviceId: d.id,
                deviceName: devLabel,
                checkCode: "DOC-OSCFG-01",
                category: "os_security",
                title: "Operating system security configuration baseline",
                status,
                severity: cfgFindings.some((f) => f.severity === "critical" || f.severity === "high") ? "high" : cfgFindings.length > 0 ? "medium" : "info",
                confidence: latestConfigEvtRes.rows[0] ? "medium" : "low",
                evidence: { open_config_findings: cfgFindings.length, snapshot_checks: cfgChecks.length },
                explanation:
                  status === "fail"
                    ? `${cfgFindings.length} OS configuration finding(s) require attention.`
                    : status === "pass"
                      ? "No open OS configuration findings recorded in the latest snapshot."
                      : "No fresh OS configuration snapshot available.",
                recommendedRemediation: cfgFindings[0]?.remediation ?? rem.steps[0]!,
                remediationSteps: rem.steps,
                expectedEffect: rem.expected,
                potentialConsequences: rem.consequences,
                verificationInstructions: rem.verify,
              });
            }

            // 6. Installed software vulnerabilities
            {
              const rem = remediationForCategory("vulnerabilities", d.os_family);
              const vFindings = byCat("vulnerability");
              const swCount = swCountRes.rows[0]?.n ?? 0;
              const status: DoctorCheckStatus = swCount === 0 ? "unknown" : vFindings.length > 0 ? "fail" : "pass";
              const maxSev = vFindings.some((f) => f.severity === "critical")
                ? "critical"
                : vFindings.some((f) => f.severity === "high")
                  ? "high"
                  : vFindings.length > 0
                    ? "medium"
                    : "info";
              drafts.push({
                deviceId: d.id,
                deviceName: devLabel,
                checkCode: "DOC-VULN-01",
                category: "vulnerabilities",
                title: "Installed software vulnerability exposure",
                status,
                severity: maxSev,
                confidence: swCount > 0 ? "high" : "low",
                evidence: { software_packages_indexed: swCount, open_vulnerability_findings: vFindings.length },
                explanation:
                  status === "fail"
                    ? `${vFindings.length} known vulnerability finding(s) match installed software (${swCount} packages indexed).`
                    : status === "pass"
                      ? `Zero open vulnerability findings across ${swCount} indexed package(s) (run OSV refresh regularly for freshness).`
                      : "No software inventory has been collected from this device yet.",
                recommendedRemediation: rem.steps[0]!,
                remediationSteps: rem.steps,
                expectedEffect: rem.expected,
                potentialConsequences: rem.consequences,
                verificationInstructions: rem.verify,
              });
            }

            // 7. Suspicious process indicators
            {
              const rem = remediationForCategory("processes", d.os_family);
              const procFindings = byCat("process");
              const hasProc = Boolean(latestProcEvtRes.rows[0]);
              const status: DoctorCheckStatus = !hasProc
                ? "unknown"
                : isStale(latestProcEvtRes.rows[0]?.occurred_at, nowMs)
                  ? "stale"
                  : procFindings.length > 0
                    ? "fail"
                    : "pass";
              drafts.push({
                deviceId: d.id,
                deviceName: devLabel,
                checkCode: "DOC-PROC-01",
                category: "processes",
                title: "Suspicious process execution indicators",
                status,
                severity: procFindings.length > 0 ? "high" : "info",
                confidence: hasProc ? "medium" : "low",
                evidence: { open_process_findings: procFindings.length, snapshot_mode: "periodic_non_kernel" },
                explanation:
                  status === "fail"
                    ? `${procFindings.length} suspicious process indicator(s) flagged in snapshot telemetry.`
                    : status === "pass"
                      ? "No suspicious process indicators in recent periodic snapshot (note: not kernel execve streaming)."
                      : "Process snapshot telemetry is missing or stale.",
                recommendedRemediation: rem.steps[0]!,
                remediationSteps: rem.steps,
                expectedEffect: rem.expected,
                potentialConsequences: rem.consequences,
                verificationInstructions: rem.verify,
              });
            }

            // 8. Authorized-path File Integrity Monitoring (FIM)
            {
              const rem = remediationForCategory("fim", d.os_family);
              const fimFindings = byCat("fim");
              const fimCount = fimCountRes.rows[0]?.n ?? 0;
              const status: DoctorCheckStatus = fimCount === 0 && fimFindings.length === 0 ? "unknown" : fimFindings.length > 0 ? "fail" : "pass";
              drafts.push({
                deviceId: d.id,
                deviceName: devLabel,
                checkCode: "DOC-FIM-01",
                category: "fim",
                title: "Authorized-path file integrity monitoring",
                status,
                severity: fimFindings.length > 0 ? "high" : "info",
                confidence: fimCount > 0 || fimFindings.length > 0 ? "high" : "low",
                evidence: { baselined_files: fimCount, open_fim_findings: fimFindings.length },
                explanation:
                  status === "fail"
                    ? `${fimFindings.length} monitored file integrity modification(s) detected.`
                    : status === "pass"
                      ? `${fimCount} approved baseline file(s) show no unauthorized modification.`
                      : "No FIM baseline paths are configured for this device yet.",
                recommendedRemediation: rem.steps[0]!,
                remediationSteps: rem.steps,
                expectedEffect: rem.expected,
                potentialConsequences: rem.consequences,
                verificationInstructions: rem.verify,
              });
            }
          }
        }

        // Track recurrence / resolution compared against the most recent previous run for each (device, check_code)
        const prevRunRes = await cl.query<{ id: string }>(
          `select id from endpoint.doctor_runs
            where organisation_id=$1 ${deviceId ? "and device_id=$2" : "and device_id is null"}
            order by created_at desc limit 1`,
          deviceId ? [p.orgId, deviceId] : [p.orgId],
        );
        const prevStatusMap = new Map<string, { status: string; resolution_state: string; dismissal_reason: string | null }>();
        if (prevRunRes.rows[0]) {
          const prevChecks = await cl.query<{
            device_id: string | null;
            check_code: string;
            status: string;
            resolution_state: string;
            dismissal_reason: string | null;
          }>(
            `select device_id, check_code, status, resolution_state, dismissal_reason
               from endpoint.doctor_check_results
              where organisation_id=$1 and run_id=$2`,
            [p.orgId, prevRunRes.rows[0].id],
          );
          for (const pc of prevChecks.rows) {
            prevStatusMap.set(`${pc.device_id ?? "ws"}:${pc.check_code}`, pc);
          }
        }

        const summary = computeDoctorSummary(drafts);
        if (summary.coveragePct < 100) {
          limitations.push(
            `Assessment coverage is ${summary.coveragePct}% (${summary.verified}/${summary.total} checks verified). Unknown, inaccessible, unsupported, and stale checks are excluded from the numeric score.`,
          );
        }
        limitations.push("Security Doctor is deterministic and recommendation-only; no arbitrary shell commands or host mutations are executed.");

        const scopeLabel = deviceId ? (devRes.rows[0]?.display_name || devRes.rows[0]?.hostname || "Selected device") : `All enrolled devices (${devRes.rows.length})`;
        const runIns = await cl.query<{ id: string }>(
          `insert into endpoint.doctor_runs (
             organisation_id, device_id, scope_label, score, grade, coverage_pct,
             total_checks, verified_checks, passed_count, failed_count, unknown_count,
             inaccessible_count, unsupported_count, stale_count, limitations, triggered_by
           ) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::jsonb,$16)
           returning id`,
          [
            p.orgId,
            deviceId,
            scopeLabel,
            summary.score,
            summary.grade,
            summary.coveragePct,
            summary.total,
            summary.verified,
            summary.counts.pass,
            summary.counts.fail,
            summary.counts.unknown,
            summary.counts.inaccessible,
            summary.counts.unsupported,
            summary.counts.stale,
            JSON.stringify(limitations.slice(0, 10)),
            p.userId,
          ],
        );
        const runId = runIns.rows[0]!.id;

        const savedChecks = [];
        for (const d of drafts) {
          const prev = prevStatusMap.get(`${d.deviceId ?? "ws"}:${d.checkCode}`);
          let resolutionState = "open";
          let dismissalReason: string | null = null;
          if (d.status === "pass") {
            resolutionState = prev && prev.status === "fail" ? "resolved" : "open";
          } else if (d.status === "fail") {
            if (prev?.resolution_state === "dismissed" && prev.dismissal_reason) {
              resolutionState = "dismissed";
              dismissalReason = prev.dismissal_reason;
            } else if (prev && (prev.resolution_state === "resolved" || prev.status === "pass")) {
              resolutionState = "recurring";
            } else {
              resolutionState = "open";
            }
          }
          const row = await cl.query(
            `insert into endpoint.doctor_check_results (
               organisation_id, run_id, device_id, device_name, check_code, category, title,
               status, severity, confidence, resolution_state, dismissal_reason, evidence,
               explanation, recommended_remediation, remediation_steps, expected_effect,
               potential_consequences, verification_instructions
             ) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14,$15,$16::jsonb,$17,$18,$19)
             returning *`,
            [
              p.orgId,
              runId,
              d.deviceId,
              d.deviceName,
              d.checkCode,
              d.category,
              d.title,
              d.status,
              d.severity,
              d.confidence,
              resolutionState,
              dismissalReason,
              JSON.stringify(d.evidence),
              d.explanation,
              d.recommendedRemediation,
              JSON.stringify(d.remediationSteps),
              d.expectedEffect,
              d.potentialConsequences,
              d.verificationInstructions,
            ],
          );
          savedChecks.push(row.rows[0]);
        }

        await writeAudit(cl, {
          orgId: p.orgId,
          actorId: p.userId,
          action: "doctor.run",
          targetType: "organisation",
          targetId: deviceId ?? p.orgId,
          result: "success",
          requestId: req.id,
          metadata: { run_id: runId, score: summary.score, coverage_pct: summary.coveragePct, failed: summary.counts.fail },
        });

        return reply.code(201).send({
          run_id: runId,
          score: summary.score,
          grade: summary.grade,
          coverage_pct: summary.coveragePct,
          assessment_status: summary.assessmentStatus,
          unverified_count: summary.unverified,
          coverage_warning: summary.coverageWarning,
          counts: summary.counts,
          limitations: limitations.slice(0, 10),
          checks: savedChecks,
        });
      }),
  });

  app.route({
    method: "PATCH",
    url: `${O}/:orgId/doctor/checks/:checkId`,
    config: { access: "incident.manage" },
    handler: async (req) =>
      scoped(c, req, "incident.manage", async (cl, p) => {
        const id = uuid.safeParse((req.params as { checkId: string }).checkId);
        const body = z
          .object({
            resolution_state: z.enum(["open", "acknowledged", "dismissed", "resolved"]),
            dismissal_reason: z.string().max(500).optional().nullable(),
          })
          .strict()
          .safeParse(req.body);
        if (!id.success || !body.success) throw new AppError(400, "invalid_body", "Invalid check update");
        if (body.data.resolution_state === "dismissed" && (!body.data.dismissal_reason || body.data.dismissal_reason.trim().length < 5)) {
          throw new AppError(400, "reason_required", "A written justification (minimum 5 characters) is required to dismiss a finding.");
        }
        const upd = await cl.query(
          `update endpoint.doctor_check_results
              set resolution_state=$3,
                  dismissal_reason=case when $3='dismissed' then $4 else null end,
                  updated_at=now()
            where organisation_id=$1 and id=$2
            returning *`,
          [p.orgId, id.data, body.data.resolution_state, body.data.dismissal_reason?.trim() ?? null],
        );
        if (!upd.rows[0]) throw notFound();
        await writeAudit(cl, {
          orgId: p.orgId,
          actorId: p.userId,
          action: "doctor.check.update",
          targetType: "doctor_check",
          targetId: id.data,
          result: "success",
          requestId: req.id,
          metadata: { resolution_state: body.data.resolution_state },
        });
        return upd.rows[0];
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/doctor/runs/:runId/explain`,
    config: { access: "investigation.run" },
    handler: async (req) =>
      scoped(c, req, "investigation.run", async (cl, p) => {
        const runId = uuid.safeParse((req.params as { runId: string }).runId);
        if (!runId.success) throw notFound();
        const run = (await cl.query(
          `select id, score, grade, coverage_pct, passed_count, failed_count, unknown_count, inaccessible_count, unsupported_count, stale_count
             from endpoint.doctor_runs where organisation_id=$1 and id=$2`,
          [p.orgId, runId.data],
        )).rows[0];
        if (!run) throw notFound();
        const failed = (await cl.query<{ title: string; severity: string; device_name: string; recommended_remediation: string }>(
          `select title, severity, device_name, recommended_remediation
             from endpoint.doctor_check_results
            where organisation_id=$1 and run_id=$2 and status='fail'
            order by case severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end
            limit 6`,
          [p.orgId, runId.data],
        )).rows;
        const summary = failed.length === 0
          ? `Deterministic summary: ${run.passed_count} check(s) passed with ${run.coverage_pct}% coverage (score ${run.score ?? "unassessed"}). No verified failures require immediate action; review ${run.unknown_count + run.inaccessible_count + run.stale_count} unverified check(s) to increase coverage.`
          : `Deterministic priority summary (advisory only — no host commands executed): ${failed.length} failed check(s) lowered the verified score to ${run.score}/100 (Grade ${run.grade}, ${run.coverage_pct}% coverage). Top priorities: ${failed.map((f, i) => `${i + 1}) [${f.severity.toUpperCase()}] ${f.device_name} — ${f.title}: ${f.recommended_remediation}`).join(" ")}`;
        await cl.query(
          `update endpoint.doctor_runs set ai_explanation=$3 where organisation_id=$1 and id=$2`,
          [p.orgId, runId.data, summary],
        );
        return { run_id: runId.data, explanation: summary, advisory_only: true };
      }),
  });
}
