import { CONTENT_W, MARGIN_L, PALETTE, PdfCanvas } from "./design-system.js";
import type { IncidentPdfReportData, MetricCardItem, SecurityAssessmentReportData } from "./types.js";

export async function renderSecurityAssessmentPdf(data: SecurityAssessmentReportData): Promise<Buffer> {
  const c = new PdfCanvas(data.meta);
  c.drawHeaderBanner();

  // ── Section 1: Executive Summary ──
  c.drawSectionHeading(
    "01",
    "Executive Summary",
    "Evidence-backed snapshot derived exclusively from authorized records in this report scope.",
    120,
  );

  const m = data.metrics;
  const kpis: MetricCardItem[] = [
    {
      label: "Security Posture",
      value: m.postureScore !== null ? `${m.postureScore}/100` : "Unassessed",
      subtext: m.postureGrade ? `Grade ${m.postureGrade}` : "No telemetry score",
      tone: m.postureScore === null ? "default" : m.postureScore >= 75 ? "teal" : m.postureScore >= 50 ? "warn" : "crit",
    },
    { label: "Security Events", value: String(m.eventsTotal), subtext: "Ingested in scope" },
    { label: "Alerts Triggered", value: String(m.alertsTotal), subtext: "Rule & UEBA matches", tone: m.alertsTotal > 0 ? "warn" : "default" },
    { label: "Open Incidents", value: String(m.openIncidents), subtext: `${m.resolvedIncidents} resolved`, tone: m.openIncidents > 0 ? "high" : "ok" },
    {
      label: "Open Vulnerabilities",
      value: String(m.openVulnerabilities),
      subtext: `${data.vulnerabilities.kevCount} CISA KEV`,
      tone: data.vulnerabilities.kevCount > 0 ? "crit" : m.openVulnerabilities > 0 ? "warn" : "ok",
    },
    { label: "Pending Responses", value: String(m.pendingResponses), subtext: "Awaiting human review", tone: m.pendingResponses > 0 ? "warn" : "default" },
    {
      label: "Monitored Devices",
      value: m.monitoredDevices !== null ? String(m.monitoredDevices) : "N/A",
      subtext: m.activeDevices !== null ? `${m.activeDevices} active online` : "Workspace-level only",
      tone: m.monitoredDevices ? "teal" : "default",
    },
    {
      label: "Telemetry Coverage",
      value: `${m.telemetryCoveragePct}%`,
      subtext: "Apps w/ active integration",
      tone: m.telemetryCoveragePct >= 80 ? "ok" : m.telemetryCoveragePct > 0 ? "warn" : "default",
    },
  ];
  c.drawMetricGrid(kpis, 4);

  c.drawCallout("teal", "Assessment Summary", data.executiveSummary);

  // ── Section 2: Security Posture ──
  c.drawSectionHeading(
    "02",
    "Security Posture & Methodology",
    "Explainable deterministic score breakdown derived from open KEV/vulnerabilities, active incidents, web checks, and telemetry coverage.",
    130,
  );
  c.ensureSpace(122);
  const gy = c.y;
  const leftW = 195;
  const rightW = CONTENT_W - leftW - 10;
  c.drawPostureGauge(MARGIN_L, gy, leftW, 114, data.posture.score, data.posture.grade);
  c.drawHorizontalBarChart(MARGIN_L + leftW + 10, gy, rightW, 114, "Open Risk Distribution (Combined)", [
    { label: "Critical", value: data.vulnerabilities.bySeverity.critical + data.incidents.bySeverity.critical, color: PALETTE.crit },
    { label: "High", value: data.vulnerabilities.bySeverity.high + data.incidents.bySeverity.high, color: PALETTE.high },
    { label: "Medium", value: data.vulnerabilities.bySeverity.medium + data.incidents.bySeverity.medium, color: PALETTE.med },
    { label: "Low", value: data.vulnerabilities.bySeverity.low + data.incidents.bySeverity.low, color: PALETTE.low },
  ]);
  c.y = gy + 124;

  c.ensureSpace(70);
  c.drawTrendChart(MARGIN_L, c.y, CONTENT_W, data.posture.history.length >= 2 ? 96 : 52, data.posture.history);
  c.y += (data.posture.history.length >= 2 ? 96 : 52) + 10;

  if (data.posture.deductions.length > 0) {
    c.drawTable(
      [
        { key: "factor", label: "Scoring Factor", width: 145 },
        { key: "impact", label: "Points", width: 55, align: "right" },
        { key: "explanation", label: "Basis / Formula Explanation", width: CONTENT_W - 200 },
      ],
      data.posture.deductions.map((d) => ({
        factor: d.factor,
        impact: d.impact === 0 ? "0" : `-${d.impact}`,
        explanation: d.explanation,
      })),
    );
  }
  c.drawParagraph(data.posture.disclaimer, { size: 7.2, color: PALETTE.muted });

  // ── Section 3: Vulnerability Assessment ──
  c.drawSectionHeading(
    "03",
    "Vulnerability Assessment",
    `Repositories registered: ${data.vulnerabilities.repositoriesTotal} (${data.vulnerabilities.repositoriesScanned} scanned)  |  SBOM components indexed: ${data.vulnerabilities.sbomComponents}  |  Resolved findings: ${data.vulnerabilities.resolvedCount}.`,
    115,
  );
  c.ensureSpace(112);
  const vy = c.y;
  const halfW = (CONTENT_W - 10) / 2;
  c.drawDonutChart(MARGIN_L, vy, halfW, 102, "Open Vulnerabilities by Severity", [
    { label: "Critical", value: data.vulnerabilities.bySeverity.critical, color: PALETTE.crit },
    { label: "High", value: data.vulnerabilities.bySeverity.high, color: PALETTE.high },
    { label: "Medium", value: data.vulnerabilities.bySeverity.medium, color: PALETTE.med },
    { label: "Low", value: data.vulnerabilities.bySeverity.low, color: PALETTE.low },
  ]);
  c.drawHorizontalBarChart(MARGIN_L + halfW + 10, vy, halfW, 102, "Supply Chain Indicators", [
    { label: "CISA KEV", value: data.vulnerabilities.kevCount, color: PALETTE.crit },
    { label: "Open Vulns", value: data.vulnerabilities.totalCount, color: PALETTE.high },
    { label: "Resolved", value: data.vulnerabilities.resolvedCount, color: PALETTE.ok },
    { label: "Scanned", value: data.vulnerabilities.repositoriesScanned, color: PALETTE.teal },
  ]);
  c.y = vy + 112;

  c.drawTable(
    [
      { key: "advisory", label: "Advisory", width: 92, type: "mono" },
      { key: "severity", label: "Severity", width: 54, type: "severity" },
      { key: "asset", label: "Component / App", width: 102 },
      { key: "versions", label: "Installed -> Fixed", width: 78, type: "mono" },
      { key: "status", label: "Status", width: 64, type: "status" },
      { key: "remediation", label: "Title / Remediation", width: CONTENT_W - 390 },
    ],
    data.vulnerabilities.findings.map((v) => ({
      advisory: v.isKev ? `${v.advisoryId} [KEV]` : v.advisoryId,
      severity: v.severity,
      asset: `${v.component} (${v.applicationName})`,
      versions: `${v.installedVersion} -> ${v.fixedVersion}`,
      status: v.status,
      remediation: v.remediation || v.title,
    })),
    data.vulnerabilities.repositoriesTotal === 0
      ? "No repositories registered or scanned in this scope. Zero findings does not mean dependencies are free of vulnerabilities."
      : "No open vulnerability findings recorded for scanned repositories in this scope.",
  );

  // ── Section 4: Incident Analysis ──
  c.drawSectionHeading(
    "04",
    "Incident Analysis",
    `Total incidents: ${data.incidents.totalCount} (${data.incidents.openCount} open, ${data.incidents.resolvedCount} resolved/closed).`,
    110,
  );
  c.ensureSpace(106);
  const iy = c.y;
  c.drawHorizontalBarChart(MARGIN_L, iy, CONTENT_W, 96, "Open Incidents by Severity", [
    { label: "Critical", value: data.incidents.bySeverity.critical, color: PALETTE.crit },
    { label: "High", value: data.incidents.bySeverity.high, color: PALETTE.high },
    { label: "Medium", value: data.incidents.bySeverity.medium, color: PALETTE.med },
    { label: "Low", value: data.incidents.bySeverity.low, color: PALETTE.low },
  ]);
  c.y = iy + 106;

  c.drawTable(
    [
      { key: "title", label: "Incident", width: 152 },
      { key: "severity", label: "Severity", width: 56, type: "severity" },
      { key: "status", label: "Status", width: 68, type: "status" },
      { key: "updated", label: "Updated (UTC)", width: 76, type: "mono" },
      { key: "context", label: "Asset & Evidence Summary", width: CONTENT_W - 352 },
    ],
    data.incidents.recent.map((inc) => ({
      title: inc.title,
      severity: inc.severity,
      status: inc.status,
      updated: inc.updatedAt.slice(0, 16).replace("T", " "),
      context: `${inc.applicationName}/${inc.environmentName}: ${inc.summary} Next: ${inc.recommendedStep}`,
    })),
    "No security incidents recorded in this scope.",
  );

  // ── Section 5: Endpoint Security ──
  c.drawSectionHeading(
    "05",
    "Endpoint Security",
    data.endpoints.includedInScope
      ? `Registered devices: ${data.endpoints.totalDevices} (${data.endpoints.activeDevices} active, ${data.endpoints.offlineDevices} offline/paused)  |  Open/recorded findings: ${data.endpoints.totalFindings}.`
      : "Endpoint device telemetry is workspace-scoped.",
    85,
  );
  if (!data.endpoints.includedInScope) {
    c.drawCallout("neutral", "Single-Project Scope Note", [
      data.endpoints.note ??
        "Endpoint monitoring agents are bound to the workspace rather than an individual application. Generate a workspace-wide or Endpoint Security Assessment PDF to inspect device inventory and host findings.",
    ]);
  } else {
    c.drawTable(
      [
        { key: "device", label: "Device", width: 118 },
        { key: "os", label: "Platform / Arch", width: 102 },
        { key: "agent", label: "Agent", width: 48, type: "mono" },
        { key: "status", label: "Status", width: 62, type: "status" },
        { key: "heartbeat", label: "Last Heartbeat", width: 90, type: "mono" },
        { key: "blind", label: "Blind Spots", width: CONTENT_W - 420 },
      ],
      data.endpoints.devices.map((d) => ({
        device: `${d.displayName} (${d.hostname})`,
        os: `${d.osFamily} ${d.osVersion} ${d.architecture}`.trim(),
        agent: d.agentVersion || "—",
        status: d.status,
        heartbeat: d.lastHeartbeatAt ? d.lastHeartbeatAt.slice(0, 16).replace("T", " ") : "Never",
        blind: d.blindSpots.length > 0 ? `${d.blindSpots.length} noted` : "None reported",
      })),
      "No authorized endpoint devices enrolled in this workspace.",
    );

    if (data.endpoints.byCategory.length > 0) {
      c.ensureSpace(94);
      const ey = c.y;
      c.drawHorizontalBarChart(
        MARGIN_L,
        ey,
        CONTENT_W,
        88,
        "Endpoint Findings by Category",
        data.endpoints.byCategory.map((bc, idx) => ({
          label: bc.category,
          value: bc.count,
          color: [PALETTE.high, PALETTE.teal, PALETTE.med, PALETTE.crit, PALETTE.low][idx % 5]!,
        })),
      );
      c.y = ey + 96;
    }

    c.drawTable(
      [
        { key: "device", label: "Host", width: 108 },
        { key: "category", label: "Category", width: 54 },
        { key: "severity", label: "Severity", width: 56, type: "severity" },
        { key: "status", label: "Status", width: 62, type: "status" },
        { key: "title", label: "Finding & Remediation", width: CONTENT_W - 280 },
      ],
      data.endpoints.findings.map((f) => ({
        device: f.hostname,
        category: f.category,
        severity: f.severity,
        status: f.status,
        title: `${f.title} | Confidence: ${f.confidence}. ${f.remediation}`,
      })),
      "No endpoint findings recorded for enrolled devices.",
    );

    if (data.endpoints.blindSpots.length > 0) {
      c.drawCallout("warn", "Reported Endpoint Monitoring Blind Spots", data.endpoints.blindSpots.slice(0, 8));
    }
  }

  // ── Section 6: Application & Website Security ──
  if (data.scopeKind !== "endpoint") {
    c.drawSectionHeading(
      "06",
      "Application & Website Security",
      `Auth events: ${data.appAndWeb.authEventsCount} (${data.appAndWeb.authFailureCount} failures)  |  API denials/rate-limits: ${data.appAndWeb.apiDenialCount}  |  DLP policies: ${data.appAndWeb.dlpPoliciesCount}  |  DLP classifications: ${data.appAndWeb.dlpClassificationsCount}.`,
      95,
    );

    c.drawSubHeading("Applications & Telemetry Integrations");
    c.drawTable(
      [
        { key: "name", label: "Application", width: 145 },
        { key: "crit", label: "Criticality", width: 66, type: "severity" },
        { key: "envs", label: "Envs", width: 42, align: "right" },
        { key: "ints", label: "Integrations", width: 62, align: "right" },
        { key: "health", label: "Health", width: 72, type: "status" },
        { key: "inc", label: "Open Inc.", width: 58, align: "right" },
        { key: "vuln", label: "Open Vulns", width: CONTENT_W - 445, align: "right" },
      ],
      data.appAndWeb.applications.map((a) => ({
        name: a.name,
        crit: a.criticality,
        envs: String(a.environments),
        ints: String(a.integrations),
        health: a.healthState,
        inc: String(a.openIncidents),
        vuln: String(a.openVulns),
      })),
      "No applications registered in this scope.",
    );

    c.drawSubHeading("Website Configuration Assessments (Passive / Ownership-Verified)");
    c.drawTable(
      [
        { key: "host", label: "Hostname / App", width: 155 },
        { key: "verified", label: "Ownership", width: 68, type: "status" },
        { key: "audit", label: "Last Audit", width: 76, type: "mono" },
        { key: "https", label: "HTTPS", width: 52 },
        { key: "tls", label: "TLS Expiry", width: 66, align: "right" },
        { key: "status", label: "Result", width: CONTENT_W - 417, type: "status" },
      ],
      data.appAndWeb.webAssets.map((w) => ({
        host: `${w.hostname} (${w.applicationName})`,
        verified: w.verified ? "verified" : "pending",
        audit: w.lastAuditAt ? w.lastAuditAt.slice(0, 10) : "Never",
        https: w.httpsEnforced === null ? "N/A" : w.httpsEnforced ? "Yes" : "No",
        tls: w.tlsDaysRemaining === null ? "N/A" : `${w.tlsDaysRemaining}d`,
        status: w.lastAuditStatus ?? "unassessed",
      })),
      "No websites registered for passive security auditing in this scope.",
    );

    if (data.appAndWeb.webFindings.length > 0) {
      c.drawSubHeading("Open Web Security Header & TLS Findings");
      c.drawTable(
        [
          { key: "host", label: "Domain", width: 112 },
          { key: "title", label: "Finding", width: 138 },
          { key: "severity", label: "Severity", width: 56, type: "severity" },
          { key: "status", label: "Status", width: 60, type: "status" },
          { key: "rem", label: "Remediation", width: CONTENT_W - 366 },
        ],
        data.appAndWeb.webFindings.map((wf) => ({
          host: wf.hostname,
          title: wf.title,
          severity: wf.severity,
          status: wf.status,
          rem: wf.remediation || wf.evidence,
        })),
      );
    }
  }

  // ── Section 7: Prioritized Remediation Plan ──
  const remNum = data.scopeKind === "endpoint" ? "06" : "07";
  c.drawSectionHeading(
    remNum,
    "Prioritized Remediation Plan",
    "Ordered by defensible risk: CISA KEV first, then severity (critical -> high -> medium -> low), across active findings.",
    90,
  );
  c.drawTable(
    [
      { key: "priority", label: "Priority", width: 56, type: "severity" },
      { key: "finding", label: "Finding", width: 122 },
      { key: "asset", label: "Affected Asset", width: 88 },
      { key: "remediation", label: "Recommended Remediation", width: 118 },
      { key: "status", label: "Status", width: 58, type: "status" },
      { key: "verify", label: "Verification", width: CONTENT_W - 442 },
    ],
    data.remediationPlan.map((r) => ({
      priority: r.priority,
      finding: r.finding,
      asset: r.affectedAsset,
      remediation: r.remediation,
      status: r.status,
      verify: r.verification,
    })),
    "No open remediation items recorded in this scope.",
  );

  // ── Section 8: Assessment Limitations & Disclosures ──
  const limNum = data.scopeKind === "endpoint" ? "07" : "08";
  c.drawSectionHeading(
    limNum,
    "Assessment Limitations & Scope Disclosures",
    "Transparent record of coverage gaps, runtime restrictions, and data-capping disclosures.",
    85,
  );
  c.drawCallout("neutral", "Scope & Coverage Limitations", [
    ...data.limitations,
    `Runtime profile: ${data.runtimeContext.profile} | AI provider: ${data.runtimeContext.aiProvider} | Consequential response execution: ${data.runtimeContext.responseExecutionEnabled ? "enabled (approval-gated)" : "disabled in hosted beta"}.`,
    "This document summarizes observed evidence available at generation time. It is NOT a penetration test report, compliance certification, antivirus guarantee, or claim of complete security.",
  ]);
  if (data.truncationDisclosures.length > 0) {
    c.drawCallout("info", "Record Limits & Complete JSON Export", data.truncationDisclosures);
  }

  return c.finalize();
}

export async function renderIncidentReportPdf(data: IncidentPdfReportData): Promise<Buffer> {
  const c = new PdfCanvas(data.meta);
  c.drawHeaderBanner();

  // ── Section 1: Incident Summary ──
  c.drawSectionHeading("01", "Incident Overview", `Incident ID: ${data.incident.id}`, 90);
  c.drawMetricGrid(
    [
      {
        label: "Severity",
        value: data.incident.severity.toUpperCase(),
        tone: data.incident.severity === "critical" ? "crit" : data.incident.severity === "high" ? "high" : data.incident.severity === "medium" ? "warn" : "default",
      },
      { label: "Status", value: data.incident.status.replace(/_/g, " ").toUpperCase(), tone: data.incident.status === "resolved" ? "ok" : "warn" },
      { label: "Correlated Alerts", value: String(data.alerts.length), subtext: "Deterministic matches" },
      {
        label: "Classification",
        value: (data.incident.classification ?? "Unclassified").replace(/_/g, " "),
        subtext: data.incident.confidence ? `Confidence: ${data.incident.confidence}` : "No confidence score",
      },
    ],
    4,
  );
  c.drawCallout("neutral", "Incident Context", [
    `Title: ${data.incident.title}`,
    `Asset: ${data.incident.applicationName} / ${data.incident.environmentName}`,
    `Opened: ${data.incident.createdAt.slice(0, 19).replace("T", " ")} UTC  |  Last Updated: ${data.incident.updatedAt.slice(0, 19).replace("T", " ")} UTC`,
  ]);

  // ── Section 2: Observed Facts & Evidence (Deterministic) ──
  c.drawSectionHeading(
    "02",
    "Observed Facts & Telemetry Evidence",
    "Deterministic records stored in Sentinel AI PostgreSQL (separate from AI-generated analysis below).",
    95,
  );
  c.drawSubHeading("Correlated Detection Alerts");
  c.drawTable(
    [
      { key: "rule", label: "Rule ID", width: 82, type: "mono" },
      { key: "severity", label: "Severity", width: 58, type: "severity" },
      { key: "time", label: "Timestamp (UTC)", width: 92, type: "mono" },
      { key: "title", label: "Alert Description", width: CONTENT_W - 232 },
    ],
    data.alerts.map((a) => ({
      rule: a.ruleId,
      severity: a.severity,
      time: a.createdAt.slice(0, 19).replace("T", " "),
      title: a.title,
    })),
    "No individual alert rows were linked to this saved incident snapshot.",
  );

  c.drawSubHeading("Incident Timeline");
  c.drawTimeline(data.timeline);

  // ── Section 3: AI-Generated Investigation Analysis ──
  c.drawSectionHeading(
    "03",
    "AI-Generated Investigation Analysis",
    "Advisory analysis generated from authorized evidence. Always verify conclusions against observed logs.",
    90,
  );
  if (!data.investigation.available) {
    c.drawCallout("neutral", "No AI Investigation Available", [
      "No completed AI investigation report was saved with this incident snapshot. Deterministic evidence above remains valid without AI inference.",
    ]);
  } else {
    c.drawCallout("info", "AI Analysis Notice (Distinct from Observed Facts)", [
      `Validation status: ${data.investigation.validationStatus ?? "unknown"}  |  Generated: ${data.investigation.createdAt ? data.investigation.createdAt.slice(0, 19).replace("T", " ") + " UTC" : "unknown"}`,
      "The narrative, suspected explanation, and alternative hypotheses below are AI-assisted interpretations and are not guaranteed facts.",
    ]);
    if (data.investigation.summary) {
      c.drawSubHeading("Summary");
      c.drawParagraph(data.investigation.summary);
    }
    if (data.investigation.suspectedExplanation) {
      c.drawSubHeading("Suspected Explanation");
      c.drawParagraph(data.investigation.suspectedExplanation);
    }
    if (data.investigation.observedFacts.length > 0) {
      c.drawCallout("teal", "Evidence Cited by Investigation", data.investigation.observedFacts.map((f) => `- ${f}`));
    }
    if (data.investigation.alternatives.length > 0) {
      c.drawCallout("neutral", "Alternative Explanations", data.investigation.alternatives.map((a) => `- ${a}`));
    }
    if (data.investigation.unknowns.length > 0) {
      c.drawCallout("warn", "Unknowns & Uncertainty", data.investigation.unknowns.map((u) => `- ${u}`));
    }
    if (data.investigation.recommendedActions.length > 0) {
      c.drawCallout("teal", "Recommended Remediation Actions (Human Approval Required)", data.investigation.recommendedActions.map((r) => `- ${r}`));
    }
    if (data.investigation.citations.length > 0) {
      c.drawSubHeading("Verifiable Evidence Citations");
      c.drawTable(
        [{ key: "ref", label: "Citation Reference / Identifier", width: CONTENT_W, type: "mono" }],
        data.investigation.citations.map((ref) => ({ ref })),
      );
    }
  }

  // ── Section 4: Limitations ──
  c.drawSectionHeading("04", "Limitations & Handling Notes", undefined, 60);
  c.drawCallout("neutral", "Report Limitations", [
    ...data.limitations,
    "Complete machine-readable event payloads and audit references are available via the authorized JSON download for this report.",
  ]);

  return c.finalize();
}
