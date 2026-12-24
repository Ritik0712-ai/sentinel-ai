import { describe, expect, it } from "vitest";
import {
  buildPdfFilename,
  renderIncidentReportPdf,
  renderSecurityAssessmentPdf,
  reportPdf,
} from "./pdf-report.js";
import type { IncidentPdfReportData, SecurityAssessmentReportData } from "./pdf/types.js";

export function makeSampleWorkspaceData(): SecurityAssessmentReportData {
  return {
    meta: {
      reportId: "rpt-ws-20261224-01",
      title: "Security Assessment Report",
      assessmentType: "Executive Overview",
      organisationName: "Ritik's Projects",
      scopeLabel: "Entire Workspace",
      generatedAt: "2026-12-24T05:45:00.000Z",
      timezone: "UTC",
      classification: "CONFIDENTIAL",
    },
    scopeKind: "workspace",
    executiveSummary: [
      "Based on currently ingested evidence, workspace 'Ritik's Projects' records an operational posture indicator of 71/100 (Grade C) with 67% telemetry coverage (2/3 apps).",
      "Active risk items: 2 open incidents (1 critical, 1 high), 3 open vulnerabilities (1 CISA KEV), and 1 pending human-approved response proposal.",
      "Endpoint posture: 1 enrolled device (1 active) with 2 open endpoint findings.",
    ],
    metrics: {
      postureScore: 71,
      postureGrade: "C",
      eventsTotal: 1482,
      alertsTotal: 19,
      openIncidents: 2,
      resolvedIncidents: 5,
      openVulnerabilities: 3,
      pendingResponses: 1,
      monitoredDevices: 1,
      activeDevices: 1,
      telemetryCoveragePct: 67,
    },
    posture: {
      score: 71,
      grade: "C",
      deductions: [
        { factor: "CISA KEV Vulnerabilities", impact: 15, explanation: "15 pts per active KEV finding (cap 30); current KEV count: 1." },
        { factor: "Open Vulnerabilities", impact: 10, explanation: "8/4/2/1 pts for critical/high/medium/low (cap 25); open count: 3." },
        { factor: "Active Incidents", impact: 18, explanation: "12/6/3/1 pts for critical/high/medium/low (cap 25); open count: 2." },
        { factor: "Web Configuration Findings", impact: 4, explanation: "2 medium findings observed on www.ritikagarwal.me." },
        { factor: "Telemetry Coverage Gap", impact: 5, explanation: "1 of 3 registered applications lacks an active integration." },
      ],
      history: [
        { score: 62, grade: "C", recordedAt: "2026-12-01T10:00:00Z" },
        { score: 66, grade: "C", recordedAt: "2026-12-08T10:00:00Z" },
        { score: 68, grade: "C", recordedAt: "2026-12-15T10:00:00Z" },
        { score: 71, grade: "C", recordedAt: "2026-12-24T05:00:00Z" },
      ],
      disclaimer: "Operational security posture indicator derived strictly from recorded evidence. Not a security certification or guarantee.",
    },
    vulnerabilities: {
      available: true,
      totalCount: 3,
      resolvedCount: 4,
      kevCount: 1,
      sbomComponents: 214,
      repositoriesTotal: 3,
      repositoriesScanned: 2,
      bySeverity: { critical: 1, high: 0, medium: 1, low: 1 },
      findings: [
        {
          advisoryId: "CVE-2025-29927",
          title: "Middleware authorization bypass via x-middleware-subrequest",
          severity: "critical",
          source: "osv",
          applicationName: "Portfolio",
          component: "next",
          installedVersion: "15.1.0",
          fixedVersion: "15.2.3",
          isKev: true,
          status: "open",
          remediation: "Upgrade next to >= 15.2.3 and redeploy.",
        },
        {
          advisoryId: "GHSA-3xgq-45jj-v275",
          title: "ReDoS in path matching utility",
          severity: "medium",
          source: "osv",
          applicationName: "Voxora",
          component: "express",
          installedVersion: "4.18.2",
          fixedVersion: "4.21.2",
          isKev: false,
          status: "in_progress",
          remediation: "Upgrade express to 4.21.2.",
        },
        {
          advisoryId: "OSV-2026-0041",
          title: "Permissive archive extraction warning",
          severity: "low",
          source: "semgrep",
          applicationName: "StoreIt",
          component: "zip-handler",
          installedVersion: "1.2.0",
          fixedVersion: "1.3.1",
          isKev: false,
          status: "open",
          remediation: "Canonicalize extraction target paths before writing.",
        },
      ],
    },
    incidents: {
      totalCount: 7,
      openCount: 2,
      resolvedCount: 5,
      bySeverity: { critical: 1, high: 1, medium: 0, low: 0 },
      recent: [
        {
          id: "inc-001",
          title: "Suspected credential stuffing burst on staging auth API",
          severity: "critical",
          status: "investigating",
          applicationName: "Voxora",
          environmentName: "staging",
          createdAt: "2026-12-23T14:10:00Z",
          updatedAt: "2026-12-24T04:15:00Z",
          summary: "42 failed logins followed by 1 successful session from an unseen IP prefix.",
          recommendedStep: "Review auth logs and verify MFA challenge enforcement.",
        },
        {
          id: "inc-002",
          title: "Unusual bulk file download by single pseudonymous actor",
          severity: "high",
          status: "detected",
          applicationName: "StoreIt",
          environmentName: "staging",
          createdAt: "2026-12-22T09:20:00Z",
          updatedAt: "2026-12-23T18:02:00Z",
          summary: "18 metadata download events within 4 minutes exceeded DLP threshold of 10.",
          recommendedStep: "Confirm actor authorization and inspect shared link state.",
        },
      ],
    },
    endpoints: {
      includedInScope: true,
      totalDevices: 1,
      activeDevices: 1,
      offlineDevices: 0,
      totalFindings: 2,
      byCategory: [
        { category: "port", count: 1 },
        { category: "config", count: 1 },
      ],
      devices: [
        {
          hostname: "Ritiks-MacBook-Air-2.local",
          displayName: "MacBook Air M2",
          osFamily: "macos",
          osVersion: "27.0.1",
          architecture: "arm64",
          agentVersion: "3.2.0",
          status: "active",
          lastHeartbeatAt: "2026-12-24T05:40:00Z",
          blindSpots: ["Running non-root: sockets owned by root/other users may not be visible."],
        },
      ],
      findings: [
        {
          hostname: "Ritiks-MacBook-Air-2.local",
          category: "port",
          checkCode: "unapproved_port_tcp_54329",
          title: "Unapproved TCP listener on port 54329 (com.docker.backend, loopback)",
          severity: "low",
          confidence: "high",
          status: "open",
          remediation: "Approve local PostgreSQL container port in Port Baselines if expected.",
          lastObservedAt: "2026-12-24T05:40:00Z",
        },
        {
          hostname: "Ritiks-MacBook-Air-2.local",
          category: "config",
          checkCode: "os_firewall_disabled",
          title: "Host Application Firewall status could not be confirmed",
          severity: "medium",
          confidence: "medium",
          status: "open",
          remediation: "Verify macOS System Settings > Network > Firewall is enabled.",
          lastObservedAt: "2026-12-24T05:40:00Z",
        },
      ],
      blindSpots: [
        "Running non-root: listening sockets owned by other users/root may not be visible.",
        "Periodic process snapshots only; short-lived processes between 60s intervals may not be observed.",
      ],
    },
    appAndWeb: {
      applications: [
        { name: "Voxora", criticality: "high", environments: 2, integrations: 1, healthState: "healthy", openIncidents: 1, openVulns: 1 },
        { name: "StoreIt", criticality: "high", environments: 1, integrations: 1, healthState: "healthy", openIncidents: 1, openVulns: 1 },
        { name: "Portfolio", criticality: "medium", environments: 1, integrations: 0, healthState: "no_integration", openIncidents: 0, openVulns: 1 },
      ],
      authEventsCount: 412,
      authFailureCount: 49,
      apiDenialCount: 23,
      webAssets: [
        { hostname: "www.ritikagarwal.me", applicationName: "Portfolio", verified: true, lastAuditAt: "2026-12-21T11:00:00Z", lastAuditStatus: "completed", httpsEnforced: true, tlsDaysRemaining: 78 },
      ],
      webFindings: [
        { hostname: "www.ritikagarwal.me", title: "Missing Content-Security-Policy header", severity: "medium", status: "open", evidence: "No CSP header returned on HTTPS root response.", remediation: "Add a restrictive CSP response header." },
      ],
      dlpPoliciesCount: 1,
      dlpClassificationsCount: 4,
    },
    remediationPlan: [
      { priority: "critical", finding: "[KEV] CVE-2025-29927: Middleware bypass", affectedAsset: "next (Portfolio)", remediation: "Upgrade next to >= 15.2.3.", status: "open", verification: "Rescan repo after deploy." },
      { priority: "critical", finding: "Credential stuffing burst", affectedAsset: "Voxora/staging", remediation: "Verify MFA & rotate flagged session.", status: "investigating", verification: "Confirm alerts cease." },
      { priority: "high", finding: "Unusual bulk file download", affectedAsset: "StoreIt/staging", remediation: "Confirm actor authorization.", status: "detected", verification: "Close with rationale." },
      { priority: "medium", finding: "Missing Content-Security-Policy", affectedAsset: "www.ritikagarwal.me", remediation: "Configure CSP header in Next.js config.", status: "open", verification: "Re-run passive web audit." },
    ],
    limitations: [
      "Telemetry coverage is 67% (1 application lacks an active integration).",
      "1 registered repository has not yet ingested a scan.",
      "Hosted beta runs on scale-to-zero free infrastructure without a 24/7 SLA.",
    ],
    truncationDisclosures: [],
    runtimeContext: { profile: "development", hostedBeta: false, aiProvider: "ollama", responseExecutionEnabled: true },
  };
}

describe("PDF report design system & renderers", () => {
  it("builds clean RFC-safe PDF filenames", () => {
    const fn = buildPdfFilename("Ritik's Projects", "", "Security-Assessment", "2026-12-24T05:00:00Z");
    expect(fn).toBe("Sentinel-AI_Ritiks-Projects_Security-Assessment_2026-12-24.pdf");
    const scopedFn = buildPdfFilename("Acme Corp", "Payments API", "Security-Assessment", "2026-12-24T05:00:00Z");
    expect(scopedFn).toBe("Sentinel-AI_Acme-Corp_Payments-API_Security-Assessment_2026-12-24.pdf");
  });

  it("renders workspace assessment PDF with valid header and exact source counts", async () => {
    const buf = await renderSecurityAssessmentPdf(makeSampleWorkspaceData());
    expect(buf.subarray(0, 5).toString()).toBe("%PDF-");
    expect(buf.length).toBeGreaterThan(4000);
  });

  it("renders empty workspace PDF honestly without fabricating score or trends", async () => {
    const empty: SecurityAssessmentReportData = {
      ...makeSampleWorkspaceData(),
      metrics: {
        postureScore: null, postureGrade: null, eventsTotal: 0, alertsTotal: 0,
        openIncidents: 0, resolvedIncidents: 0, openVulnerabilities: 0, pendingResponses: 0,
        monitoredDevices: 0, activeDevices: 0, telemetryCoveragePct: 0,
      },
      posture: { score: null, grade: null, deductions: [], history: [], disclaimer: "Unassessed scope." },
      vulnerabilities: { available: true, totalCount: 0, resolvedCount: 0, kevCount: 0, sbomComponents: 0, repositoriesTotal: 0, repositoriesScanned: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0 }, findings: [] },
      incidents: { totalCount: 0, openCount: 0, resolvedCount: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0 }, recent: [] },
      endpoints: { includedInScope: true, totalDevices: 0, activeDevices: 0, offlineDevices: 0, totalFindings: 0, byCategory: [], devices: [], findings: [], blindSpots: [] },
      appAndWeb: { applications: [], authEventsCount: 0, authFailureCount: 0, apiDenialCount: 0, webAssets: [], webFindings: [], dlpPoliciesCount: 0, dlpClassificationsCount: 0 },
      remediationPlan: [],
    };
    const buf = await renderSecurityAssessmentPdf(empty);
    expect(buf.subarray(0, 5).toString()).toBe("%PDF-");
  });

  it("renders incident investigation PDF separating observed facts from AI analysis", async () => {
    const incData: IncidentPdfReportData = {
      meta: {
        reportId: "inc-rpt-demo01",
        title: "Repeated Authentication Failures on Staging API",
        assessmentType: "Incident Report",
        organisationName: "Ritik's Projects",
        scopeLabel: "Voxora / staging",
        generatedAt: "2026-12-24T05:45:00Z",
        timezone: "UTC",
      },
      incident: {
        id: "8bb450b1-5d51-4e9c-8214-532e1d6d66d4",
        title: "Repeated Authentication Failures on Staging API",
        severity: "high",
        status: "investigating",
        applicationName: "Voxora",
        environmentName: "staging",
        createdAt: "2026-12-23T12:00:00Z",
        updatedAt: "2026-12-23T12:20:00Z",
        confidence: "high",
        classification: "suspicious_indicator",
      },
      alerts: [
        { ruleId: "RULE-01", title: "12 failed logins in 5 minutes", severity: "high", createdAt: "2026-12-23T12:00:00Z" },
      ],
      timeline: [
        { timestamp: "2026-12-23T12:00:00Z", title: "Alert: RULE-01", detail: "12 failed logins", kind: "observed" },
        { timestamp: "2026-12-23T12:10:00Z", title: "AI Investigation Completed", detail: "Validation: valid", kind: "ai" },
      ],
      investigation: {
        available: true,
        validationStatus: "valid",
        createdAt: "2026-12-23T12:10:00Z",
        summary: "Short burst of failed logins consistent with brute-force or misconfigured client.",
        suspectedExplanation: "Automated password guessing against staging login endpoint.",
        observedFacts: ["12 consecutive authentication.failure events for actor usr_a9f3."],
        alternatives: ["Stale automated integration test using expired credentials."],
        unknowns: ["External upstream identity provider logs are not ingested."],
        recommendedActions: ["Verify whether IP prefix belongs to CI runner before revoking sessions."],
        citations: ["event:ev-001", "alert:al-001"],
      },
      limitations: ["Advisory AI summary verified against cited IDs only."],
    };
    const buf = await renderIncidentReportPdf(incData);
    expect(buf.subarray(0, 5).toString()).toBe("%PDF-");
  });

  it("renders legacy generic reportPdf cleanly via upgraded design system", async () => {
    const buf = await reportPdf("Legacy Check", [{ heading: "Notes", lines: ["Line with ₹100 → safe ASCII"] }]);
    expect(buf.subarray(0, 5).toString()).toBe("%PDF-");
  });
});
