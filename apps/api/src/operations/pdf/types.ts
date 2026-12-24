export type SeverityLevel = "critical" | "high" | "medium" | "low" | "info";

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ReportMetadata {
  reportId: string;
  title: string;
  assessmentType: string;
  organisationName: string;
  scopeLabel: string;
  generatedAt: string;
  timezone: string;
  classification?: string;
}

export interface MetricCardItem {
  label: string;
  value: string;
  subtext?: string;
  tone?: "default" | "teal" | "ok" | "warn" | "high" | "crit";
}

export interface PostureSnapshotPoint {
  score: number;
  grade: string;
  recordedAt: string;
}

export interface VulnerabilityRow {
  advisoryId: string;
  title: string;
  severity: SeverityLevel;
  source: string;
  applicationName: string;
  component: string;
  installedVersion: string;
  fixedVersion: string;
  isKev: boolean;
  status: string;
  remediation: string;
}

export interface IncidentRow {
  id: string;
  title: string;
  severity: SeverityLevel;
  status: string;
  applicationName: string;
  environmentName: string;
  createdAt: string;
  updatedAt: string;
  summary: string;
  recommendedStep: string;
}

export interface EndpointDeviceRow {
  hostname: string;
  displayName: string;
  osFamily: string;
  osVersion: string;
  architecture: string;
  agentVersion: string;
  status: string;
  lastHeartbeatAt: string | null;
  blindSpots: string[];
}

export interface EndpointFindingRow {
  hostname: string;
  category: string;
  checkCode: string;
  title: string;
  severity: SeverityLevel;
  confidence: string;
  status: string;
  remediation: string;
  lastObservedAt: string;
}

export interface ApplicationRow {
  name: string;
  criticality: string;
  environments: number;
  integrations: number;
  healthState: string;
  openIncidents: number;
  openVulns: number;
}

export interface WebAssetRow {
  hostname: string;
  applicationName: string;
  verified: boolean;
  lastAuditAt: string | null;
  lastAuditStatus: string | null;
  httpsEnforced: boolean | null;
  tlsDaysRemaining: number | null;
}

export interface WebFindingRow {
  hostname: string;
  title: string;
  severity: SeverityLevel;
  status: string;
  evidence: string;
  remediation: string;
}

export interface RemediationRow {
  priority: SeverityLevel;
  finding: string;
  affectedAsset: string;
  remediation: string;
  status: string;
  verification: string;
}

export interface SecurityAssessmentReportData {
  meta: ReportMetadata;
  scopeKind: "workspace" | "project" | "endpoint";
  executiveSummary: string[];
  metrics: {
    postureScore: number | null;
    postureGrade: string | null;
    eventsTotal: number;
    alertsTotal: number;
    openIncidents: number;
    resolvedIncidents: number;
    openVulnerabilities: number;
    pendingResponses: number;
    monitoredDevices: number | null;
    activeDevices: number | null;
    telemetryCoveragePct: number;
  };
  posture: {
    score: number | null;
    grade: string | null;
    deductions: Array<{ factor: string; impact: number; explanation: string }>;
    history: PostureSnapshotPoint[];
    disclaimer: string;
  };
  vulnerabilities: {
    available: boolean;
    totalCount: number;
    resolvedCount: number;
    kevCount: number;
    sbomComponents: number;
    repositoriesTotal: number;
    repositoriesScanned: number;
    bySeverity: SeverityCounts;
    findings: VulnerabilityRow[];
  };
  incidents: {
    totalCount: number;
    openCount: number;
    resolvedCount: number;
    bySeverity: SeverityCounts;
    recent: IncidentRow[];
  };
  endpoints: {
    includedInScope: boolean;
    note?: string;
    totalDevices: number;
    activeDevices: number;
    offlineDevices: number;
    totalFindings: number;
    byCategory: Array<{ category: string; count: number }>;
    devices: EndpointDeviceRow[];
    findings: EndpointFindingRow[];
    blindSpots: string[];
  };
  appAndWeb: {
    applications: ApplicationRow[];
    authEventsCount: number;
    authFailureCount: number;
    apiDenialCount: number;
    webAssets: WebAssetRow[];
    webFindings: WebFindingRow[];
    dlpPoliciesCount: number;
    dlpClassificationsCount: number;
  };
  remediationPlan: RemediationRow[];
  limitations: string[];
  truncationDisclosures: string[];
  runtimeContext: {
    profile: string;
    hostedBeta: boolean;
    aiProvider: string;
    responseExecutionEnabled: boolean;
  };
}

export interface TimelineEntry {
  timestamp: string;
  title: string;
  detail: string;
  kind?: "observed" | "status" | "ai";
}

export interface IncidentPdfReportData {
  meta: ReportMetadata;
  incident: {
    id: string;
    title: string;
    severity: SeverityLevel;
    status: string;
    applicationName: string;
    environmentName: string;
    createdAt: string;
    updatedAt: string;
    confidence: string | null;
    classification: string | null;
  };
  alerts: Array<{
    ruleId: string;
    title: string;
    severity: SeverityLevel;
    createdAt: string;
  }>;
  timeline: TimelineEntry[];
  investigation: {
    available: boolean;
    validationStatus: string | null;
    createdAt: string | null;
    summary: string | null;
    suspectedExplanation: string | null;
    observedFacts: string[];
    alternatives: string[];
    unknowns: string[];
    recommendedActions: string[];
    citations: string[];
  };
  limitations: string[];
}

function slugPart(raw: string, fallback: string, maxLen = 40): string {
  const cleaned = raw
    .replace(/['’]/g, "")
    .replace(/[^a-zA-Z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, maxLen);
  return cleaned || fallback;
}

export function buildPdfFilename(
  orgName: string,
  scopeOrKind: string,
  kindLabel: string,
  isoDate?: string,
): string {
  const date = (isoDate ?? new Date().toISOString()).slice(0, 10);
  const orgPart = slugPart(orgName, "Workspace", 32);
  const kindPart = slugPart(kindLabel, "Security-Assessment", 32);
  const scopePart = scopeOrKind ? `_${slugPart(scopeOrKind, "Scope", 28)}` : "";
  return `Sentinel-AI_${orgPart}${scopePart}_${kindPart}_${date}.pdf`;
}
