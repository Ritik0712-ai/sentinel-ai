"use client";
import React, { memo, useCallback, useEffect, useRef, useState, use } from "react";
import {
  Activity,
  Download,
  FileBarChart2,
  FileJson2,
  Laptop,
  Loader2,
  Sparkles,
  Trash2,
} from "lucide-react";
import { api, errMsg } from "../../../../lib/api";
import { AppShell } from "../../../../components/AppShell";
import {
  EmptyState,
  LoadingSkeleton,
  MetricCard,
  PageHeader,
  StatusBadge,
  StatusBanner,
} from "../../../../components/ui/Primitives";

type Report = { id: string; kind: string; status: string; expires_at: string };
type Project = { id: string; name: string };
type Usage = {
  investigations_total: number;
  model_calls_total: number;
  daily_quotas: { events_accepted: number; daily_limit: number }[];
};
type Retention = { telemetry_days: number; report_days: number };

function parseFilename(res: Response, fallback: string): string {
  const cd = res.headers.get("Content-Disposition") ?? "";
  const m = cd.match(/filename="([^"]+)"/i) ?? cd.match(/filename=([^;\s]+)/i);
  if (m?.[1]) return m[1].trim();
  return fallback;
}

function triggerBlobDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

const SavedReportsTable = memo(function SavedReportsTable({
  base,
  reports,
}: {
  base: string;
  reports: Report[];
}) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Kind</th>
            <th>Status</th>
            <th>Expires</th>
            <th>Download</th>
          </tr>
        </thead>
        <tbody>
          {reports.map((report) => (
            <tr key={report.id}>
              <td>{report.kind.replaceAll("_", " ")}</td>
              <td><StatusBadge status={report.status} /></td>
              <td className="mono">{new Date(report.expires_at).toLocaleDateString()}</td>
              <td>
                <div className="btn-group">
                  <a
                    className="btn btn-sec btn-sm"
                    href={`${base}/reports/${report.id}/download`}
                    download={`sentinel-${report.id}.json`}
                  >
                    <FileJson2 size={13} aria-hidden="true" />
                    <span>JSON</span>
                  </a>
                  {report.kind === "incident_summary" && (
                    <a className="btn btn-sec btn-sm" href={`${base}/reports/${report.id}/pdf`}>
                      <Download size={13} aria-hidden="true" />
                      <span>PDF</span>
                    </a>
                  )}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
});

export default function ReportsPage({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params);
  const base = `/api/v1/organisations/${orgId}`;
  const [reports, setReports] = useState<Report[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [workspace, setWorkspace] = useState<{ name: string; role: string }>();
  const [usage, setUsage] = useState<Usage>();
  const [retention, setRetention] = useState<Retention>();
  const [projectId, setProjectId] = useState("");
  const [code, setCode] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [busyAction, setBusyAction] = useState<"" | "json" | "pdf" | "endpoint_pdf" | "delete">("");
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [reportsError, setReportsError] = useState("");
  const inFlightRef = useRef(false);

  const busy = busyAction !== "";
  const selectedProject = projects.find((p) => p.id === projectId);
  const targetName = selectedProject?.name ?? workspace?.name;
  const targetValid = Boolean(targetName && (!projectId || selectedProject));

  useEffect(() => {
    let active = true;
    void Promise.all([
      api("GET", base),
      api("GET", `${base}/applications`),
      api("GET", `${base}/reports`),
      api("GET", `${base}/usage`),
      api("GET", `${base}/retention`),
    ]).then(([org, apps, list, u, ret]) => {
      if (!active) return;
      if (org.status === 401) {
        location.href = "/signin";
        return;
      }
      if (org.ok) setWorkspace(org.data);
      if (apps.ok) setProjects(apps.data.applications ?? []);
      if (list.ok) setReports(list.data.reports);
      if (!list.ok) setReportsError(errMsg(list));
      if (u.ok) setUsage(u.data);
      if (ret.ok) setRetention(ret.data);
      setLoading(false);
    });
    return () => {
      active = false;
    };
  }, [base]);

  const saveRetention = useCallback(
    async (event: React.FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      setError("");
      setMessage("");
      const fields = new FormData(event.currentTarget);
      const result = await api("PUT", `${base}/retention`, {
        telemetry_days: Number(fields.get("telemetry")),
        report_days: Number(fields.get("reports")),
      });
      if (!result.ok) {
        setError(errMsg(result));
        return;
      }
      setRetention(result.data);
      setMessage("Retention settings saved.");
    },
    [base],
  );

  const downloadEndpointPdf = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setBusyAction("endpoint_pdf");
    setError("");
    setMessage("");
    try {
      await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
      const response = await fetch(`${base}/reports/endpoint/pdf`, {
        method: "GET",
        credentials: "same-origin",
      });
      if (!response.ok) {
        const body = await response.json().catch(() => null);
        throw new Error(body?.error?.message ?? `Endpoint PDF failed (${response.status}).`);
      }
      const fallback = `Sentinel-AI_${(workspace?.name ?? "Workspace").replace(/[^a-zA-Z0-9]+/g, "-")}_Endpoints_${new Date().toISOString().slice(0, 10)}.pdf`;
      const filename = parseFilename(response, fallback);
      triggerBlobDownload(await response.blob(), filename);
      setMessage(`Downloaded ${filename}.`);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Endpoint PDF download failed.");
    } finally {
      inFlightRef.current = false;
      setBusyAction("");
    }
  }, [base, workspace?.name]);

  const runOwnerAction = useCallback(
    async (action: "json" | "pdf" | "delete") => {
      if (inFlightRef.current || !targetValid) return;
      inFlightRef.current = true;
      setBusyAction(action);
      setError("");
      setMessage("");
      try {
        // Yield a paint frame so button loading feedback displays immediately (low INP).
        await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
        if (code.trim()) {
          const step = await api("POST", "/api/v1/account/step-up", { method: "totp", code: code.trim() });
          if (!step.ok) throw new Error(errMsg(step));
          setCode("");
        }
        const scope = projectId ? { project_id: projectId } : {};
        if (action === "delete") {
          const result = await api("POST", `${base}/permanent-deletion`, { ...scope, confirmation });
          if (!result.ok) throw new Error(errMsg(result));
          if (!projectId) {
            location.href = "/app";
            return;
          }
          setProjects((current) => current.filter((item) => item.id !== projectId));
          setProjectId("");
          setConfirmation("");
          const current = await api("GET", `${base}/reports`);
          if (current.ok) setReports(current.data.reports);
          setMessage("Project data deleted.");
          return;
        }
        const response = await fetch(`${base}/data-export/download`, {
          method: "POST",
          credentials: "same-origin",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ ...scope, format: action }),
        });
        if (!response.ok) {
          const body = await response.json().catch(() => null);
          throw new Error(body?.error?.message ?? `Download failed (${response.status}).`);
        }
        const today = new Date().toISOString().slice(0, 10);
        const safeOrg = (workspace?.name ?? "Workspace").replace(/[^a-zA-Z0-9]+/g, "-");
        const fallback =
          action === "pdf"
            ? `Sentinel-AI_${safeOrg}_Security-Assessment_${today}.pdf`
            : `sentinel-${projectId || orgId}.json`;
        const filename = parseFilename(response, fallback);
        triggerBlobDownload(await response.blob(), filename);
        setMessage(`Download started: ${filename}`);
      } catch (cause) {
        setError(cause instanceof Error ? cause.message : "The request failed.");
      } finally {
        inFlightRef.current = false;
        setBusyAction("");
      }
    },
    [base, code, confirmation, orgId, projectId, targetValid, workspace?.name],
  );

  return (
    <AppShell orgId={orgId} orgName={workspace?.name} role={workspace?.role}>
      <PageHeader
        breadcrumbs={[{ label: "Overview", href: `/app/${orgId}` }, { label: "Reports & Retention" }]}
        title="Reports, Usage & Retention"
        subtitle="Generate publication-grade PDF security assessments, machine-readable JSON archives, and manage workspace retention policies."
        actions={
          <button
            type="button"
            className="sec"
            disabled={busy}
            onClick={() => void downloadEndpointPdf()}
          >
            {busyAction === "endpoint_pdf" ? (
              <Loader2 size={14} className="spin" aria-hidden="true" />
            ) : (
              <Laptop size={14} aria-hidden="true" />
            )}
            <span>{busyAction === "endpoint_pdf" ? "Generating…" : "Download Endpoint PDF"}</span>
          </button>
        }
      />

      {message && <StatusBanner tone="success" role="status">{message}</StatusBanner>}
      {error && <StatusBanner tone="error" role="alert">{error}</StatusBanner>}

      {usage && (
        <div className="kpi-grid">
          <MetricCard label="Investigations" value={usage.investigations_total} icon={<Sparkles size={14} />} tone="accent" />
          <MetricCard label="AI Model Calls" value={usage.model_calls_total} icon={<Activity size={14} />} />
          <MetricCard
            label="Today's Event Quota"
            value={`${usage.daily_quotas?.[0]?.events_accepted ?? 0} / ${usage.daily_quotas?.[0]?.daily_limit ?? 10000}`}
            icon={<FileBarChart2 size={14} />}
          />
        </div>
      )}

      {workspace?.role === "owner" && (
        <section className="card">
          <div className="card-title-row">
            <h2>Project data</h2>
            <span className="badge badge-info">Owner + Step-Up MFA</span>
          </div>
          <p className="sub" style={{ marginBottom: 12 }}>
            Choose a workspace or single-project scope to export an executive A4 PDF security assessment (charts, posture methodology, vulnerabilities, incidents, endpoints, and remediation plan) or a complete JSON archive.
          </p>
          <fieldset disabled={busy} style={{ border: 0, padding: 0, margin: 0, display: "grid", gap: 10 }}>
            <div className="grid2">
              <div>
                <label htmlFor="project-scope">Export or delete data for</label>
                <select
                  id="project-scope"
                  value={projectId}
                  onChange={(event) => {
                    setProjectId(event.target.value);
                    setConfirmation("");
                  }}
                >
                  <option value="">Entire workspace</option>
                  {projects.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="data-totp">Authenticator code</label>
                <input
                  id="data-totp"
                  value={code}
                  onChange={(event) => setCode(event.target.value)}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  placeholder="6-digit code (optional if recently verified)"
                />
              </div>
            </div>
            <div className="btn-group" style={{ marginTop: 4 }}>
              <button type="button" onClick={() => void runOwnerAction("pdf")}>
                {busyAction === "pdf" ? (
                  <Loader2 size={14} className="spin" aria-hidden="true" />
                ) : (
                  <Download size={14} aria-hidden="true" />
                )}
                <span>{busyAction === "pdf" ? "Generating PDF…" : "Download PDF overview"}</span>
              </button>
              <button type="button" className="sec" onClick={() => void runOwnerAction("json")}>
                {busyAction === "json" ? (
                  <Loader2 size={14} className="spin" aria-hidden="true" />
                ) : (
                  <FileJson2 size={14} aria-hidden="true" />
                )}
                <span>{busyAction === "json" ? "Exporting…" : "Export JSON records"}</span>
              </button>
            </div>
            <details style={{ marginTop: 8 }}>
              <summary>Delete {projectId ? "project" : "workspace"} data</summary>
              <p className="sub" style={{ marginTop: 6 }}>
                Export a copy first. This removes stored operational records and preserves the audit trail. Copies in backups expire under the backup policy.
              </p>
              <label htmlFor="delete-confirmation">Type {targetName} to confirm</label>
              <input
                id="delete-confirmation"
                value={confirmation}
                onChange={(event) => setConfirmation(event.target.value)}
                autoComplete="off"
              />
              <button
                type="button"
                className="sec"
                style={{ marginTop: 8, color: "var(--crit)" }}
                disabled={!targetValid || confirmation !== targetName}
                onClick={() => void runOwnerAction("delete")}
              >
                <Trash2 size={14} aria-hidden="true" />
                <span>Permanently delete {projectId ? "project" : "workspace"} data</span>
              </button>
            </details>
          </fieldset>
        </section>
      )}

      {retention && (
        <form className="card" onSubmit={saveRetention}>
          <h2>Retention settings</h2>
          <div className="row">
            <div>
              <label htmlFor="tel">Telemetry retention (days)</label>
              <input id="tel" name="telemetry" type="number" defaultValue={retention.telemetry_days} min={1} max={365} />
            </div>
            <div>
              <label htmlFor="rep">Report retention (days)</label>
              <input id="rep" name="reports" type="number" defaultValue={retention.report_days} min={7} max={730} />
            </div>
            <button type="submit">Save retention</button>
          </div>
        </form>
      )}

      <section className="card">
        <h2>Saved reports</h2>
        {loading && <LoadingSkeleton variant="table" />}
        {reportsError && <StatusBanner tone="error" role="alert">{reportsError}</StatusBanner>}
        {!loading && !reportsError && reports.length === 0 && (
          <EmptyState
            icon={<FileBarChart2 size={20} />}
            title="No saved reports yet"
            description="Generate an incident investigation report from any incident detail page, or download a live PDF Security Assessment above."
          />
        )}
        {reports.length > 0 && <SavedReportsTable base={base} reports={reports} />}
      </section>
    </AppShell>
  );
}
