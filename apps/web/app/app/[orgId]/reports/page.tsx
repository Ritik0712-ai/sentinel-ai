"use client";
import { useEffect, useState, use } from "react";
import { api, errMsg } from "../../../../lib/api";
import { AppShell } from "../../../../components/AppShell";

type Report = { id: string; kind: string; status: string; expires_at: string };
type Project = { id: string; name: string };
type Usage = {
  investigations_total: number;
  model_calls_total: number;
  daily_quotas: { events_accepted: number; daily_limit: number }[];
};
type Retention = { telemetry_days: number; report_days: number };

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
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [reportsError, setReportsError] = useState("");
  const selectedProject = projects.find((p) => p.id === projectId);
  const targetName = selectedProject?.name ?? workspace?.name;
  const targetValid = Boolean(targetName && (!projectId || selectedProject));

  useEffect(() => {
    let active = true;
    void Promise.all([
      api("GET", base), api("GET", `${base}/applications`), api("GET", `${base}/reports`),
      api("GET", `${base}/usage`), api("GET", `${base}/retention`),
    ]).then(([org, apps, list, u, ret]) => {
      if (!active) return;
      if (org.status === 401) { location.href = "/signin"; return; }
      if (org.ok) setWorkspace(org.data);
      if (apps.ok) setProjects(apps.data.applications ?? []);
      if (list.ok) setReports(list.data.reports);
      if (!list.ok) setReportsError(errMsg(list));
      if (u.ok) setUsage(u.data);
      if (ret.ok) setRetention(ret.data);
      setLoading(false);
    });
    return () => { active = false; };
  }, [base]);

  async function saveRetention(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setMessage("");
    const fields = new FormData(event.currentTarget);
    const result = await api("PUT", `${base}/retention`, {
      telemetry_days: Number(fields.get("telemetry")),
      report_days: Number(fields.get("reports")),
    });
    if (!result.ok) { setError(errMsg(result)); return; }
    setRetention(result.data);
    setMessage("Retention settings saved.");
  }

  async function runOwnerAction(action: "json" | "pdf" | "delete") {
    if (busy || !targetValid) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      if (code.trim()) {
        const step = await api("POST", "/api/v1/account/step-up", { method: "totp", code: code.trim() });
        if (!step.ok) throw new Error(errMsg(step));
        setCode("");
      }
      const scope = projectId ? { project_id: projectId } : {};
      if (action === "delete") {
        const result = await api("POST", `${base}/permanent-deletion`, { ...scope, confirmation });
        if (!result.ok) throw new Error(errMsg(result));
        if (!projectId) { location.href = "/app"; return; }
        setProjects((current) => current.filter((item) => item.id !== projectId));
        setProjectId("");
        setConfirmation("");
        const current = await api("GET", `${base}/reports`);
        if (current.ok) setReports(current.data.reports);
        setMessage("Project data deleted.");
        return;
      }
      const response = await fetch(`${base}/data-export/download`, {
        method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" },
        body: JSON.stringify({ ...scope, format: action }),
      });
      if (!response.ok) {
        const body = await response.json().catch(() => null);
        throw new Error(body?.error?.message ?? `Download failed (${response.status}).`);
      }
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = `sentinel-${projectId || orgId}.${action}`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1_000);
      setMessage("Download started.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The request failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <AppShell orgId={orgId}>
      <h1>Reports, Usage &amp; Retention</h1>
      <p role="status" className="okm">{message}</p><p role="alert" className="err">{error}</p>
      {usage && <div className="card row">
        <div><b>Investigations</b><br />{usage.investigations_total}</div>
        <div><b>AI model calls</b><br />{usage.model_calls_total}</div>
        <div><b>Today&apos;s quota</b><br />{usage.daily_quotas?.[0]?.events_accepted ?? 0} / {usage.daily_quotas?.[0]?.daily_limit ?? 10000}</div>
      </div>}
      {workspace?.role === "owner" && <section className="card">
        <h2>Project data</h2>
        <fieldset disabled={busy}>
          <label htmlFor="project-scope">Export or delete data for</label>
          <select id="project-scope" value={projectId} onChange={(event) => { setProjectId(event.target.value); setConfirmation(""); }}>
            <option value="">Entire workspace</option>
            {projects.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
          <label htmlFor="data-totp">Authenticator code</label>
          <input id="data-totp" value={code} onChange={(event) => setCode(event.target.value)} inputMode="numeric" autoComplete="one-time-code" />
          <p>Enter a code to confirm your identity, or leave it empty if you recently verified.</p>
          <div className="row">
            <button type="button" onClick={() => void runOwnerAction("json")}>Export JSON records</button>
            <button type="button" className="sec" onClick={() => void runOwnerAction("pdf")}>Download PDF overview</button>
          </div>
          <details>
            <summary>Delete {projectId ? "project" : "workspace"} data</summary>
            <p>Export a copy first. This removes stored operational records and preserves the audit trail. Copies in backups expire under the backup policy.</p>
            <label htmlFor="delete-confirmation">Type {targetName} to confirm</label>
            <input id="delete-confirmation" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} autoComplete="off" />
            <button type="button" className="sec" disabled={!targetValid || confirmation !== targetName} onClick={() => void runOwnerAction("delete")}>
              Permanently delete {projectId ? "project" : "workspace"} data
            </button>
          </details>
        </fieldset>
      </section>}
      {retention && <form className="card" onSubmit={saveRetention}>
        <h2>Retention settings</h2>
        <div className="row">
          <div><label htmlFor="tel">Telemetry retention (days)</label><input id="tel" name="telemetry" type="number" defaultValue={retention.telemetry_days} min={1} max={365} /></div>
          <div><label htmlFor="rep">Report retention (days)</label><input id="rep" name="reports" type="number" defaultValue={retention.report_days} min={7} max={730} /></div>
          <button>Save retention</button>
        </div>
      </form>}
      <section className="card">
        <h2>Saved reports</h2>
        {loading && <p role="status">Loading reports…</p>}
        {reportsError && <p role="alert">{reportsError}</p>}
        {!loading && !reportsError && reports.length === 0 && <p>No reports yet.</p>}
        {reports.length > 0 && <table>
          <thead><tr><th>Kind</th><th>Status</th><th>Expires</th><th>Download</th></tr></thead>
          <tbody>{reports.map((report) => <tr key={report.id}>
            <td>{report.kind.replaceAll("_", " ")}</td><td>{report.status}</td><td>{new Date(report.expires_at).toLocaleDateString()}</td>
            <td>
              <div className="btn-group">
                <a className="btn btn-sec btn-sm" href={`${base}/reports/${report.id}/download`} download={`sentinel-${report.id}.json`}>JSON</a>
                {report.kind === "incident_summary" && (
                  <a className="btn btn-sec btn-sm" href={`${base}/reports/${report.id}/pdf`}>PDF</a>
                )}
              </div>
            </td>
          </tr>)}</tbody>
        </table>}
      </section>
    </AppShell>
  );
}
