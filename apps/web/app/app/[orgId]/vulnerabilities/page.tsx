"use client";
import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { AppShell } from "../../../../components/AppShell";
import { api } from "../../../../lib/api";

interface Repo {
  id: string; application_id: string; application_name: string; name: string; provider: string;
  repo_url: string; default_branch: string; last_scan_at: string | null; last_scan_source: string | null;
  open_vulns: number; sbom_count: number;
}
interface Finding {
  id: string; repository_id: string; repository_name: string; application_name: string;
  advisory_id: string | null; title: string; severity: string; source: string;
  component_name: string | null; installed_version: string | null; fixed_version: string | null;
  file_path: string | null; evidence: string | null; remediation: string | null;
  status: string; is_kev: boolean; first_detected_at: string; last_observed_at: string;
}
interface AppItem { id: string; name: string; }

const SEV_COLOR: Record<string, string> = {
  critical: "#f43f5e", high: "#f97316", medium: "#eab308", low: "#38bdf8",
};

export default function VulnerabilitiesPage() {
  const { orgId } = useParams<{ orgId: string }>();
  const [org, setOrg] = useState<{ name: string; role: string } | null>(null);
  const [apps, setApps] = useState<AppItem[]>([]);
  const [repos, setRepos] = useState<Repo[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [summary, setSummary] = useState<{ critical: number; high: number; medium: number; low: number; kev: number; overdue?: number; resolved: number } | null>(null);
  const [upgradeGroups, setUpgradeGroups] = useState<any[]>([]);
  const [ciYaml, setCiYaml] = useState("");
  const [sevFilter, setSevFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);

  // Register repo form
  const [appId, setAppId] = useState("");
  const [repoName, setRepoName] = useState("");
  const [repoUrl, setRepoUrl] = useState("");
  const [attested, setAttested] = useState(false);

  // Manual/CI JSON ingest
  const [ingestRepoId, setIngestRepoId] = useState("");
  const [ingestJson, setIngestJson] = useState("");

  async function load() {
    const [o, a, r, v] = await Promise.all([
      api<{ name: string; role: string }>("GET", `/api/v1/organisations/${orgId}`),
      api<{ applications: AppItem[] }>("GET", `/api/v1/organisations/${orgId}/applications`),
      api<{ repositories: Repo[] }>("GET", `/api/v1/organisations/${orgId}/repositories`),
      api<{ findings: Finding[]; summary: { critical: number; high: number; medium: number; low: number; kev: number; overdue?: number; resolved: number }; package_upgrade_groups?: any[] }>(
        "GET",
        `/api/v1/organisations/${orgId}/vulnerabilities?${new URLSearchParams({
          ...(sevFilter ? { severity: sevFilter } : {}),
          ...(statusFilter ? { status: statusFilter } : {}),
        }).toString()}`,
      ),
    ]);
    if (o.ok) setOrg(o.data);
    if (a.ok) { setApps(a.data.applications); if (!appId && a.data.applications[0]) setAppId(a.data.applications[0].id); }
    if (r.ok) { setRepos(r.data.repositories); if (!ingestRepoId && r.data.repositories[0]) setIngestRepoId(r.data.repositories[0].id); }
    if (v.ok) { setFindings(v.data.findings); setSummary(v.data.summary); setUpgradeGroups(v.data.package_upgrade_groups ?? []); }
  }

  async function loadCiWorkflow() {
    const r = await api<{ yaml: string }>("GET", `/api/v1/organisations/${orgId}/vulnerabilities/ci-workflow`);
    if (r.ok && r.data) setCiYaml(r.data.yaml);
  }

  useEffect(() => { load(); }, [orgId, sevFilter, statusFilter]);

  async function registerRepo(e: React.FormEvent) {
    e.preventDefault();
    if (!attested) { setMsg("You must attest ownership or authorisation to assess this repository."); return; }
    setBusy(true); setMsg("");
    const r = await api("POST", `/api/v1/organisations/${orgId}/repositories`, {
      application_id: appId, name: repoName, provider: "github", repo_url: repoUrl, ownership_attested: true,
    });
    setBusy(false);
    if (!r.ok) { setMsg((r.data as any)?.error?.message ?? "Request failed"); return; }
    setRepoName(""); setRepoUrl(""); setAttested(false);
    setMsg("Repository registered.");
    load();
  }

  async function runOsvCheck(repoId: string) {
    setBusy(true); setMsg("");
    const r = await api<{ checked_components: number; findings_recorded: number }>("POST", `/api/v1/organisations/${orgId}/repositories/${repoId}/osv-check`, {});
    setBusy(false);
    if (!r.ok) { setMsg((r.data as any)?.error?.message ?? "Request failed"); return; }
    setMsg(`OSV check complete: checked ${r.data.checked_components} SBOM components, recorded ${r.data.findings_recorded} findings.`);
    load();
  }

  async function ingestPayload(e: React.FormEvent) {
    e.preventDefault();
    if (!ingestRepoId || !ingestJson.trim()) return;
    setBusy(true); setMsg("");
    try {
      const parsed = JSON.parse(ingestJson);
      const r = await api<{ findings_upserted: number; sbom_upserted: number }>(
        "POST", `/api/v1/organisations/${orgId}/repositories/${ingestRepoId}/ingest-findings`, parsed,
      );
      if (!r.ok) setMsg((r.data as any)?.error?.message ?? "Request failed");
      else { setMsg(`Ingested ${r.data.sbom_upserted} SBOM components and ${r.data.findings_upserted} sanitised findings.`); setIngestJson(""); load(); }
    } catch {
      setMsg("Invalid JSON payload. Generate one with `node scripts/scan-repo.mjs --dir .`.");
    }
    setBusy(false);
  }

  async function updateStatus(id: string, status: string) {
    const r = await api("PATCH", `/api/v1/organisations/${orgId}/vulnerabilities/${id}`, { status });
    if (r.ok) load();
    else setMsg((r.data as any)?.error?.message ?? "Request failed");
  }

  return (
    <AppShell orgId={orgId} orgName={org?.name} role={org?.role}>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
        <div>
          <h1 style={{ margin: 0 }}>Vulnerabilities &amp; Repository Security</h1>
          <p className="muted" style={{ margin: "4px 0 0" }}>
            SBOM inventory, OSV advisory lookups, Gitleaks secret-redacted findings, and Semgrep SAST remediation tracking.
          </p>
        </div>
      </div>

      {msg && <div className="card" style={{ marginBottom: 16, borderColor: "#0ea5e9" }}>{msg}</div>}

      {summary && (
        <div className="grid4" style={{ marginBottom: 16 }}>
          <div className="card"><div className="muted">Critical Open</div><div style={{ fontSize: 28, fontWeight: 700, color: SEV_COLOR.critical }}>{summary.critical}</div></div>
          <div className="card"><div className="muted">High Open</div><div style={{ fontSize: 28, fontWeight: 700, color: SEV_COLOR.high }}>{summary.high}</div></div>
          <div className="card"><div className="muted">CISA KEV Matches</div><div style={{ fontSize: 28, fontWeight: 700, color: "#f43f5e" }}>{summary.kev}</div></div>
          <div className="card"><div className="muted">Overdue SLA / Resolved</div><div style={{ fontSize: 28, fontWeight: 700, color: (summary.overdue ?? 0) > 0 ? "#f97316" : "#10b981" }}>{summary.overdue ?? 0} / {summary.resolved}</div></div>
        </div>
      )}

      {upgradeGroups.length > 0 && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <h3 style={{ margin: 0 }}>Package Upgrade Prioritizer ({upgradeGroups.length})</h3>
            <button className="sec" onClick={loadCiWorkflow}>Show GitHub Actions CI Scanner</button>
          </div>
          <table className="table" style={{ marginTop: 8 }}>
            <thead><tr><th>Package</th><th>Installed</th><th>Target Fix</th><th>Findings Resolved</th></tr></thead>
            <tbody>
              {upgradeGroups.slice(0, 8).map((g, i) => (
                <tr key={i}>
                  <td><strong>{g.component}</strong> {g.has_kev && <span className="badge" style={{ background: "#be123c", color: "#fff" }}>KEV</span>}</td>
                  <td><code>{g.installed_version ?? "?"}</code></td>
                  <td><code>{g.fixed_version ?? "latest"}</code></td>
                  <td>{g.finding_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {!upgradeGroups.length && (
        <div style={{ marginBottom: 12 }}>
          <button className="sec" onClick={loadCiWorkflow}>Show Free GitHub Actions CI Scanner (.github/workflows/sentinel-scan.yml)</button>
        </div>
      )}

      {ciYaml && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <h3 style={{ margin: 0 }}>.github/workflows/sentinel-scan.yml (₹0 GitHub Actions)</h3>
            <button className="sec" onClick={() => setCiYaml("")}>Hide</button>
          </div>
          <pre style={{ overflowX: "auto", fontSize: 12, padding: 10, borderRadius: 8, background: "var(--elev)" }}><code>{ciYaml}</code></pre>
        </div>
      )}

      <div className="grid2" style={{ marginBottom: 16 }}>
        <div className="card">
          <h3>Register Authorised Repository</h3>
          <form onSubmit={registerRepo} className="col">
            <select value={appId} onChange={(e) => setAppId(e.target.value)} required>
              {apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
            </select>
            <input placeholder="Repository name (e.g. voxora-api)" value={repoName} onChange={(e) => setRepoName(e.target.value)} required />
            <input placeholder="https://github.com/owner/repo" value={repoUrl} onChange={(e) => setRepoUrl(e.target.value)} required />
            <label className="row" style={{ gap: 8, alignItems: "center", fontSize: 13 }}>
              <input type="checkbox" checked={attested} onChange={(e) => setAttested(e.target.checked)} style={{ width: "auto" }} />
              I own or am explicitly authorised to assess this repository.
            </label>
            <button type="submit" disabled={busy}>Register Repository</button>
          </form>
        </div>

        <div className="card">
          <h3>Ingest Local / CI Scan Results (Secret-Redacted)</h3>
          <p className="muted" style={{ fontSize: 13, marginTop: 0 }}>
            Run <code>node scripts/scan-repo.mjs --dir .</code> locally or in GitHub Actions (OSV-Scanner, CycloneDX, Gitleaks, Semgrep) and paste the sanitised JSON here. Raw secret values are automatically redacted before persistence.
          </p>
          <form onSubmit={ingestPayload} className="col">
            <select value={ingestRepoId} onChange={(e) => setIngestRepoId(e.target.value)}>
              {repos.map((r) => <option key={r.id} value={r.id}>{r.name} ({r.application_name})</option>)}
            </select>
            <textarea rows={4} placeholder='{"scan_source":"osv","sbom_components":[...],"findings":[...]}' value={ingestJson} onChange={(e) => setIngestJson(e.target.value)} />
            <button type="submit" disabled={busy || !ingestRepoId}>Ingest Findings &amp; SBOM</button>
          </form>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <h3>Registered Repositories ({repos.length})</h3>
        {repos.length === 0 ? <p className="muted">No repositories registered yet.</p> : (
          <table className="table">
            <thead>
              <tr><th>Repository</th><th>Application</th><th>SBOM</th><th>Open Vulns</th><th>Last Scan</th><th>Action</th></tr>
            </thead>
            <tbody>
              {repos.map((r) => (
                <tr key={r.id}>
                  <td><strong>{r.name}</strong><div className="muted" style={{ fontSize: 12 }}>{r.repo_url}</div></td>
                  <td>{r.application_name}</td>
                  <td>{r.sbom_count}</td>
                  <td>{r.open_vulns}</td>
                  <td>{r.last_scan_at ? `${new Date(r.last_scan_at).toLocaleString()} (${r.last_scan_source})` : "Never"}</td>
                  <td><button className="sec" disabled={busy || r.sbom_count === 0} onClick={() => runOsvCheck(r.id)}>Run OSV Check</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card">
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
          <h3 style={{ margin: 0 }}>Vulnerability Findings ({findings.length})</h3>
          <div className="row" style={{ gap: 8 }}>
            <select value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} style={{ width: "auto" }}>
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} style={{ width: "auto" }}>
              <option value="">All Statuses</option>
              <option value="open">Open</option>
              <option value="in_progress">In Progress</option>
              <option value="resolved">Resolved</option>
              <option value="accepted_risk">Accepted Risk</option>
              <option value="false_positive">False Positive</option>
            </select>
          </div>
        </div>
        {findings.length === 0 ? <p className="muted">No findings match the current filter.</p> : (
          <table className="table">
            <thead>
              <tr><th>Severity</th><th>Advisory / Title</th><th>Component / File</th><th>Source</th><th>Status</th></tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id}>
                  <td>
                    <span className="badge" style={{ background: SEV_COLOR[f.severity] || "#64748b", color: "#fff" }}>{f.severity}</span>
                    {f.is_kev && <span className="badge" style={{ background: "#be123c", color: "#fff", marginLeft: 4 }}>KEV</span>}
                  </td>
                  <td>
                    <strong>{f.advisory_id ? `${f.advisory_id}: ` : ""}{f.title}</strong>
                    {f.evidence && <div className="muted" style={{ fontSize: 12 }}>{f.evidence}</div>}
                    {f.remediation && <div style={{ fontSize: 12, color: "#10b981" }}>Fix: {f.remediation}</div>}
                  </td>
                  <td>
                    {f.component_name ? `${f.component_name}@${f.installed_version || "?"}` : f.file_path || "—"}
                    {f.fixed_version && <div className="muted" style={{ fontSize: 12 }}>Fixed in {f.fixed_version}</div>}
                    <div className="muted" style={{ fontSize: 11 }}>{f.repository_name}</div>
                  </td>
                  <td><span className="badge">{f.source}</span></td>
                  <td>
                    <select value={f.status} onChange={(e) => updateStatus(f.id, e.target.value)} style={{ width: "auto", minHeight: 30 }}>
                      <option value="open">Open</option>
                      <option value="in_progress">In Progress</option>
                      <option value="resolved">Resolved</option>
                      <option value="accepted_risk">Accepted Risk</option>
                      <option value="false_positive">False Positive</option>
                    </select>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </AppShell>
  );
}
