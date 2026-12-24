"use client";
import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { AppShell } from "../../../../components/AppShell";
import { api } from "../../../../lib/api";
import {
  PageHeader,
  SeverityBadge,
  StatusBadge,
  StatusBanner,
} from "../../../../components/ui/Primitives";

interface AssetApp {
  id: string; name: string; criticality: string; env_count: number; integration_count: number;
  repo_count: number; domain_count: number; open_incidents: number; open_vulns: number;
}
interface WebAsset {
  id: string; application_id: string; application_name: string; hostname: string; base_url: string;
  verification_method: string; verification_token: string; verified_at: string | null;
  last_audit_at: string | null; last_audit_status: string | null; open_findings: number;
}
interface WebFinding {
  id: string; hostname: string; check_code: string; title: string; severity: string;
  evidence: string | null; remediation: string | null; created_at: string;
}

const SEV_COLOR: Record<string, string> = { critical: "#f43f5e", high: "#f97316", medium: "#eab308", low: "#38bdf8", info: "#64748b" };

export default function WebSecurityPage() {
  const { orgId } = useParams<{ orgId: string }>();
  const [org, setOrg] = useState<{ name: string; role: string } | null>(null);
  const [assets, setAssets] = useState<AssetApp[]>([]);
  const [webAssets, setWebAssets] = useState<WebAsset[]>([]);
  const [findings, setFindings] = useState<WebFinding[]>([]);
  const [endpoints, setEndpoints] = useState<any[]>([]);
  const [appId, setAppId] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [method, setMethod] = useState<"http_well_known" | "dns_txt">("http_well_known");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);

  async function load() {
    const [o, a, w, f, d] = await Promise.all([
      api<{ name: string; role: string }>("GET", `/api/v1/organisations/${orgId}`),
      api<{ applications: AssetApp[] }>("GET", `/api/v1/organisations/${orgId}/assets`),
      api<{ web_assets: WebAsset[] }>("GET", `/api/v1/organisations/${orgId}/web-assets`),
      api<{ findings: WebFinding[] }>("GET", `/api/v1/organisations/${orgId}/web-findings`),
      api<{ endpoints: any[] }>("GET", `/api/v1/organisations/${orgId}/api-discovery`),
    ]);
    if (o.ok) setOrg(o.data);
    if (a.ok) { setAssets(a.data.applications); if (!appId && a.data.applications[0]) setAppId(a.data.applications[0].id); }
    if (w.ok) setWebAssets(w.data.web_assets);
    if (f.ok) setFindings(f.data.findings);
    if (d.ok) setEndpoints(d.data.endpoints ?? []);
  }

  useEffect(() => { load(); }, [orgId]);

  async function registerDomain(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setMsg("");
    const r = await api("POST", `/api/v1/organisations/${orgId}/web-assets`, {
      application_id: appId, base_url: baseUrl, verification_method: method,
    });
    setBusy(false);
    if (!r.ok) { setMsg((r.data as any)?.error?.message ?? "Registration failed"); return; }
    setBaseUrl("");
    setMsg("Domain registered. Complete ownership verification before running a non-intrusive audit.");
    load();
  }

  async function verifyDomain(id: string) {
    setBusy(true); setMsg("");
    const r = await api("POST", `/api/v1/organisations/${orgId}/web-assets/${id}/verify`, {});
    setBusy(false);
    if (!r.ok) { setMsg((r.data as any)?.error?.message ?? "Verification failed"); return; }
    setMsg("Domain ownership verified! You can now run a non-intrusive security audit.");
    load();
  }

  async function runAudit(id: string) {
    setBusy(true); setMsg("");
    const r = await api<{ findings_count: number; http_status: number }>("POST", `/api/v1/organisations/${orgId}/web-assets/${id}/audit`, {});
    setBusy(false);
    if (!r.ok) { setMsg((r.data as any)?.error?.message ?? "Audit failed"); return; }
    setMsg(`Audit completed (HTTP ${r.data.http_status}): ${r.data.findings_count} open configuration finding(s).`);
    load();
  }

  return (
    <AppShell orgId={orgId} orgName={org?.name} role={org?.role}>
      <PageHeader
        breadcrumbs={[{ label: "Overview", href: `/app/${orgId}` }, { label: "Web Security & Assets" }]}
        title="Web Security & Asset Inventory"
        subtitle="Unified asset coverage across applications, repositories, telemetry integrations, and ownership-verified HTTPS/header security audits. SSRF protection blocks all private/internal addresses; only non-intrusive passive checks are performed."
      />

      {msg && <StatusBanner tone="info" role="status">{msg}</StatusBanner>}

      <div className="card">
        <h3>Central Asset Inventory ({assets.length} Applications)</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Application</th><th>Criticality</th><th>Envs</th><th>Telemetry</th><th>Repos</th><th>Web Domains</th><th>Open Incidents</th><th>Open Vulns</th></tr>
            </thead>
            <tbody>
              {assets.map((a) => (
                <tr key={a.id}>
                  <td><strong>{a.name}</strong></td>
                  <td><SeverityBadge severity={a.criticality} /></td>
                  <td>{a.env_count}</td>
                  <td>{a.integration_count > 0 ? <StatusBadge status="active" label={`${a.integration_count} active`} /> : <StatusBadge status="warning" label="Gap" />}</td>
                  <td>{a.repo_count}</td>
                  <td>{a.domain_count}</td>
                  <td>{a.open_incidents}</td>
                  <td>{a.open_vulns}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid2" style={{ marginBottom: 16 }}>
        <div className="card">
          <h3>Register Website or API Endpoint</h3>
          <form onSubmit={registerDomain} className="col">
            <select value={appId} onChange={(e) => setAppId(e.target.value)} required>
              {assets.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
            </select>
            <input placeholder="https://app.example.com" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} required />
            <select value={method} onChange={(e) => setMethod(e.target.value as any)}>
              <option value="http_well_known">HTTP Well-Known File (/.well-known/sentinel-verify.txt)</option>
              <option value="dns_txt">DNS TXT Record (_sentinel-verify.&lt;hostname&gt;)</option>
            </select>
            <button type="submit" disabled={busy}>Register Web Asset</button>
          </form>
        </div>

        <div className="card">
          <h3>Registered Domains ({webAssets.length})</h3>
          {webAssets.length === 0 ? <p className="muted">No domains registered yet.</p> : webAssets.map((w) => (
            <div key={w.id} style={{ borderBottom: "1px solid var(--border)", padding: "10px 0" }}>
              <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
                <div>
                  <strong>{w.hostname}</strong> <span className="badge">{w.verified_at ? "Verified" : "Unverified"}</span>
                  <div className="muted" style={{ fontSize: 12 }}>{w.application_name} · {w.open_findings} open findings</div>
                </div>
                <div className="row" style={{ gap: 6 }}>
                  {!w.verified_at && <button className="sec" disabled={busy} onClick={() => verifyDomain(w.id)}>Verify Ownership</button>}
                  <button disabled={busy || !w.verified_at} onClick={() => runAudit(w.id)}>Run Audit</button>
                </div>
              </div>
              {!w.verified_at && (
                <div className="muted" style={{ fontSize: 11, marginTop: 4 }}>
                  Token: <code>{w.verification_token}</code>
                </div>
              )}
            </div>
          ))}
        </div>
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <h3>Open Web Security Findings ({findings.length})</h3>
        {findings.length === 0 ? <p className="muted">No open web security findings.</p> : (
          <table className="table">
            <thead>
              <tr><th>Severity</th><th>Domain</th><th>Finding</th><th>Remediation</th></tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id}>
                  <td><span className="badge" style={{ background: SEV_COLOR[f.severity] || "#64748b", color: "#fff" }}>{f.severity}</span></td>
                  <td>{f.hostname}</td>
                  <td><strong>{f.title}</strong>{f.evidence && <div className="muted" style={{ fontSize: 12 }}>{f.evidence}</div>}</td>
                  <td style={{ fontSize: 13 }}>{f.remediation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card">
        <h3>Discovered API Endpoints &amp; Shadow-API Inventory ({endpoints.length})</h3>
        {endpoints.length === 0 ? <p className="muted">No HTTP endpoints observed in telemetry yet.</p> : (
          <table className="table">
            <thead><tr><th>Application</th><th>Method &amp; Path</th><th>Events</th><th>Auth Denials</th><th>429s</th><th>5xx</th><th>Last Seen</th></tr></thead>
            <tbody>
              {endpoints.map((ep, idx) => (
                <tr key={idx}>
                  <td>{ep.application_name}</td>
                  <td><span className="badge">{ep.method}</span> <code>{ep.endpoint}</code></td>
                  <td>{ep.total_events}</td>
                  <td>{ep.auth_denials}</td>
                  <td>{ep.rate_limits}</td>
                  <td style={{ color: ep.server_errors > 0 ? "#f43f5e" : undefined }}>{ep.server_errors}</td>
                  <td style={{ fontSize: 12 }}>{new Date(ep.last_seen).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </AppShell>
  );
}
