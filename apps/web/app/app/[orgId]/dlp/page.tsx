"use client";
import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { AppShell } from "../../../../components/AppShell";
import { api } from "../../../../lib/api";
import { PageHeader, StatusBanner } from "../../../../components/ui/Primitives";

interface DlpPolicy {
  id: string; application_id: string; application_name: string; name: string; enabled: boolean;
  bulk_download_threshold: number; bulk_export_threshold: number; public_share_threshold: number;
  destructive_delete_threshold: number; window_minutes: number; alert_on_restricted_public_share: boolean;
}
interface DlpClass {
  id: string; application_id: string; application_name: string; resource_pattern: string; sensitivity: string; description: string | null;
}
interface DlpAlert { id: string; rule_code: string; severity: string; title: string; created_at: string; }
interface AppItem { id: string; name: string; }

export default function DlpPage() {
  const { orgId } = useParams<{ orgId: string }>();
  const [org, setOrg] = useState<{ name: string; role: string } | null>(null);
  const [apps, setApps] = useState<AppItem[]>([]);
  const [policies, setPolicies] = useState<DlpPolicy[]>([]);
  const [classes, setClasses] = useState<DlpClass[]>([]);
  const [events7d, setEvents7d] = useState<{ event_type: string; n: number }[]>([]);
  const [alerts, setAlerts] = useState<DlpAlert[]>([]);
  const [snippet, setSnippet] = useState("");
  const [msg, setMsg] = useState("");

  // Policy form
  const [appId, setAppId] = useState("");
  const [bulkDl, setBulkDl] = useState(10);
  const [pubShare, setPubShare] = useState(3);
  const [delThresh, setDelThresh] = useState(5);

  // Classification form
  const [pattern, setPattern] = useState("");
  const [sensitivity, setSensitivity] = useState<"public" | "internal" | "confidential" | "restricted">("restricted");

  async function load() {
    const [o, a, d] = await Promise.all([
      api<{ name: string; role: string }>("GET", `/api/v1/organisations/${orgId}`),
      api<{ applications: AppItem[] }>("GET", `/api/v1/organisations/${orgId}/applications`),
      api<{ policies: DlpPolicy[]; classifications: DlpClass[]; recent_dlp_events_7d: { event_type: string; n: number }[]; recent_dlp_alerts: DlpAlert[]; storeit_example: string }>(
        "GET", `/api/v1/organisations/${orgId}/dlp/summary`,
      ),
    ]);
    if (o.ok) setOrg(o.data);
    if (a.ok) { setApps(a.data.applications); if (!appId && a.data.applications[0]) setAppId(a.data.applications[0].id); }
    if (d.ok) {
      setPolicies(d.data.policies);
      setClasses(d.data.classifications);
      setEvents7d(d.data.recent_dlp_events_7d);
      setAlerts(d.data.recent_dlp_alerts);
      setSnippet(d.data.storeit_example);
    }
  }

  useEffect(() => { load(); }, [orgId]);

  async function savePolicy(e: React.FormEvent) {
    e.preventDefault();
    setMsg("");
    const r = await api("PUT", `/api/v1/organisations/${orgId}/dlp/policies`, {
      application_id: appId, bulk_download_threshold: Number(bulkDl), public_share_threshold: Number(pubShare), destructive_delete_threshold: Number(delThresh),
    });
    if (!r.ok) { setMsg((r.data as any)?.error?.message ?? "Failed to save DLP policy"); return; }
    setMsg("Metadata-only DLP policy saved.");
    load();
  }

  async function addClass(e: React.FormEvent) {
    e.preventDefault();
    setMsg("");
    const r = await api("POST", `/api/v1/organisations/${orgId}/dlp/classifications`, {
      application_id: appId, resource_pattern: pattern, sensitivity,
    });
    if (!r.ok) { setMsg((r.data as any)?.error?.message ?? "Failed to add classification"); return; }
    setPattern("");
    setMsg("Resource sensitivity classification added.");
    load();
  }

  return (
    <AppShell orgId={orgId} orgName={org?.name} role={org?.role}>
      <PageHeader
        breadcrumbs={[{ label: "Overview", href: `/app/${orgId}` }, { label: "Data Protection (DLP)" }]}
        title="Data Protection (Application-Level DLP)"
        subtitle="Metadata-only Data Loss Prevention monitoring bulk downloads, unusual public file sharing, excessive exports, and destructive deletions without ever inspecting or storing private file contents."
      />

      {msg && <StatusBanner tone="info" role="status">{msg}</StatusBanner>}

      <div className="grid2" style={{ marginBottom: 16 }}>
        <div className="card">
          <h3>Configure Per-Application DLP Thresholds</h3>
          <form onSubmit={savePolicy} className="col">
            <select value={appId} onChange={(e) => setAppId(e.target.value)} required>
              {apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
            </select>
            <label>Bulk Download Threshold (events / 15m)<input type="number" min={1} value={bulkDl} onChange={(e) => setBulkDl(Number(e.target.value))} /></label>
            <label>Public Share Threshold (events / 15m)<input type="number" min={1} value={pubShare} onChange={(e) => setPubShare(Number(e.target.value))} /></label>
            <label>Destructive Delete Threshold (events / 15m)<input type="number" min={1} value={delThresh} onChange={(e) => setDelThresh(Number(e.target.value))} /></label>
            <button type="submit">Save DLP Policy</button>
          </form>
        </div>

        <div className="card">
          <h3>Resource Sensitivity Classifications</h3>
          <form onSubmit={addClass} className="col" style={{ marginBottom: 12 }}>
            <input placeholder="Resource prefix or tag (e.g. /vault/finance/* or hr-records)" value={pattern} onChange={(e) => setPattern(e.target.value)} required />
            <select value={sensitivity} onChange={(e) => setSensitivity(e.target.value as any)}>
              <option value="restricted">Restricted</option>
              <option value="confidential">Confidential</option>
              <option value="internal">Internal</option>
              <option value="public">Public</option>
            </select>
            <button type="submit">Add Classification</button>
          </form>
          {classes.map((c) => (
            <div key={c.id} className="row" style={{ justifyContent: "space-between", borderTop: "1px solid var(--border)", padding: "6px 0" }}>
              <span><code>{c.resource_pattern}</code> <span className="muted">({c.application_name})</span></span>
              <span className="badge">{c.sensitivity}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="grid2" style={{ marginBottom: 16 }}>
        <div className="card">
          <h3>Active DLP Policies ({policies.length})</h3>
          {policies.length === 0 ? <p className="muted">No custom DLP policies configured yet.</p> : (
            <table className="table">
              <thead><tr><th>Application</th><th>Bulk DL</th><th>Public Share</th><th>Delete</th></tr></thead>
              <tbody>
                {policies.map((p) => (
                  <tr key={p.id}>
                    <td><strong>{p.application_name}</strong></td>
                    <td>{p.bulk_download_threshold} / {p.window_minutes}m</td>
                    <td>{p.public_share_threshold} / {p.window_minutes}m</td>
                    <td>{p.destructive_delete_threshold} / {p.window_minutes}m</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="card">
          <h3>DLP Activity (7 Days) &amp; Recent Alerts</h3>
          {events7d.length === 0 ? <p className="muted">No file/export telemetry recorded in the past 7 days.</p> : (
            <div className="row" style={{ gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
              {events7d.map((e) => <span key={e.event_type} className="badge">{e.event_type}: {e.n}</span>)}
            </div>
          )}
          {alerts.slice(0, 8).map((a) => (
            <div key={a.id} style={{ borderTop: "1px solid var(--border)", padding: "6px 0", fontSize: 13 }}>
              <span className="badge">{a.rule_code}</span> <strong>{a.title}</strong>
            </div>
          ))}
        </div>
      </div>

      <div className="card">
        <h3>StoreIt (Spring Boot) Metadata-Only DLP Telemetry Pattern</h3>
        <pre style={{ overflowX: "auto", padding: 12, borderRadius: 8, background: "var(--bg-elevated, #0f172a)" }}><code>{snippet}</code></pre>
      </div>
    </AppShell>
  );
}
