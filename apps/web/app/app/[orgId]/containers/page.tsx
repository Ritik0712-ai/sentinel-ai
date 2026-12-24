"use client";
import { useCallback, useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { Box } from "lucide-react";
import { AppShell } from "../../../../components/AppShell";
import { api } from "../../../../lib/api";
import { EmptyState, LoadingSkeleton, MetricCard, PageHeader, SeverityBadge, StatusBadge, StatusBanner } from "../../../../components/ui/Primitives";

interface ScanRow { id: string; image_ref: string; container_name: string | null; scanner_used: string; privileged: boolean; docker_sock_mounted: boolean; runs_as_root: boolean; findings_count: number; created_at: string; }
interface FindingRow { id: string; image_ref: string; category: string; check_code: string; title: string; severity: string; status: string; evidence: string | null; remediation: string; }

export default function ContainerSecurityPage() {
  const { orgId } = useParams<{ orgId: string }>();
  const [scans, setScans] = useState<ScanRow[]>([]);
  const [findings, setFindings] = useState<FindingRow[]>([]);
  const [summary, setSummary] = useState({ scans: 0, privileged_containers: 0, docker_sock_exposed: 0, open_findings: 0 });
  const [payload, setPayload] = useState('{\n  "image_ref": "nginx:1.25-alpine",\n  "container_name": "edge-proxy",\n  "authorization_attested": true,\n  "config": { "privileged": false, "user": "101", "host_network": false, "host_pid": false, "mounts": [], "exposed_ports": [8080], "env_keys": [] }\n}');
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState<{ tone: "success" | "error"; text: string } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    const r = await api("GET", `/api/v1/organisations/${orgId}/containers/overview`);
    if (r.ok && r.data) {
      setScans(r.data.scans ?? []);
      setFindings(r.data.findings ?? []);
      setSummary(r.data.summary ?? { scans: 0, privileged_containers: 0, docker_sock_exposed: 0, open_findings: 0 });
    }
    setLoading(false);
  }, [orgId]);

  useEffect(() => { void load(); }, [load]);

  async function ingest(e: React.FormEvent) {
    e.preventDefault();
    let parsed: unknown;
    try { parsed = JSON.parse(payload); } catch { setMsg({ tone: "error", text: "Invalid JSON payload." }); return; }
    const r = await api("POST", `/api/v1/organisations/${orgId}/containers/scans`, parsed);
    if (!r.ok) { setMsg({ tone: "error", text: (r.data as { error?: { message?: string } })?.error?.message ?? "Scan ingestion failed." }); return; }
    setMsg({ tone: "success", text: `Ingested container scan (${r.data.findings_count} finding(s)). Env values stripped automatically.` });
    await load();
  }

  return (
    <AppShell orgId={orgId}>
      <PageHeader
        breadcrumbs={[{ label: "Overview", href: `/app/${orgId}` }, { label: "Container Security" }]}
        title="Container & Image Security"
        subtitle="Authorized container configuration review and optional Trivy vulnerability ingestion. No Docker socket access is granted to the API or AI; env values are stripped."
      />
      {msg && <StatusBanner tone={msg.tone}>{msg.text}</StatusBanner>}
      <div className="kpi-grid">
        <MetricCard label="Scanned Images" value={summary.scans} />
        <MetricCard label="Privileged" value={summary.privileged_containers} tone={summary.privileged_containers > 0 ? "crit" : "ok"} />
        <MetricCard label="Docker Sock Mounted" value={summary.docker_sock_exposed} tone={summary.docker_sock_exposed > 0 ? "crit" : "ok"} />
        <MetricCard label="Open Findings" value={summary.open_findings} tone={summary.open_findings > 0 ? "warn" : "ok"} />
      </div>

      <form onSubmit={ingest} className="card col" style={{ marginBottom: 16 }}>
        <h3 style={{ marginTop: 0 }}>Ingest Sanitized Container Scan</h3>
        <p className="muted" style={{ fontSize: 12.5, marginTop: 0 }}>Run <code>node scripts/scan-containers.mjs &lt;container&gt;</code> on your host to produce metadata with env values stripped (uses optional Trivy when installed — see B16).</p>
        <textarea rows={5} value={payload} onChange={(e) => setPayload(e.target.value)} />
        <button type="submit" style={{ alignSelf: "flex-start" }}>Ingest Container Assessment</button>
      </form>

      {loading ? <LoadingSkeleton variant="table" /> : findings.length === 0 && scans.length === 0 ? (
        <EmptyState icon={<Box size={26} />} title="No container scans yet" description="Ingest sanitized docker inspect / Trivy metadata to identify privileged flags, mounted sockets, and vulnerable layers." />
      ) : (
        <div className="col" style={{ gap: 16 }}>
          {scans.length > 0 && (
            <section className="card table-wrap">
              <h3 style={{ marginTop: 0 }}>Scan History ({scans.length})</h3>
              <table className="table">
                <thead><tr><th>Image / Container</th><th>Scanner</th><th>Risk Flags</th><th>Findings</th><th>When</th></tr></thead>
                <tbody>
                  {scans.map((s) => (
                    <tr key={s.id}>
                      <td><strong>{s.image_ref}</strong>{s.container_name && <div className="muted" style={{ fontSize: 12 }}>{s.container_name}</div>}</td>
                      <td>{s.scanner_used}</td>
                      <td>{[s.privileged && "privileged", s.docker_sock_mounted && "docker.sock", s.runs_as_root && "root"].filter(Boolean).join(", ") || "clean"}</td>
                      <td>{s.findings_count}</td>
                      <td className="muted">{new Date(s.created_at).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}
          {findings.length > 0 && (
            <section className="card table-wrap">
              <h3 style={{ marginTop: 0 }}>Container Findings ({findings.length})</h3>
              <table className="table">
                <thead><tr><th>Severity</th><th>Finding</th><th>Image</th><th>Status</th><th>Remediation</th></tr></thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id}>
                      <td><SeverityBadge severity={f.severity} /></td>
                      <td><strong>{f.title}</strong><div className="muted" style={{ fontSize: 12 }}>{f.evidence}</div></td>
                      <td><code>{f.image_ref}</code></td>
                      <td><StatusBadge status={f.status} /></td>
                      <td style={{ fontSize: 12.5 }}>{f.remediation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}
        </div>
      )}
    </AppShell>
  );
}
