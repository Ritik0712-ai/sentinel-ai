"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowLeft, Flag, ServerCog, Shield, Workflow } from "lucide-react";
import { api, errMsg } from "../../lib/api";
import { ThemeToggle } from "../../components/AppShell";
import {
  EmptyState,
  MetricCard,
  PageHeader,
  StatusBadge,
  StatusBanner,
} from "../../components/ui/Primitives";

export default function PlatformPage() {
  const [health, setHealth] = useState<any>(null);
  const [flags, setFlags] = useState<any[]>([]);
  const [jobs, setJobs] = useState<any[]>([]);
  const [err, setErr] = useState("");

  async function load() {
    const h = await api("GET", "/api/v1/platform/health");
    if (h.status === 401) { location.href = "/signin"; return; }
    if (!h.ok) { setErr(errMsg(h)); return; }
    setHealth(h.data);
    setFlags((await api("GET", "/api/v1/platform/flags")).data?.flags ?? []);
    setJobs((await api("GET", "/api/v1/platform/jobs")).data?.jobs ?? []);
  }
  useEffect(() => {
    void load();
  }, []);

  async function toggleFlag(id: string, enabled: boolean) {
    const r = await api("POST", `/api/v1/platform/flags/${id}`, { enabled });
    if (r.ok) load();
    else setErr(errMsg(r));
  }

  return (
    <div style={{ minHeight: "100vh", display: "flex", flexDirection: "column" }}>
      <header className="standalone-topbar">
        <Link href="/app" className="brand-mark">
          <span className="brand-icon" aria-hidden="true">
            <Shield size={16} />
          </span>
          <span className="brand-text">Sentinel AI</span>
        </Link>
        <div className="btn-group">
          <ThemeToggle compact />
          <Link href="/app" className="btn btn-sec btn-sm">
            <ArrowLeft size={14} aria-hidden="true" />
            <span>Workspaces</span>
          </Link>
        </div>
      </header>

      <main style={{ width: "100%", maxWidth: 1080 }}>
        <PageHeader
          breadcrumbs={[{ label: "Workspaces", href: "/app" }, { label: "Platform Operations" }]}
          title="Platform Operator Console"
          badge={health && <StatusBadge status={health.status} />}
          subtitle="Restricted operator controls for system health, feature flags, and durable outbox jobs."
        />

        {err && <StatusBanner tone="error" role="alert">{err}</StatusBanner>}

        {health && (
          <>
            <div className="kpi-grid">
              <MetricCard label="System Status" value={health.status} icon={<ServerCog size={14} />} tone="ok" />
              <MetricCard label="Feature Flags" value={flags.length} icon={<Flag size={14} />} />
              <MetricCard label="Outbox Jobs" value={jobs.length} icon={<Workflow size={14} />} />
            </div>

            <h2>Feature Flags</h2>
            <div className="card">
              {flags.length === 0 ? (
                <EmptyState title="No feature flags configured" />
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>Flag</th><th>Status</th><th>Description</th><th /></tr></thead>
                    <tbody>
                      {flags.map((f) => (
                        <tr key={f.id}>
                          <td><code>{f.id}</code></td>
                          <td><StatusBadge status={f.enabled ? "active" : "disabled"} label={f.enabled ? "enabled" : "disabled"} /></td>
                          <td className="sub">{f.description}</td>
                          <td style={{ textAlign: "right" }}>
                            <button type="button" className="sec btn-sm" onClick={() => toggleFlag(f.id, !f.enabled)}>
                              {f.enabled ? "Disable" : "Enable"}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <h2>Outbox Jobs ({jobs.length})</h2>
            <div className="card">
              {jobs.length === 0 ? (
                <EmptyState title="Outbox queue is empty" description="Background worker jobs appear here when queued." />
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>Type</th><th>Status</th><th>Attempts</th><th>Created</th></tr></thead>
                    <tbody>
                      {jobs.map((j) => (
                        <tr key={j.id}>
                          <td><code>{j.job_type}</code></td>
                          <td><StatusBadge status={j.status} /></td>
                          <td>{j.attempt}</td>
                          <td className="sub">{new Date(j.created_at).toLocaleString()}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </>
        )}
      </main>
    </div>
  );
}
