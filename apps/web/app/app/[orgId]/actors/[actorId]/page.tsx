"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { Activity, AlertTriangle, Bell, ShieldAlert, Sparkles } from "lucide-react";
import { AppShell } from "../../../../../components/AppShell";
import { api } from "../../../../../lib/api";
import {
  EmptyState,
  LoadingSkeleton,
  MetricCard,
  PageHeader,
  SeverityBadge,
} from "../../../../../components/ui/Primitives";

export default function ActorProfilePage() {
  const { orgId, actorId } = useParams<{ orgId: string; actorId: string }>();
  const decoded = decodeURIComponent(actorId);
  const [org, setOrg] = useState<{ name: string; role: string } | null>(null);
  const [data, setData] = useState<any>(null);

  useEffect(() => {
    Promise.all([
      api<{ name: string; role: string }>("GET", `/api/v1/organisations/${orgId}`),
      api("GET", `/api/v1/organisations/${orgId}/actors/${encodeURIComponent(decoded)}`),
    ]).then(([o, a]) => {
      if (o.ok) setOrg(o.data);
      if (a.ok) setData(a.data);
    });
  }, [orgId, decoded]);

  return (
    <AppShell orgId={orgId} orgName={org?.name} role={org?.role}>
      <PageHeader
        breadcrumbs={[
          { label: "Overview", href: `/app/${orgId}` },
          { label: "Events", href: `/app/${orgId}/events` },
          { label: decoded },
        ]}
        title={<>Actor Risk Profile: <code>{decoded}</code></>}
        subtitle="Unified pseudonymous entity timeline across events, UEBA baselines, alerts, and correlated incidents."
        actions={
          <Link href={`/app/${orgId}/copilot`} className="btn btn-sec">
            <Sparkles size={14} aria-hidden="true" />
            <span>Ask AI About This Actor</span>
          </Link>
        }
      />

      {!data ? <LoadingSkeleton variant="page" /> : (
        <>
          <div className="kpi-grid">
            <MetricCard label="Risk Level" value={String(data.risk_level ?? "unknown").toUpperCase()} icon={<ShieldAlert size={14} />} tone={data.risk_level === "critical" ? "crit" : data.risk_level === "high" ? "high" : "default"} />
            <MetricCard label="Recent Events" value={data.event_count} icon={<Activity size={14} />} />
            <MetricCard label="Alerts" value={data.alert_count} icon={<Bell size={14} />} tone={data.alert_count > 0 ? "warn" : "default"} />
            <MetricCard label="Incidents" value={data.incident_count} icon={<AlertTriangle size={14} />} tone={data.incident_count > 0 ? "high" : "default"} />
          </div>

          <div className="grid2" style={{ marginBottom: 16 }}>
            <div className="card">
              <h3>Correlated Incidents ({data.incidents?.length ?? 0})</h3>
              {data.incidents?.length ? (
                <div className="col" style={{ gap: 6 }}>
                  {data.incidents.map((i: any) => (
                    <div key={i.id} className="remediation-row" style={{ padding: "8px 12px" }}>
                      <SeverityBadge severity={i.severity} />
                      <Link href={`/app/${orgId}/incidents/${i.id}`} className="table-link" style={{ flex: 1 }}>
                        {i.title}
                      </Link>
                    </div>
                  ))}
                </div>
              ) : (
                <EmptyState title="No correlated incidents" />
              )}
            </div>

            <div className="card">
              <h3>UEBA Statistical Baselines ({data.baselines?.length ?? 0})</h3>
              {data.baselines?.length ? (
                <table className="table">
                  <thead><tr><th>Event</th><th>Samples</th><th>Mean/hr</th><th>Last/hr</th></tr></thead>
                  <tbody>
                    {data.baselines.map((b: any, idx: number) => (
                      <tr key={idx}><td><code>{b.event_type}</code></td><td>{b.sample_count}</td><td>{Number(b.mean_hourly_rate).toFixed(1)}</td><td>{b.last_hourly_count}</td></tr>
                    ))}
                  </tbody>
                </table>
              ) : <p className="muted">No baselines recorded yet.</p>}
            </div>
          </div>

          <div className="card">
            <h3>Recent Activity ({data.events?.length ?? 0})</h3>
            <table className="table">
              <thead><tr><th>Time</th><th>Event</th><th>Outcome</th><th>Resource</th></tr></thead>
              <tbody>
                {(data.events ?? []).map((e: any) => (
                  <tr key={e.id}>
                    <td style={{ fontSize: 12 }}>{new Date(e.occurred_at).toLocaleString()}</td>
                    <td><code>{e.event_type}</code></td>
                    <td><span className="badge">{e.outcome}</span></td>
                    <td><code>{e.resource_id ?? "—"}</code></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </AppShell>
  );
}
