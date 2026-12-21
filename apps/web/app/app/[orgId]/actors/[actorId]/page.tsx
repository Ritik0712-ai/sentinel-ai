"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { AppShell } from "../../../../../components/AppShell";
import { api } from "../../../../../lib/api";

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
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
        <div>
          <h1 style={{ margin: 0 }}>Actor Risk Profile: <code>{decoded}</code></h1>
          <p className="muted" style={{ margin: "4px 0 0" }}>
            Unified pseudonymous entity timeline across events, UEBA baselines, alerts, and correlated incidents.
          </p>
        </div>
        <Link href={`/app/${orgId}/copilot`} className="cite-pill" style={{ textDecoration: "none", padding: "8px 14px" }}>
          ✦ Ask AI About This Actor
        </Link>
      </div>

      {!data ? <p className="muted">Loading actor profile…</p> : (
        <>
          <div className="grid4" style={{ marginBottom: 16 }}>
            <div className="card"><div className="muted">Risk Level</div><div style={{ fontSize: 24, fontWeight: 700, textTransform: "uppercase" }}>{data.risk_level}</div></div>
            <div className="card"><div className="muted">Recent Events</div><div style={{ fontSize: 24, fontWeight: 700 }}>{data.event_count}</div></div>
            <div className="card"><div className="muted">Alerts</div><div style={{ fontSize: 24, fontWeight: 700 }}>{data.alert_count}</div></div>
            <div className="card"><div className="muted">Incidents</div><div style={{ fontSize: 24, fontWeight: 700 }}>{data.incident_count}</div></div>
          </div>

          <div className="grid2" style={{ marginBottom: 16 }}>
            <div className="card">
              <h3>Correlated Incidents ({data.incidents?.length ?? 0})</h3>
              {data.incidents?.length ? data.incidents.map((i: any) => (
                <div key={i.id} style={{ borderTop: "1px solid var(--border)", padding: "8px 0" }}>
                  <span className="badge">{i.severity}</span> <Link href={`/app/${orgId}/incidents/${i.id}`}><strong>{i.title}</strong></Link>
                </div>
              )) : <p className="muted">No incidents correlated to this actor.</p>}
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
