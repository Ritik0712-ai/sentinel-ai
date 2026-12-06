"use client";
import { useEffect, useState, use } from "react";
import Link from "next/link";
import { api } from "../../../../lib/api";
import { AppShell } from "../../../../components/AppShell";

export default function EventsPage({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params);
  const [events, setEvents] = useState<any[]>([]);
  const [filter, setFilter] = useState("");
  useEffect(() => {
    api("GET", `/api/v1/organisations/${orgId}/events`).then((r) => {
      if (r.status === 401) location.href = "/signin";
      else setEvents(r.data?.events ?? []);
    });
  }, [orgId]);
  const filtered = events.filter((e) => !filter || e.event_type.includes(filter) || (e.actor_id ?? "").includes(filter));
  return (
    <AppShell orgId={orgId}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
        <h1>Event Explorer</h1>
        <Link href={`/app/${orgId}/copilot?prompt=${encodeURIComponent("What suspicious telemetry or authentication anomalies occurred recently?")}`} className="cite-pill" style={{ textDecoration: "none" }}>
          ✦ Analyse events with AI
        </Link>
      </div>
      <div className="card">
        <label htmlFor="efilt">Filter by type or actor</label>
        <input id="efilt" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="e.g. authentication.failure or alice" />
      </div>
      <div className="card">
        {filtered.length === 0 ? <p>No matching events.</p> : (
          <table><thead><tr><th>Event ID</th><th>Type</th><th>Outcome</th><th>Actor</th><th>State</th><th>Received</th></tr></thead><tbody>
            {filtered.map((e) => <tr key={e.id}><td><code>{e.external_event_id}</code></td><td>{e.event_type}</td><td>{e.outcome}</td><td>{e.actor_id ?? "—"}</td><td><span className="badge">{e.processing_state}</span></td><td>{new Date(e.received_at).toLocaleString()}</td></tr>)}
          </tbody></table>
        )}
      </div>
    </AppShell>
  );
}
