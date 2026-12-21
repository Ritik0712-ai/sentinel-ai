"use client";
import { useEffect, useState, use } from "react";
import Link from "next/link";
import { api } from "../../../../lib/api";
import { AppShell } from "../../../../components/AppShell";

export default function EventsPage({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params);
  const [events, setEvents] = useState<any[]>([]);
  const [filter, setFilter] = useState("");
  const [nlQuery, setNlQuery] = useState("");
  const [nlExplanation, setNlExplanation] = useState("");
  const [nlResults, setNlResults] = useState<any[] | null>(null);

  useEffect(() => {
    api("GET", `/api/v1/organisations/${orgId}/events`).then((r) => {
      if (r.status === 401) location.href = "/signin";
      else setEvents(r.data?.events ?? []);
    });
  }, [orgId]);

  async function runNlQuery(e: React.FormEvent) {
    e.preventDefault();
    if (!nlQuery.trim()) { setNlResults(null); setNlExplanation(""); return; }
    const r = await api<{ filters: { explanation: string }; events: any[] }>(
      "POST", `/api/v1/organisations/${orgId}/ai/translate-event-query`, { query: nlQuery.trim() },
    );
    if (r.ok && r.data) {
      setNlExplanation(r.data.filters.explanation);
      setNlResults(r.data.events);
    }
  }

  const source = nlResults ?? events;
  const filtered = source.filter((e) => !filter || e.event_type.includes(filter) || (e.actor_id ?? "").includes(filter));

  return (
    <AppShell orgId={orgId}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
        <h1>Event Explorer</h1>
        <Link href={`/app/${orgId}/copilot?prompt=${encodeURIComponent("What suspicious telemetry or authentication anomalies occurred recently?")}`} className="cite-pill" style={{ textDecoration: "none" }}>
          ✦ Analyse events with AI
        </Link>
      </div>

      <div className="card">
        <form onSubmit={runNlQuery} className="row" style={{ gap: 8, marginBottom: 10 }}>
          <input
            value={nlQuery}
            onChange={(e) => setNlQuery(e.target.value)}
            placeholder="Ask in plain English (e.g. 'Show failed logins and 403s on admin routes in the last 48 hours')"
          />
          <button type="submit">Run Typed Query</button>
          {nlResults && <button type="button" className="sec" onClick={() => { setNlResults(null); setNlExplanation(""); setNlQuery(""); }}>Clear</button>}
        </form>
        {nlExplanation && <p className="muted" style={{ fontSize: 12, margin: "0 0 8px" }}><code>{nlExplanation}</code></p>}
        <label htmlFor="efilt">Quick text filter by type or actor</label>
        <input id="efilt" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="e.g. authentication.failure or usr_" />
      </div>

      <div className="card">
        {filtered.length === 0 ? <p>No matching events.</p> : (
          <table>
            <thead><tr><th>Event ID</th><th>Type</th><th>Outcome</th><th>Actor</th><th>Resource</th><th>Time</th></tr></thead>
            <tbody>
              {filtered.map((e) => (
                <tr key={e.id}>
                  <td><code>{e.external_event_id ?? e.id.slice(0, 8)}</code></td>
                  <td><code>{e.event_type}</code></td>
                  <td><span className="badge">{e.outcome}</span></td>
                  <td>
                    {e.actor_id ? (
                      <Link href={`/app/${orgId}/actors/${encodeURIComponent(e.actor_id)}`}><code>{e.actor_id}</code></Link>
                    ) : "—"}
                  </td>
                  <td><code>{e.resource_id ?? "—"}</code></td>
                  <td style={{ fontSize: 12 }}>{new Date(e.received_at ?? e.occurred_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </AppShell>
  );
}
