"use client";
import { useEffect, useState, use } from "react";
import Link from "next/link";
import { Activity, Sparkles } from "lucide-react";
import { api } from "../../../../lib/api";
import { AppShell } from "../../../../components/AppShell";
import {
  ActionLink,
  EmptyState,
  PageHeader,
  StatusBadge,
} from "../../../../components/ui/Primitives";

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
      <PageHeader
        breadcrumbs={[{ label: "Overview", href: `/app/${orgId}` }, { label: "Event Explorer" }]}
        title="Event Explorer"
        subtitle="Inspect ingested application security telemetry using natural-language typed filters or instant text filtering."
        actions={
          <Link
            href={`/app/${orgId}/copilot?prompt=${encodeURIComponent("What suspicious telemetry or authentication anomalies occurred recently?")}`}
            className="btn btn-sec"
          >
            <Sparkles size={14} aria-hidden="true" />
            <span>Analyse events with AI</span>
          </Link>
        }
      />

      <div className="card">
        <form onSubmit={runNlQuery} className="row" style={{ marginBottom: 12 }}>
          <div style={{ flex: "1 1 320px" }}>
            <label htmlFor="nlquery">Natural-language query (read-only typed filter)</label>
            <input
              id="nlquery"
              value={nlQuery}
              onChange={(e) => setNlQuery(e.target.value)}
              placeholder="e.g. 'Show failed logins and 403s on admin routes in the last 48 hours'"
            />
          </div>
          <div className="btn-group">
            <button type="submit">Run Typed Query</button>
            {nlResults && (
              <button
                type="button"
                className="sec"
                onClick={() => { setNlResults(null); setNlExplanation(""); setNlQuery(""); }}
              >
                Clear
              </button>
            )}
          </div>
        </form>
        {nlExplanation && <p className="sub" style={{ marginBottom: 10 }}><code>{nlExplanation}</code></p>}
        <div className="field" style={{ marginBottom: 0 }}>
          <label htmlFor="efilt">Quick text filter by type or actor</label>
          <input id="efilt" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="e.g. authentication.failure or usr_" />
        </div>
      </div>

      <div className="card">
        {filtered.length === 0 ? (
          <EmptyState icon={<Activity size={18} />} title="No matching events" description="Try broadening your filter or ingest telemetry from an integration." />
        ) : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Event ID</th><th>Type</th><th>Outcome</th><th>Actor</th><th>Resource</th><th>Time</th></tr></thead>
              <tbody>
                {filtered.map((e) => (
                  <tr key={e.id}>
                    <td><code>{e.external_event_id ?? e.id.slice(0, 8)}</code></td>
                    <td><code>{e.event_type}</code></td>
                    <td><StatusBadge status={e.outcome} /></td>
                    <td>
                      {e.actor_id ? (
                        <ActionLink href={`/app/${orgId}/actors/${encodeURIComponent(e.actor_id)}`}>
                          <code>{e.actor_id}</code>
                        </ActionLink>
                      ) : "—"}
                    </td>
                    <td><code>{e.resource_id ?? "—"}</code></td>
                    <td className="sub" style={{ fontSize: 12 }}>{new Date(e.received_at ?? e.occurred_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </AppShell>
  );
}
