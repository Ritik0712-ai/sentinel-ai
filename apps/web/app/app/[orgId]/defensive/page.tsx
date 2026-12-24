"use client";
import { useCallback, useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { Radar } from "lucide-react";
import { AppShell } from "../../../../components/AppShell";
import { api } from "../../../../lib/api";
import { EmptyState, LoadingSkeleton, PageHeader, SeverityBadge, StatusBadge, StatusBanner } from "../../../../components/ui/Primitives";

interface HealthRow { source: string; status: string; signature_freshness: string; events_ingested: number; last_ingested_at: string; }
interface CorrRow { id: string; host_label: string; title: string; sources: string[]; mitre_refs: string[]; severity: string; confidence: string; suppressed: boolean; event_count: number; }

export default function DefensiveTelemetryPage() {
  const { orgId } = useParams<{ orgId: string }>();
  const [health, setHealth] = useState<HealthRow[]>([]);
  const [correlations, setCorrelations] = useState<CorrRow[]>([]);
  const [source, setSource] = useState("suricata");
  const [hostLabel, setHostLabel] = useState("dev-host.local");
  const [eventTitle, setEventTitle] = useState("");
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState<{ tone: "success" | "error"; text: string } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    const r = await api("GET", `/api/v1/organisations/${orgId}/defensive/overview`);
    if (r.ok && r.data) {
      setHealth(r.data.scanner_health ?? []);
      setCorrelations(r.data.correlations ?? []);
    }
    setLoading(false);
  }, [orgId]);

  useEffect(() => { void load(); }, [load]);

  async function ingestOne(e: React.FormEvent) {
    e.preventDefault();
    const r = await api("POST", `/api/v1/organisations/${orgId}/defensive/ingest`, {
      source,
      signature_updated_at: new Date().toISOString(),
      events: [{ host_label: hostLabel, event_code: `${source.toUpperCase()}-001`, title: eventTitle, severity: "medium", confidence: "medium" }],
    });
    if (!r.ok) { setMsg({ tone: "error", text: (r.data as { error?: { message?: string } })?.error?.message ?? "Ingest failed." }); return; }
    setEventTitle("");
    setMsg({ tone: "success", text: `Ingested normalized ${source} metadata (freshness: ${r.data.signature_freshness}).` });
    await load();
  }

  async function correlate() {
    const r = await api("POST", `/api/v1/organisations/${orgId}/defensive/correlate`, {});
    if (!r.ok) { setMsg({ tone: "error", text: (r.data as { error?: { message?: string } })?.error?.message ?? "Correlation failed." }); return; }
    setMsg({ tone: "success", text: `Created ${r.data.created_count} cross-source correlation(s).` });
    await load();
  }

  async function toggleSuppress(id: string, suppressed: boolean) {
    const r = await api("PATCH", `/api/v1/organisations/${orgId}/defensive/correlations/${id}/suppress`, { suppressed, suppression_reason: suppressed ? "Reviewed false positive" : "" });
    if (r.ok) await load();
  }

  return (
    <AppShell orgId={orgId}>
      <PageHeader
        breadcrumbs={[{ label: "Overview", href: `/app/${orgId}` }, { label: "Defensive Telemetry" }]}
        title="Advanced Defensive Telemetry & Correlation"
        subtitle="Optional normalized ingestion for osquery, native auth, Sysmon, YARA, ClamAV, and Suricata metadata. Zero raw packet payloads or file uploads."
        actions={<button type="button" onClick={correlate}>Run Cross-Source Correlation</button>}
      />
      {msg && <StatusBanner tone={msg.tone}>{msg.text}</StatusBanner>}

      <form onSubmit={ingestOne} className="card row" style={{ gap: 8, flexWrap: "wrap", marginBottom: 16 }}>
        <select aria-label="Defensive source" value={source} onChange={(e) => setSource(e.target.value)} style={{ width: "auto" }}>
          <option value="osquery">osquery</option>
          <option value="native_auth">native_auth</option>
          <option value="sysmon">sysmon</option>
          <option value="yara">yara</option>
          <option value="clamav">clamav</option>
          <option value="suricata">suricata</option>
        </select>
        <input placeholder="Host label" value={hostLabel} onChange={(e) => setHostLabel(e.target.value)} style={{ maxWidth: 200 }} required />
        <input placeholder="Normalized alert metadata title..." value={eventTitle} onChange={(e) => setEventTitle(e.target.value)} style={{ flex: 1, minWidth: 220 }} required />
        <button type="submit">Ingest Metadata</button>
      </form>

      {loading ? <LoadingSkeleton variant="table" /> : (
        <div className="col" style={{ gap: 16 }}>
          {health.length > 0 && (
            <section className="card table-wrap">
              <h3 style={{ marginTop: 0 }}>Scanner Health &amp; Signature Freshness</h3>
              <table className="table">
                <thead><tr><th>Source</th><th>Status</th><th>Signatures</th><th>Events</th><th>Last Ingest</th></tr></thead>
                <tbody>
                  {health.map((h) => (
                    <tr key={h.source}>
                      <td><strong>{h.source}</strong></td>
                      <td><StatusBadge status={h.status} /></td>
                      <td><StatusBadge status={h.signature_freshness} /></td>
                      <td>{h.events_ingested}</td>
                      <td className="muted">{new Date(h.last_ingested_at).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}
          {correlations.length === 0 ? (
            <EmptyState icon={<Radar size={26} />} title="No cross-source correlations yet" description="Ingest events from two or more defensive sources on the same host and run correlation to generate MITRE-mapped timelines." />
          ) : (
            <section className="card table-wrap">
              <h3 style={{ marginTop: 0 }}>Cross-Source Attack Timelines ({correlations.length})</h3>
              <table className="table">
                <thead><tr><th>Severity</th><th>Correlation</th><th>Sources / MITRE</th><th>Confidence</th><th>Action</th></tr></thead>
                <tbody>
                  {correlations.map((c) => (
                    <tr key={c.id}>
                      <td><SeverityBadge severity={c.severity} /></td>
                      <td><strong>{c.title}</strong><div className="muted" style={{ fontSize: 12 }}>{c.event_count} events {c.suppressed ? "· suppressed" : ""}</div></td>
                      <td>{(c.sources ?? []).join(", ")} · {(c.mitre_refs ?? []).join(", ")}</td>
                      <td>{c.confidence}</td>
                      <td><button type="button" className="sec" onClick={() => toggleSuppress(c.id, !c.suppressed)}>{c.suppressed ? "Restore" : "Suppress FP"}</button></td>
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
