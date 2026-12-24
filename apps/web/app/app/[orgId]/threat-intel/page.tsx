"use client";
import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { AppShell } from "../../../../components/AppShell";
import { ActionLink, StatusBadge } from "../../../../components/ui/Primitives";
import { api } from "../../../../lib/api";

interface ThreatEntry {
  id: string; source: string; external_id: string; title: string; severity: string;
  description: string | null; affected_product: string | null; reference_url: string | null;
  published_at: string | null; fetched_at: string;
}
interface MatchedVuln { id: string; advisory_id: string; title: string; severity: string; component_name: string | null; repository_name: string; status: string; }

export default function ThreatIntelPage() {
  const { orgId } = useParams<{ orgId: string }>();
  const [org, setOrg] = useState<{ name: string; role: string } | null>(null);
  const [entries, setEntries] = useState<ThreatEntry[]>([]);
  const [matched, setMatched] = useState<MatchedVuln[]>([]);
  const [sources, setSources] = useState<{ source: string; n: number; last_fetched: string | null }[]>([]);
  const [sourceFilter, setSourceFilter] = useState("");
  const [q, setQ] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);

  async function load() {
    const [o, t] = await Promise.all([
      api<{ name: string; role: string }>("GET", `/api/v1/organisations/${orgId}`),
      api<{ entries: ThreatEntry[]; matched_kev_vulnerabilities: MatchedVuln[]; sources: { source: string; n: number; last_fetched: string | null }[] }>(
        "GET",
        `/api/v1/organisations/${orgId}/threat-intel?${new URLSearchParams({
          ...(sourceFilter ? { source: sourceFilter } : {}),
          ...(q ? { q } : {}),
        }).toString()}`,
      ),
    ]);
    if (o.ok) setOrg(o.data);
    if (t.ok) {
      setEntries(t.data.entries);
      setMatched(t.data.matched_kev_vulnerabilities);
      setSources(t.data.sources);
    }
  }

  useEffect(() => { load(); }, [orgId, sourceFilter]);

  async function refreshKev() {
    setBusy(true); setMsg("");
    const r = await api<{ cached: boolean; fetched_kev: number; enriched_vulnerabilities: number }>(
      "POST", `/api/v1/organisations/${orgId}/threat-intel/refresh`, {},
    );
    setBusy(false);
    if (!r.ok) { setMsg((r.data as any)?.error?.message ?? "Refresh failed"); return; }
    setMsg(r.data.cached
      ? `Using cached CISA KEV catalog (refreshed within the last hour). Enriched ${r.data.enriched_vulnerabilities} workspace vulnerability finding(s).`
      : `Synced ${r.data.fetched_kev} latest CISA KEV advisories and enriched ${r.data.enriched_vulnerabilities} workspace vulnerability finding(s).`);
    load();
  }

  return (
    <AppShell orgId={orgId} orgName={org?.name} role={org?.role}>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
        <div>
          <h1 style={{ margin: 0 }}>Threat Intelligence</h1>
          <p className="muted" style={{ margin: "4px 0 0" }}>
            Public source-attributed advisories (CISA Known Exploited Vulnerabilities &amp; MITRE ATT&amp;CK) enriching workspace findings without automated account blocking.
          </p>
        </div>
        <button onClick={refreshKev} disabled={busy}>{busy ? "Syncing..." : "Sync CISA KEV & Enrich"}</button>
      </div>

      {msg && <div className="banner banner-info" role="status">{msg}</div>}

      <div className="grid3" style={{ marginBottom: 16 }}>
        {sources.map((s) => (
          <div key={s.source} className="card">
            <div className="muted">{s.source.toUpperCase()}</div>
            <div style={{ fontSize: 26, fontWeight: 700 }}>{s.n}</div>
            <div className="muted" style={{ fontSize: 11 }}>Updated {s.last_fetched ? new Date(s.last_fetched).toLocaleString() : "—"}</div>
          </div>
        ))}
        <div className="card">
          <div className="muted">Workspace KEV Matches</div>
          <div style={{ fontSize: 26, fontWeight: 700, color: matched.length > 0 ? "#f43f5e" : "#10b981" }}>{matched.length}</div>
          <div className="muted" style={{ fontSize: 11 }}>Cross-referenced against SBOM/Vulns</div>
        </div>
      </div>

      {matched.length > 0 && (
        <div className="card" style={{ marginBottom: 16, borderColor: "var(--crit-border)" }}>
          <h3>Workspace Vulnerabilities Matching CISA KEV</h3>
          <table className="table">
            <thead><tr><th>Advisory</th><th>Finding</th><th>Component</th><th>Repository</th><th>Status</th></tr></thead>
            <tbody>
              {matched.map((m) => (
                <tr key={m.id}>
                  <td><span className="badge" style={{ background: "#be123c", color: "#fff" }}>{m.advisory_id}</span></td>
                  <td><strong>{m.title}</strong></td>
                  <td>{m.component_name ?? "—"}</td>
                  <td>{m.repository_name}</td>
                  <td><span className="badge">{m.status}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="card">
        <div className="row" style={{ gap: 8, marginBottom: 12 }}>
          <input placeholder="Search CVE, MITRE T-code, or product..." value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === "Enter" && load()} />
          <select value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)} style={{ width: "auto" }}>
            <option value="">All Sources</option>
            <option value="cisa_kev">CISA KEV</option>
            <option value="mitre_attack">MITRE ATT&amp;CK</option>
          </select>
          <button className="sec" onClick={load}>Search</button>
        </div>
        <table className="table">
          <thead><tr><th>Source</th><th>ID</th><th>Title &amp; Description</th><th>Product</th></tr></thead>
          <tbody>
            {entries.map((e) => (
              <tr key={e.id}>
                <td><StatusBadge status={e.source} /></td>
                <td>{e.reference_url ? <ActionLink href={e.reference_url} external>{e.external_id}</ActionLink> : <code>{e.external_id}</code>}</td>
                <td><strong>{e.title}</strong>{e.description && <div className="sub" style={{ fontSize: 12 }}>{e.description}</div>}</td>
                <td>{e.affected_product ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </AppShell>
  );
}
