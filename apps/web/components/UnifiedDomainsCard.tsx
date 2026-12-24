"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import { Box, Bug, Cloud, Globe, Laptop, Radar, ShieldAlert } from "lucide-react";
import { api } from "../lib/api";

interface UnifiedDomains {
  endpoints: { devices: number; open_findings: number; high_critical: number; doctor_score: number | null; doctor_coverage_pct: number | null };
  applications: { open_incidents: number; high_critical: number };
  websites: { registered_assets: number; open_findings: number };
  repositories: { open_vulnerabilities: number; kev_matches: number };
  containers: { scans: number; open_findings: number };
  cloud: { accounts: number; open_findings: number };
  defensive_telemetry: { active_sources: number; active_correlations: number };
}

export function UnifiedDomainsCard({ orgId }: { orgId: string }) {
  const [data, setData] = useState<{ domains: UnifiedDomains; total_open_risk_items: number } | null>(null);

  useEffect(() => {
    let active = true;
    void api("GET", `/api/v1/organisations/${orgId}/unified-overview`).then((r) => {
      if (active && r.ok && r.data?.domains) setData(r.data);
    });
    return () => { active = false; };
  }, [orgId]);

  if (!data) return null;
  const d = data.domains;
  const tiles = [
    { href: `/app/${orgId}/endpoints`, icon: <Laptop size={15} />, label: "Endpoints", value: d.endpoints.open_findings, sub: `${d.endpoints.devices} host(s) · Doctor ${d.endpoints.doctor_score !== null ? `${d.endpoints.doctor_score}/100` : "—"}` },
    { href: `/app/${orgId}/events`, icon: <ShieldAlert size={15} />, label: "Applications", value: d.applications.open_incidents, sub: `${d.applications.high_critical} high/crit incident(s)` },
    { href: `/app/${orgId}/web-security`, icon: <Globe size={15} />, label: "Web Security", value: d.websites.open_findings, sub: `${d.websites.registered_assets} registered domain(s)` },
    { href: `/app/${orgId}/vulnerabilities`, icon: <Bug size={15} />, label: "Repositories", value: d.repositories.open_vulnerabilities, sub: `${d.repositories.kev_matches} CISA KEV match(es)` },
    { href: `/app/${orgId}/containers`, icon: <Box size={15} />, label: "Containers", value: d.containers.open_findings, sub: `${d.containers.scans} image scan(s)` },
    { href: `/app/${orgId}/cloud`, icon: <Cloud size={15} />, label: "Cloud (CSPM)", value: d.cloud.open_findings, sub: `${d.cloud.accounts} authorized account(s)` },
    { href: `/app/${orgId}/defensive`, icon: <Radar size={15} />, label: "Defensive Feeds", value: d.defensive_telemetry.active_correlations, sub: `${d.defensive_telemetry.active_sources} active source(s)` },
  ];

  return (
    <section className="card" style={{ marginTop: 16 }}>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 10, flexWrap: "wrap", gap: 6 }}>
        <h2 style={{ margin: 0, fontSize: 16 }}>Unified 6-Domain Security Posture</h2>
        <span className="pill">{data.total_open_risk_items} open risk item(s)</span>
      </div>
      <div style={{ display: "grid", gap: 10, gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))" }}>
        {tiles.map((t) => (
          <Link key={t.label} href={t.href} style={{ textDecoration: "none", color: "inherit", border: "1px solid var(--bd)", borderRadius: 9, padding: 11, background: "var(--bg2)", display: "flex", flexDirection: "column", gap: 4 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, color: "var(--mut)" }}>{t.icon}<span>{t.label}</span></div>
            <div style={{ fontSize: 20, fontWeight: 700 }}>{t.value}</div>
            <div style={{ fontSize: 11.5, color: "var(--mut)" }}>{t.sub}</div>
          </Link>
        ))}
      </div>
    </section>
  );
}
