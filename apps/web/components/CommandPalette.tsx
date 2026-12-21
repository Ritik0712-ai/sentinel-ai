"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { api } from "../lib/api";

interface SearchHit { kind: string; id: string; title: string; subtitle: string; href: string; }

export function CommandPalette({ orgId }: { orgId: string }) {
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [hits, setHits] = useState<SearchHit[]>([]);
  const base = `/app/${orgId}`;

  const quickLinks: SearchHit[] = [
    { kind: "page", id: "ai", title: "AI Security Analyst (Copilot)", subtitle: "Ask security questions across your workspace", href: `${base}/copilot` },
    { kind: "page", id: "ov", title: "Security Overview & Posture", subtitle: "KPIs, posture score, and remediation priorities", href: base },
    { kind: "page", id: "ep", title: "Endpoints & Devices (Local-First EDR)", subtitle: "Enrolled hosts, listening ports, FIM, OS config & safe responses", href: `${base}/endpoints` },
    { kind: "page", id: "ev", title: "Event Explorer (NL Search)", subtitle: "Inspect and query security telemetry", href: `${base}/events` },
    { kind: "page", id: "ru", title: "Detection Rules, Rule Studio & UEBA", subtitle: "22 OWASP/MITRE rules, custom rules & suppressions", href: `${base}/rules` },
    { kind: "page", id: "vu", title: "Vulnerabilities, SBOM & CI Scanner", subtitle: "CVEs, CISA KEVs, SLAs & package upgrades", href: `${base}/vulnerabilities` },
    { kind: "page", id: "ws", title: "Web Security, Assets & Shadow APIs", subtitle: "Domain audits, asset inventory & endpoint discovery", href: `${base}/web-security` },
    { kind: "page", id: "dl", title: "Data Protection (DLP)", subtitle: "Metadata-only file & sharing policies", href: `${base}/dlp` },
    { kind: "page", id: "ti", title: "Threat Intelligence", subtitle: "CISA KEV & MITRE ATT&CK catalog", href: `${base}/threat-intel` },
    { kind: "page", id: "rs", title: "Response Centre & Alert Webhooks", subtitle: "SOAR approvals, Slack/Discord/Teams webhooks", href: `${base}/responses` },
    { kind: "page", id: "cp", title: "Compliance Readiness (OWASP / NIST)", subtitle: "Self-assessment mapping & weekly digest", href: `${base}/compliance` },
  ];

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((v) => !v);
      } else if (e.key === "Escape") {
        setOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (!open || q.trim().length < 2) { setHits([]); return; }
    const t = setTimeout(async () => {
      const r = await api<{ results: SearchHit[] }>("GET", `/api/v1/organisations/${orgId}/search?q=${encodeURIComponent(q.trim())}`);
      if (r.ok && r.data?.results) setHits(r.data.results);
    }, 180);
    return () => clearTimeout(t);
  }, [open, q, orgId]);

  if (!open) {
    return (
      <button
        type="button"
        className="sec"
        onClick={() => setOpen(true)}
        style={{ width: "100%", fontSize: 12, marginBottom: 8, textAlign: "left", display: "flex", justifyContent: "space-between" }}
        aria-label="Open Command Palette"
      >
        <span>Search workspace…</span>
        <kbd style={{ opacity: 0.7 }}>⌘K</kbd>
      </button>
    );
  }

  const list = q.trim().length >= 2
    ? [...hits, ...quickLinks.filter((x) => x.title.toLowerCase().includes(q.toLowerCase()))]
    : quickLinks;

  return (
    <div
      role="dialog"
      aria-label="Command Palette"
      onClick={() => setOpen(false)}
      style={{
        position: "fixed", inset: 0, zIndex: 9999, background: "rgba(2, 6, 23, 0.72)",
        display: "flex", alignItems: "flex-start", justifyContent: "center", paddingTop: "12vh",
      }}
    >
      <div
        className="card"
        onClick={(e) => e.stopPropagation()}
        style={{ width: "min(620px, 92vw)", maxHeight: "70vh", overflowY: "auto", padding: 16 }}
      >
        <input
          autoFocus
          placeholder="Search incidents, CVEs, actors (usr_*), domains, rules, or pages…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          style={{ marginBottom: 10 }}
        />
        {list.length === 0 ? (
          <p className="muted" style={{ fontSize: 13 }}>No matching workspace records.</p>
        ) : (
          <div className="col" style={{ gap: 4 }}>
            {list.slice(0, 14).map((item) => (
              <button
                key={`${item.kind}-${item.id}`}
                type="button"
                className="sec"
                style={{ textAlign: "left", display: "flex", justifyContent: "space-between", alignItems: "center", padding: "8px 10px" }}
                onClick={() => { setOpen(false); setQ(""); router.push(item.href); }}
              >
                <div>
                  <strong style={{ fontSize: 13 }}>{item.title}</strong>
                  <div className="muted" style={{ fontSize: 11 }}>{item.subtitle}</div>
                </div>
                <span className="badge">{item.kind}</span>
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
