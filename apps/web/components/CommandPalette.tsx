"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { ArrowRight, Search } from "lucide-react";
import { api } from "../lib/api";

interface SearchHit { kind: string; id: string; title: string; subtitle: string; href: string; }

export function CommandPalette({ orgId, collapsed = false }: { orgId: string; collapsed?: boolean }) {
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [hits, setHits] = useState<SearchHit[]>([]);
  const base = `/app/${orgId}`;

  const quickLinks: SearchHit[] = [
    { kind: "page", id: "ai", title: "AI Security Analyst (Copilot)", subtitle: "Ask security questions across your workspace", href: `${base}/copilot` },
    { kind: "page", id: "ov", title: "Security Overview & Posture", subtitle: "KPIs, posture score, and remediation priorities", href: base },
    { kind: "page", id: "ep", title: "Endpoints & Devices", subtitle: "Enrolled hosts, listening ports, FIM, OS config & safe responses", href: `${base}/endpoints` },
    { kind: "page", id: "doc", title: "Sentinel Security Doctor", subtitle: "Deterministic scored checks & guided remediation", href: `${base}/doctor` },
    { kind: "page", id: "ev", title: "Event Explorer", subtitle: "Inspect and query security telemetry", href: `${base}/events` },
    { kind: "page", id: "ru", title: "Rules & Analytics", subtitle: "22 OWASP/MITRE rules, custom rules & suppressions", href: `${base}/rules` },
    { kind: "page", id: "vu", title: "Vulnerabilities", subtitle: "CVEs, CISA KEVs, SLAs & package upgrades", href: `${base}/vulnerabilities` },
    { kind: "page", id: "ws", title: "Web Security & Assets", subtitle: "Domain audits, asset inventory & endpoint discovery", href: `${base}/web-security` },
    { kind: "page", id: "dl", title: "Data Protection (DLP)", subtitle: "Metadata-only file & sharing policies", href: `${base}/dlp` },
    { kind: "page", id: "ti", title: "Threat Intelligence", subtitle: "CISA KEV & MITRE ATT&CK catalog", href: `${base}/threat-intel` },
    { kind: "page", id: "cl", title: "Cloud Security (CSPM)", subtitle: "Read-only AWS & Azure configuration posture", href: `${base}/cloud` },
    { kind: "page", id: "cn", title: "Container Security", subtitle: "Image risks, privileged flags & Trivy ingestion", href: `${base}/containers` },
    { kind: "page", id: "df", title: "Defensive Telemetry", subtitle: "Optional osquery, YARA, ClamAV & Suricata feeds", href: `${base}/defensive` },
    { kind: "page", id: "rs", title: "Response Centre", subtitle: "SOAR approvals, Slack/Discord/Teams webhooks", href: `${base}/responses` },
    { kind: "page", id: "cp", title: "Compliance Readiness", subtitle: "OWASP / NIST self-assessment & weekly digest", href: `${base}/compliance` },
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
        className="cmd-trigger"
        onClick={() => setOpen(true)}
        aria-label="Open Command Palette"
        title={collapsed ? "Search workspace (⌘K)" : undefined}
        style={{ justifyContent: collapsed ? "center" : "space-between" }}
      >
        <span style={{ display: "inline-flex", alignItems: "center", gap: 7, minWidth: 0 }}>
          <Search size={13} aria-hidden="true" />
          <span className="cmd-text">Search workspace…</span>
        </span>
        <kbd className="cmd-kbd cmd-text">⌘K</kbd>
      </button>
    );
  }

  const list = q.trim().length >= 2
    ? [...hits, ...quickLinks.filter((x) => x.title.toLowerCase().includes(q.toLowerCase()))]
    : quickLinks;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Command Palette"
      className="modal-backdrop"
      style={{ alignItems: "flex-start", paddingTop: "12vh" }}
      onClick={() => setOpen(false)}
    >
      <div
        className="modal-dialog"
        style={{ width: "min(600px, 100%)", padding: 14 }}
        onClick={(e) => e.stopPropagation()}
      >
        <div style={{ position: "relative", marginBottom: 10 }}>
          <Search
            size={15}
            aria-hidden="true"
            style={{ position: "absolute", left: 11, top: "50%", transform: "translateY(-50%)", color: "var(--mut)" }}
          />
          <input
            autoFocus
            placeholder="Search incidents, CVEs, actors (usr_*), domains, rules, or pages…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            style={{ paddingLeft: 34 }}
          />
        </div>
        {list.length === 0 ? (
          <p className="sub" style={{ padding: "12px 6px", textAlign: "center" }}>No matching workspace records.</p>
        ) : (
          <div className="col" style={{ gap: 3 }}>
            {list.slice(0, 14).map((item) => (
              <button
                key={`${item.kind}-${item.id}`}
                type="button"
                className="ghost"
                style={{
                  width: "100%",
                  justifyContent: "space-between",
                  textAlign: "left",
                  padding: "8px 10px",
                  minHeight: 44,
                  height: "auto",
                  whiteSpace: "normal",
                }}
                onClick={() => { setOpen(false); setQ(""); router.push(item.href); }}
              >
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontSize: 13, fontWeight: 600, color: "var(--fg)" }}>{item.title}</div>
                  <div className="sub" style={{ fontSize: 11.5 }}>{item.subtitle}</div>
                </div>
                <span style={{ display: "inline-flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                  <span className="badge badge-neutral">{item.kind}</span>
                  <ArrowRight size={13} aria-hidden="true" style={{ color: "var(--mut)" }} />
                </span>
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
