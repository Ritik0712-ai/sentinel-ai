"use client";
import Link from "next/link";
import { useEffect, useState } from "react";
import { api } from "../lib/api";
import { CommandPalette } from "./CommandPalette";

export function ThemeToggle() {
  const [theme, setTheme] = useState("system");
  useEffect(() => { setTheme(localStorage.getItem("sentinel_theme") ?? "system"); }, []);
  function apply(next: string) {
    setTheme(next);
    localStorage.setItem("sentinel_theme", next);
    if (next === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", next);
  }
  return (
    <select aria-label="Theme" value={theme} onChange={(e) => apply(e.target.value)} style={{ width: "auto", minHeight: 34, padding: "4px 8px" }}>
      <option value="system">Theme: System</option>
      <option value="dark">Theme: Dark</option>
      <option value="light">Theme: Light</option>
    </select>
  );
}

export function AppShell({ orgId, orgName, role, children }: { orgId: string; orgName?: string; role?: string; children: React.ReactNode }) {
  const base = `/app/${orgId}`;
  async function signOut() { await api("POST", "/api/auth/sign-out", {}); location.href = "/signin"; }
  const nav = [
    { href: `${base}/copilot`, label: "✦ AI Security Analyst", highlight: true },
    { href: base, label: "Security Overview" },
    { href: `${base}/endpoints`, label: "Endpoints & Devices" },
    { href: `${base}/integrations`, label: "Integrations" },
    { href: `${base}/events`, label: "Event Explorer" },
    { href: `${base}/rules`, label: "Rules & Analytics" },
    { href: `${base}/vulnerabilities`, label: "Vulnerabilities" },
    { href: `${base}/web-security`, label: "Web Security & Assets" },
    { href: `${base}/dlp`, label: "Data Protection (DLP)" },
    { href: `${base}/threat-intel`, label: "Threat Intelligence" },
    { href: `${base}/knowledge`, label: "Knowledge Base" },
    { href: `${base}/responses`, label: "Response Centre" },
    { href: `${base}/compliance`, label: "Compliance Readiness" },
    { href: `${base}/reports`, label: "Reports & Retention" },
    { href: "/account/security", label: "Account Security" },
    { href: "/platform", label: "Platform Ops" },
  ];
  return (
    <div className="shell">
      <aside className="sidebar" aria-label="Workspace navigation">
        <div className="brand">Sentinel AI</div>
        <div className="sub">{orgName ?? "Workspace"} {role && <span className="badge">{role}</span>}</div>
        <CommandPalette orgId={orgId} />
        <nav>
          {nav.map((n) => <Link key={n.href} href={n.href} className={`navlink${n.highlight ? " navlink-ai" : ""}`}>{n.label}</Link>)}
          <Link href="/app" className="navlink">← All Workspaces</Link>
        </nav>
        <div className="sidefoot">
          <ThemeToggle />
          <button className="sec" style={{ width: "100%" }} onClick={signOut}>Sign out</button>
        </div>
      </aside>
      <div className="content">{children}</div>
    </div>
  );
}
