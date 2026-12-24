"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import {
  Activity,
  ArrowLeft,
  BookOpen,
  Box,
  Bug,
  ClipboardCheck,
  Cloud,
  FileBarChart2,
  FileLock2,
  Gavel,
  Globe,
  Laptop,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Plug,
  Radar,
  ServerCog,
  Shield,
  ShieldCheck,
  ShieldAlert,
  Sparkles,
  Stethoscope,
  Sun,
  Monitor,
  UserCheck,
  X,
} from "lucide-react";
import { api } from "../lib/api";
import { CommandPalette } from "./CommandPalette";

export function ThemeToggle({ compact = false }: { compact?: boolean }) {
  const [theme, setTheme] = useState("system");
  useEffect(() => {
    setTheme(localStorage.getItem("sentinel_theme") ?? "system");
  }, []);
  function apply(next: string) {
    setTheme(next);
    localStorage.setItem("sentinel_theme", next);
    if (next === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", next);
  }
  const Icon = theme === "dark" ? Moon : theme === "light" ? Sun : Monitor;
  return (
    <div style={{ display: "inline-flex", alignItems: "center", gap: 6, width: compact ? "auto" : "100%" }}>
      <Icon size={14} style={{ color: "var(--mut)", flexShrink: 0 }} aria-hidden="true" />
      <select
        aria-label="Theme"
        value={theme}
        onChange={(e) => apply(e.target.value)}
        style={{
          minHeight: 32,
          padding: "4px 8px",
          fontSize: 12.5,
          background: "var(--card)",
          width: compact ? "auto" : "100%",
        }}
      >
        <option value="system">System</option>
        <option value="dark">Dark</option>
        <option value="light">Light</option>
      </select>
    </div>
  );
}

interface NavItem {
  href: string;
  label: string;
  icon: React.ReactNode;
  exact?: boolean;
  highlight?: boolean;
}

const orgMetaCache = new Map<string, { name: string; role?: string }>();

function getInitials(name?: string): string {
  if (!name) return "WS";
  const words = name.trim().split(/\s+/).filter(Boolean);
  if (words.length >= 2) return `${words[0]![0] ?? ""}${words[1]![0] ?? ""}`.toUpperCase();
  return name.slice(0, 2).toUpperCase();
}

export function AppShell({
  orgId,
  orgName,
  role,
  children,
}: {
  orgId: string;
  orgName?: string;
  role?: string;
  children: React.ReactNode;
}) {
  const pathname = usePathname() || "";
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [hydratedMeta, setHydratedMeta] = useState<{ name: string; role?: string } | undefined>(() =>
    orgMetaCache.get(orgId),
  );

  useEffect(() => {
    if (orgName) {
      const next = { name: orgName, role: role ?? orgMetaCache.get(orgId)?.role };
      orgMetaCache.set(orgId, next);
      setHydratedMeta(next);
      return;
    }
    const cached = orgMetaCache.get(orgId);
    if (cached) {
      setHydratedMeta(cached);
      return;
    }
    let active = true;
    void api("GET", `/api/v1/organisations/${orgId}`).then((res) => {
      if (!active || !res.ok || !res.data?.name) return;
      const next = { name: String(res.data.name), role: res.data.role ? String(res.data.role) : undefined };
      orgMetaCache.set(orgId, next);
      setHydratedMeta(next);
    });
    return () => {
      active = false;
    };
  }, [orgId, orgName, role]);

  const resolvedOrgName = orgName ?? hydratedMeta?.name;
  const resolvedRole = role ?? hydratedMeta?.role;

  useEffect(() => {
    setMobileOpen(false);
  }, [pathname]);

  useEffect(() => {
    if (!mobileOpen) return;
    const prev = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMobileOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => {
      document.body.style.overflow = prev;
      window.removeEventListener("keydown", onKey);
    };
  }, [mobileOpen]);

  const base = `/app/${orgId}`;
  async function signOut() {
    await api("POST", "/api/auth/sign-out", {});
    location.href = "/signin";
  }

  const groups: Array<{ label: string; items: NavItem[] }> = [
    {
      label: "Intelligence",
      items: [
        { href: `${base}/copilot`, label: "AI Security Analyst", icon: <Sparkles size={15} />, highlight: true },
        { href: base, label: "Security Overview", icon: <LayoutDashboard size={15} />, exact: true },
      ],
    },
    {
      label: "Monitoring & Detection",
      items: [
        { href: `${base}/endpoints`, label: "Endpoints & Devices", icon: <Laptop size={15} /> },
        { href: `${base}/doctor`, label: "Security Doctor", icon: <Stethoscope size={15} /> },
        { href: `${base}/integrations`, label: "Integrations", icon: <Plug size={15} /> },
        { href: `${base}/events`, label: "Event Explorer", icon: <Activity size={15} /> },
        { href: `${base}/rules`, label: "Rules & Analytics", icon: <Radar size={15} /> },
      ],
    },
    {
      label: "Exposure & Protection",
      items: [
        { href: `${base}/vulnerabilities`, label: "Vulnerabilities", icon: <Bug size={15} /> },
        { href: `${base}/web-security`, label: "Web Security & Assets", icon: <Globe size={15} /> },
        { href: `${base}/dlp`, label: "Data Protection (DLP)", icon: <FileLock2 size={15} /> },
        { href: `${base}/threat-intel`, label: "Threat Intelligence", icon: <ShieldAlert size={15} /> },
        { href: `${base}/cloud`, label: "Cloud Security", icon: <Cloud size={15} /> },
        { href: `${base}/containers`, label: "Container Security", icon: <Box size={15} /> },
        { href: `${base}/defensive`, label: "Defensive Telemetry", icon: <ShieldCheck size={15} /> },
      ],
    },
    {
      label: "Response & Governance",
      items: [
        { href: `${base}/knowledge`, label: "Knowledge Base", icon: <BookOpen size={15} /> },
        { href: `${base}/responses`, label: "Response Centre", icon: <Gavel size={15} /> },
        { href: `${base}/compliance`, label: "Compliance Readiness", icon: <ClipboardCheck size={15} /> },
        { href: `${base}/reports`, label: "Reports & Retention", icon: <FileBarChart2 size={15} /> },
      ],
    },
    {
      label: "Account & Ops",
      items: [
        { href: "/account/security", label: "Account Security", icon: <UserCheck size={15} /> },
        { href: "/platform", label: "Platform Ops", icon: <ServerCog size={15} /> },
      ],
    },
  ];

  const isActive = (n: NavItem) => {
    if (n.exact) return pathname === n.href;
    return pathname === n.href || pathname.startsWith(`${n.href}/`);
  };

  return (
    <div className="shell">
      <div className="mobile-topbar">
        <Link href={base} className="mobile-topbar-brand">
          <span className="brand-icon" aria-hidden="true">
            <Shield size={15} />
          </span>
          <span>{resolvedOrgName ?? "Sentinel AI"}</span>
        </Link>
        <button
          type="button"
          className="sec btn-icon"
          onClick={() => setMobileOpen((v) => !v)}
          aria-label={mobileOpen ? "Close navigation menu" : "Open navigation menu"}
          aria-expanded={mobileOpen}
        >
          {mobileOpen ? <X size={17} /> : <Menu size={17} />}
        </button>
      </div>

      <div
        className={`sidebar-backdrop${mobileOpen ? " open" : ""}`}
        onClick={() => setMobileOpen(false)}
        aria-hidden="true"
      />

      <aside
        className={`sidebar${collapsed ? " collapsed" : ""}${mobileOpen ? " mobile-open" : ""}`}
        aria-label="Workspace navigation"
      >
        <div className="sidebar-brand-row">
          <Link href={base} className="brand-mark">
            <span className="brand-icon" aria-hidden="true">
              <Shield size={15} />
            </span>
            <span className="brand-text">Sentinel AI</span>
          </Link>
          <button
            type="button"
            className="ghost btn-icon desktop-collapse-btn"
            onClick={() => setCollapsed((v) => !v)}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {collapsed ? <PanelLeftOpen size={15} /> : <PanelLeftClose size={15} />}
          </button>
          {mobileOpen && (
            <button
              type="button"
              className="ghost btn-icon"
              onClick={() => setMobileOpen(false)}
              aria-label="Close sidebar"
            >
              <X size={16} />
            </button>
          )}
        </div>

        <Link href="/app" className="ws-switcher" title="Switch workspace">
          <span className="ws-avatar" aria-hidden="true">{getInitials(resolvedOrgName)}</span>
          <div className="ws-meta">
            <div className="ws-name">{resolvedOrgName ?? "Workspace"}</div>
            {resolvedRole && <div className="ws-role">{resolvedRole.replace(/_/g, " ")}</div>}
          </div>
        </Link>

        <CommandPalette orgId={orgId} collapsed={collapsed} />

        <nav className="sidebar-nav">
          {groups.map((g) => (
            <div key={g.label} className="nav-group">
              <div className="nav-group-label">{g.label}</div>
              {g.items.map((n) => {
                const active = isActive(n);
                return (
                  <Link
                    key={n.href}
                    href={n.href}
                    className={`navlink${n.highlight ? " navlink-ai" : ""}${active ? " active" : ""}`}
                    aria-current={active ? "page" : undefined}
                    title={collapsed ? n.label : undefined}
                  >
                    {n.icon}
                    <span className="nav-label">{n.label}</span>
                  </Link>
                );
              })}
            </div>
          ))}
          <div className="nav-group">
            <Link href="/app" className="navlink" title={collapsed ? "All Workspaces" : undefined}>
              <ArrowLeft size={15} />
              <span className="nav-label">All Workspaces</span>
            </Link>
          </div>
        </nav>

        <div className="sidefoot">
          {!collapsed && <ThemeToggle />}
          <button
            type="button"
            className="sec"
            style={{ width: "100%", justifyContent: collapsed ? "center" : "flex-start" }}
            onClick={signOut}
            title={collapsed ? "Sign out" : undefined}
          >
            <LogOut size={14} aria-hidden="true" />
            <span className="sidefoot-label">Sign out</span>
          </button>
        </div>
      </aside>

      <main className="content" style={{ margin: 0 }}>{children}</main>
    </div>
  );
}
