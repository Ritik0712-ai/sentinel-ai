"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import {
  ArrowRight,
  Building2,
  LogOut,
  Plus,
  Shield,
  ShieldCheck,
} from "lucide-react";
import { api, errMsg } from "../../lib/api";
import { ThemeToggle } from "../../components/AppShell";
import {
  EmptyState,
  LoadingSkeleton,
  StatusBadge,
  StatusBanner,
} from "../../components/ui/Primitives";

type Org = { id: string; name: string; slug: string; role: string };

function getInitials(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean);
  if (words.length >= 2) return `${words[0]![0] ?? ""}${words[1]![0] ?? ""}`.toUpperCase();
  return name.slice(0, 2).toUpperCase();
}

export default function Dashboard() {
  const [orgs, setOrgs] = useState<Org[] | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  async function load() {
    const r = await api("GET", "/api/v1/organisations");
    if (r.status === 401) {
      location.href = "/signin";
      return;
    }
    setOrgs(r.data?.organisations ?? []);
  }
  useEffect(() => {
    void load();
  }, []);

  async function create(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setErr("");
    setBusy(true);
    const f = new FormData(e.currentTarget);
    const r = await api("POST", "/api/v1/organisations", {
      name: f.get("name"),
      slug: f.get("slug"),
    });
    setBusy(false);
    if (r.ok) location.href = `/app/${r.data.id}`;
    else setErr(errMsg(r));
  }

  async function signOut() {
    await api("POST", "/api/auth/sign-out", {});
    location.href = "/signin";
  }

  return (
    <div style={{ minHeight: "100vh", display: "flex", flexDirection: "column" }}>
      <header className="standalone-topbar">
        <Link href="/app" className="brand-mark">
          <span className="brand-icon" aria-hidden="true">
            <Shield size={16} />
          </span>
          <span className="brand-text">Sentinel AI</span>
        </Link>
        <div className="btn-group">
          <ThemeToggle compact />
          <Link href="/account/security" className="btn btn-sec btn-sm">
            <ShieldCheck size={14} aria-hidden="true" />
            <span>Account security</span>
          </Link>
          <button type="button" className="sec btn-sm" onClick={signOut}>
            <LogOut size={14} aria-hidden="true" />
            <span>Sign out</span>
          </button>
        </div>
      </header>

      <main style={{ width: "100%", maxWidth: 1080 }}>
        <div className="page-header">
          <div className="page-header-main">
            <h1>Workspaces</h1>
            <p className="page-header-sub">
              Select a tenant-isolated security workspace or create a new one for your applications and endpoints.
            </p>
          </div>
          {orgs && orgs.length > 0 && (
            <span className="badge badge-neutral">
              {orgs.length} workspace{orgs.length === 1 ? "" : "s"}
            </span>
          )}
        </div>

        <div className="ws-layout">
          <section aria-label="Your workspaces">
            {orgs === null ? (
              <LoadingSkeleton variant="cards" />
            ) : orgs.length === 0 ? (
              <div className="card">
                <EmptyState
                  icon={<Building2 size={20} />}
                  title="No workspaces yet"
                  description="Create your first security workspace on the right to register applications, connect telemetry, or enroll your local device."
                />
              </div>
            ) : (
              <div className="ws-grid">
                {orgs.map((o) => (
                  <Link
                    key={o.id}
                    href={`/app/${o.id}`}
                    className="workspace-card"
                    aria-label={o.name}
                  >
                    <div className="workspace-card-head">
                      <span className="workspace-card-avatar" aria-hidden="true">
                        {getInitials(o.name)}
                      </span>
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div className="workspace-card-name">{o.name}</div>
                        <div className="workspace-card-slug">{o.slug}</div>
                      </div>
                      <StatusBadge status={o.role} />
                    </div>
                    <div className="workspace-card-foot">
                      <span>Open security workspace</span>
                      <ArrowRight size={14} aria-hidden="true" />
                    </div>
                  </Link>
                ))}
              </div>
            )}
          </section>

          <section aria-label="Create workspace">
            <form className="card" onSubmit={create}>
              <div className="card-title-row" style={{ marginBottom: 10 }}>
                <h2 style={{ margin: 0, display: "inline-flex", alignItems: "center", gap: 7 }}>
                  <Plus size={16} style={{ color: "var(--acc)" }} aria-hidden="true" />
                  <span>Create workspace</span>
                </h2>
              </div>
              <p className="sub" style={{ marginBottom: 14 }}>
                Each workspace enforces independent PostgreSQL row-level security, audit logs, and RBAC policies.
              </p>
              <div className="field">
                <label htmlFor="name">Name</label>
                <input id="name" name="name" required minLength={2} maxLength={80} placeholder="Acme Security" />
              </div>
              <div className="field">
                <label htmlFor="slug">Slug (lowercase letters, digits, hyphens)</label>
                <input
                  id="slug"
                  name="slug"
                  required
                  pattern="[a-z0-9][a-z0-9\-]{1,38}[a-z0-9]"
                  placeholder="acme-security"
                />
              </div>
              {err && (
                <StatusBanner tone="error" role="alert">
                  {err}
                </StatusBanner>
              )}
              <button type="submit" disabled={busy} style={{ width: "100%" }}>
                {busy ? "Creating…" : "Create"}
              </button>
            </form>
          </section>
        </div>
      </main>
    </div>
  );
}
