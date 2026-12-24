"use client";
import { useEffect, useState, use } from "react";
import Link from "next/link";
import {
  Activity,
  AlertTriangle,
  Bell,
  Bug,
  ClipboardCheck,
  Compass,
  FileLock2,
  Gavel,
  Globe,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wifi,
} from "lucide-react";
import { api, errMsg } from "../../../lib/api";
import { AppShell } from "../../../components/AppShell";
import { UnifiedDomainsCard } from "../../../components/UnifiedDomainsCard";
import { OnboardingGuide } from "../../../components/OnboardingGuide";
import { PostureTrendChart, SeverityBarChart } from "../../../components/SecurityCharts";
import {
  ActionLink,
  EmptyState,
  LoadingSkeleton,
  MetricCard,
  ModuleShortcutBar,
  PageHeader,
  SeverityBadge,
  StatusBadge,
  StatusBanner,
} from "../../../components/ui/Primitives";

const ROLES = ["admin", "security_manager", "analyst", "developer", "auditor", "viewer"];

export default function Org({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params);
  const base = `/api/v1/organisations/${orgId}`;
  const [org, setOrg] = useState<any>(null);
  const [members, setMembers] = useState<any[]>([]);
  const [invs, setInvs] = useState<any[]>([]);
  const [apps, setApps] = useState<any[]>([]);
  const [envs, setEnvs] = useState<Record<string, any[]>>({});
  const [ints, setInts] = useState<any[]>([]);
  const [events, setEvents] = useState<any[]>([]);
  const [incidents, setIncidents] = useState<any[]>([]);
  const [dash, setDash] = useState<any>(null);
  const [posture, setPosture] = useState<any>(null);
  const [expiringKeys, setExpiringKeys] = useState<any[]>([]);
  const [proposals, setProposals] = useState<any[]>([]);
  const [audit, setAudit] = useState<any[]>([]);
  const [issuedKey, setIssuedKey] = useState("");
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const [mfaNeeded, setMfaNeeded] = useState(false);
  const [showGuide, setShowGuide] = useState(false);
  const [guideAutoSet, setGuideAutoSet] = useState(false);

  async function load() {
    const o = await api("GET", base);
    if (o.status === 401) {
      location.href = "/signin";
      return;
    }
    if (!o.ok) {
      setErr(o.coldStart || o.networkError ? errMsg(o) : "Workspace not found.");
      return;
    }
    setOrg(o.data);
    setMembers((await api("GET", `${base}/members`)).data?.members ?? []);
    const a = (await api("GET", `${base}/applications`)).data?.applications ?? [];
    setApps(a);
    const envMap: Record<string, any[]> = {};
    for (const app of a) {
      envMap[app.id] = (await api("GET", `${base}/applications/${app.id}/environments`)).data?.environments ?? [];
    }
    setEnvs(envMap);
    const loadedInts = (await api("GET", `${base}/integrations`)).data?.integrations ?? [];
    setInts(loadedInts);
    if (!guideAutoSet) {
      setShowGuide(a.length === 0 && loadedInts.length === 0);
      setGuideAutoSet(true);
    }
    setEvents((await api("GET", `${base}/events`)).data?.events ?? []);
    setIncidents((await api("GET", `${base}/incidents`)).data?.incidents ?? []);
    const dRes = await api("GET", `${base}/dashboard`);
    setDash(dRes.ok ? dRes.data : null);
    const pRes = await api("GET", `${base}/posture`);
    setPosture(pRes.ok && pRes.data?.metrics ? pRes.data : null);
    const ekRes = await api("GET", `${base}/credentials/expiring`);
    setExpiringKeys(ekRes.ok ? (ekRes.data?.expiring_credentials ?? []) : []);
    setProposals((await api("GET", `${base}/responses`)).data?.proposals ?? []);
    const i = await api("GET", `${base}/invitations`);
    if (i.status === 403 && i.data?.error?.code === "mfa_required") setMfaNeeded(true);
    setInvs(i.data?.invitations ?? []);
    setAudit((await api("GET", `${base}/audit`)).data?.records ?? []);
  }
  useEffect(() => {
    void load();
  }, []);

  async function invite(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const r = await api("POST", `${base}/invitations`, { email: f.get("email"), role: f.get("role") });
    if (r.ok) { setNote("Invitation sent."); load(); } else setErr(errMsg(r));
  }
  async function rename(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const r = await api("PATCH", `${base}/settings`, { name: f.get("name"), version: org.version });
    if (r.ok) { setNote("Settings updated."); load(); } else setErr(errMsg(r));
  }
  async function transfer(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const su = await api("POST", "/api/v1/account/step-up", { method: "totp", code: f.get("totp") });
    if (!su.ok) { setErr(errMsg(su)); return; }
    const r = await api("POST", `${base}/transfer-owner`, { memberId: f.get("memberId"), version: org.version });
    if (r.ok) { setNote("Ownership transferred."); load(); } else setErr(errMsg(r));
  }
  async function createApp(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const r = await api("POST", `${base}/applications`, { name: f.get("name"), criticality: f.get("criticality") });
    if (r.ok) { setNote("Application created."); load(); } else setErr(errMsg(r));
  }
  async function createPolicy(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const r = await api("POST", `${base}/policies`, { name: f.get("name"), allowed_actions: ["session.revoke"] });
    if (r.ok) { setNote("Security policy created."); load(); } else setErr(errMsg(r));
  }
  async function createIncident(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const [appId, envId] = String(f.get("target")).split(":");
    const r = await api("POST", `${base}/incidents`, { application_id: appId, environment_id: envId, title: f.get("title"), severity: f.get("severity") });
    if (r.ok) { setNote("Incident created."); load(); } else setErr(errMsg(r));
  }
  async function createEnv(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const r = await api("POST", `${base}/applications/${f.get("appId")}/environments`, { name: f.get("name"), type: f.get("type") });
    if (r.ok) { setNote("Environment created."); load(); } else setErr(errMsg(r));
  }
  async function createInt(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); const f = new FormData(e.currentTarget);
    const [appId, envId] = String(f.get("target")).split(":");
    const r = await api("POST", `${base}/integrations`, { application_id: appId, environment_id: envId, name: f.get("name"), source_type: f.get("source_type") });
    if (r.ok) { setNote("Integration created."); load(); } else setErr(errMsg(r));
  }
  async function issueKey(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); setIssuedKey(""); const f = new FormData(e.currentTarget);
    const su = await api("POST", "/api/v1/account/step-up", { method: "totp", code: f.get("totp") });
    if (!su.ok) { setErr(errMsg(su)); return; }
    const r = await api("POST", `${base}/integrations/${f.get("intId")}/credentials`, {});
    if (r.ok) { setIssuedKey(r.data.token); setNote("Credential issued (shown once)."); load(); } else setErr(errMsg(r));
  }
  async function act(method: string, url: string, body?: unknown) {
    const r = await api(method, url, body);
    if (!r.ok) setErr(errMsg(r));
    else { setErr(""); load(); }
  }

  if (err && !org) {
    return (
      <main>
        <StatusBanner tone="error" role="alert" title="Unable to load workspace">
          {err}
        </StatusBanner>
        <ActionLink href="/app">Back to Workspaces</ActionLink>
      </main>
    );
  }
  if (!org) {
    return (
      <AppShell orgId={orgId}>
        <LoadingSkeleton variant="page" />
      </AppShell>
    );
  }

  const manage = ["owner", "admin"].includes(org.role);
  const canApp = ["owner", "admin", "security_manager"].includes(org.role);
  const allEnvOpts = apps.flatMap((a) =>
    (envs[a.id] ?? []).map((en) => ({ val: `${a.id}:${en.id}`, label: `${a.name} / ${en.name} (${en.type})` })),
  );
  const openVulns = posture?.metrics
    ? posture.metrics.vulnerabilities.critical +
      posture.metrics.vulnerabilities.high +
      posture.metrics.vulnerabilities.medium +
      posture.metrics.vulnerabilities.low
    : 0;

  return (
    <AppShell orgId={orgId} orgName={org.name} role={org.role}>
      <PageHeader
        breadcrumbs={[
          { label: "Workspaces", href: "/app" },
          { label: org.name },
        ]}
        title={org.name}
        badge={<StatusBadge status={org.role} />}
        subtitle="Unified application security posture, telemetry health, incidents, and governance overview."
        actions={
          <div className="btn-group">
            <button
              type="button"
              className="sec"
              aria-expanded={showGuide}
              onClick={() => setShowGuide((v) => !v)}
            >
              <Compass size={14} aria-hidden="true" />
              <span>Setup Guide</span>
            </button>
            <Link href={`/app/${orgId}/copilot`} className="btn">
              <Sparkles size={14} aria-hidden="true" />
              <span>Ask AI Copilot</span>
            </Link>
          </div>
        }
      />

      {mfaNeeded && (
        <StatusBanner
          tone="error"
          role="alert"
          title="Two-factor authentication required"
          action={<Link href="/account/security" className="btn btn-sec btn-sm">Enrol TOTP</Link>}
        >
          Your role requires two-factor authentication before using management features.
        </StatusBanner>
      )}
      {note && <StatusBanner tone="success" role="status">{note}</StatusBanner>}
      {err && <StatusBanner tone="error" role="alert">{err}</StatusBanner>}
      {issuedKey && (
        <StatusBanner tone="warn" title="One-time ingest API key (copy now — never shown again)">
          <code>{issuedKey}</code>
        </StatusBanner>
      )}

      {dash?.runtime?.hosted_beta && (
        <StatusBanner
          tone="info"
          role="note"
          title={`Restricted Hosted Beta · AI: ${dash.runtime.ai_provider} · Mail: ${dash.runtime.mail_provider} · Worker: ${dash.runtime.embedded_worker?.state ?? "dormant"}`}
        >
          Free-tier compute scales to zero when idle (no 24/7 SLA). Accepted SDK events persist in PostgreSQL and process on wake. Consequential response execution is disabled.
        </StatusBanner>
      )}
      {dash && Number(dash.queued_jobs) > 0 && (
        <StatusBanner tone="warn" role="status" title="Outbox Processing">
          {dash.queued_jobs} durable job(s) queued in PostgreSQL awaiting worker sweep.
        </StatusBanner>
      )}
      {dash?.runtime?.storage_mb != null && dash.runtime.storage_mb >= dash.runtime.storage_warn_mb && (
        <StatusBanner tone="error" role="alert" title="Database Storage Warning">
          {dash.runtime.storage_mb} MB used (warning threshold: {dash.runtime.storage_warn_mb} MB, hard stop: {dash.runtime.storage_hard_limit_mb} MB).
        </StatusBanner>
      )}
      {expiringKeys.length > 0 && (
        <StatusBanner
          tone="warn"
          role="alert"
          title="Credential Rotation Reminder"
          action={<ActionLink href={`/app/${orgId}/integrations`}>Rotate keys</ActionLink>}
        >
          {expiringKeys.length} active ingest key(s) expire within 14 days ({expiringKeys.map((k) => `${k.integration_name} (${k.key_prefix}…)`).join(", ")}).
        </StatusBanner>
      )}

      {dash && (
        <div className="kpi-grid">
          <MetricCard label="Security Events" value={dash.events_total} icon={<Activity size={14} />} />
          <MetricCard label="Alerts" value={dash.alerts_total} icon={<Bell size={14} />} tone={Number(dash.alerts_total) > 0 ? "warn" : "default"} />
          <MetricCard label="Open Incidents" value={dash.open_incidents} icon={<AlertTriangle size={14} />} tone={Number(dash.open_incidents) > 0 ? "high" : "default"} />
          <MetricCard label="Pending Approvals" value={dash.pending_proposals} icon={<Gavel size={14} />} tone={Number(dash.pending_proposals) > 0 ? "warn" : "default"} />
          {posture?.metrics && (
            <>
              <MetricCard
                label="Security Posture"
                value={`${posture.score}/100`}
                subtext={`Grade ${posture.grade}`}
                icon={<ShieldCheck size={14} />}
                tone="accent"
              />
              <MetricCard
                label="Open Vulns"
                value={openVulns}
                subtext={`${posture.metrics.vulnerabilities.kev} CISA KEV`}
                icon={<Bug size={14} />}
                tone={posture.metrics.vulnerabilities.kev > 0 ? "crit" : "default"}
              />
              <MetricCard
                label="Telemetry Coverage"
                value={`${posture.metrics.telemetry_coverage_pct}%`}
                icon={<Wifi size={14} />}
                tone={posture.metrics.telemetry_coverage_pct >= 80 ? "ok" : "warn"}
              />
            </>
          )}
        </div>
      )}

      {showGuide && (
        <OnboardingGuide
          orgId={orgId}
          appsCount={apps.length}
          integrations={ints}
          eventsCount={Number(dash?.events_total ?? events.length)}
          onClose={() => setShowGuide(false)}
        />
      )}

      {posture && (
        <section className="card">
          <div className="card-title-row">
            <h2>Security Posture &amp; Prioritised Remediation</h2>
            <span className="badge badge-acc">Grade {posture.grade} · {posture.score}/100</span>
          </div>

          <ModuleShortcutBar
            items={[
              { href: `/app/${orgId}/vulnerabilities`, label: "Vulnerabilities", icon: <Bug size={14} /> },
              { href: `/app/${orgId}/web-security`, label: "Web Security", icon: <Globe size={14} /> },
              { href: `/app/${orgId}/dlp`, label: "DLP", icon: <FileLock2 size={14} /> },
              { href: `/app/${orgId}/threat-intel`, label: "Threat Intel", icon: <ShieldAlert size={14} /> },
              { href: `/app/${orgId}/compliance`, label: "Compliance", icon: <ClipboardCheck size={14} /> },
            ]}
          />

          <div className="grid2" style={{ marginTop: 14 }}>
            <div>
              <div className="sub" style={{ fontSize: 12, marginBottom: 6 }}>Posture Score ({posture.score}/100 · Grade {posture.grade})</div>
              <PostureTrendChart history={posture.history ?? []} currentScore={posture.score} />
            </div>
            <div>
              <div className="sub" style={{ fontSize: 12, marginBottom: 6 }}>Open Incidents by Severity</div>
              <SeverityBarChart counts={posture.metrics.open_incidents} />
            </div>
          </div>

          <p className="sub" style={{ fontSize: 12, marginTop: 10 }}>{posture.disclaimer}</p>

          {posture.recommendations?.length > 0 ? (
            <div className="remediation-list">
              {posture.recommendations.map((rec: any, idx: number) => (
                <div key={idx} className="remediation-row">
                  <div className="remediation-body">
                    <SeverityBadge severity={rec.priority} />
                    <div style={{ minWidth: 0 }}>
                      <div className="remediation-title">{rec.title}</div>
                      <div className="remediation-desc">{rec.rationale}</div>
                    </div>
                  </div>
                  <ActionLink href={rec.href}>Remediate</ActionLink>
                </div>
              ))}
            </div>
          ) : (
            <p className="sub" style={{ marginTop: 10 }}>
              No urgent posture gaps detected from currently recorded telemetry and scans.
            </p>
          )}
        </section>
      )}

      <UnifiedDomainsCard orgId={orgId} />

      <div className="card-title-row" style={{ marginTop: 22 }}>
        <h2 style={{ margin: 0 }}>Incidents ({incidents.length})</h2>
      </div>
      <div className="card">
        {incidents.length === 0 ? (
          <EmptyState title="No incidents detected" description="Detected alerts correlate into incidents automatically." />
        ) : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Title</th><th>Severity</th><th>Status</th><th>Updated</th><th /></tr></thead>
              <tbody>
                {incidents.map((inc) => (
                  <tr key={inc.id}>
                    <td><Link href={`/app/${orgId}/incidents/${inc.id}`} className="table-link">{inc.title}</Link></td>
                    <td><SeverityBadge severity={inc.severity} /></td>
                    <td><StatusBadge status={inc.status} /></td>
                    <td className="sub">{new Date(inc.updated_at).toLocaleString()}</td>
                    <td style={{ textAlign: "right" }}>
                      <Link
                        href={`/app/${orgId}/copilot?scope=incident&incidentId=${inc.id}&prompt=${encodeURIComponent(`Explain incident "${inc.title}" and recommend safe next steps.`)}`}
                        className="cite-pill"
                      >
                        <Sparkles size={12} aria-hidden="true" />
                        <span>Investigate with AI</span>
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {allEnvOpts.length > 0 && (
        <form className="card" onSubmit={createIncident}>
          <div className="row">
            <div><label htmlFor="inctarget">App / Env</label><select id="inctarget" name="target">{allEnvOpts.map((o) => <option key={o.val} value={o.val}>{o.label}</option>)}</select></div>
            <div><label htmlFor="inctitle">New incident</label><input id="inctitle" name="title" required minLength={2} placeholder="Manual security incident" /></div>
            <div><label htmlFor="incsev">Severity</label><select id="incsev" name="severity"><option>low</option><option value="medium">medium</option><option>high</option><option>critical</option></select></div>
            <button type="submit">Create incident</button>
          </div>
        </form>
      )}
      {["owner", "security_manager"].includes(org.role) && (
        <form className="card" onSubmit={createPolicy}>
          <div className="row">
            <div><label htmlFor="polname">Enable response policy (session.revoke)</label><input id="polname" name="name" defaultValue="Default Policy" required minLength={2} /></div>
            <button type="submit">Create policy</button>
          </div>
        </form>
      )}

      <h2>Response Proposals ({proposals.length})</h2>
      <div className="card">
        {proposals.length === 0 ? (
          <EmptyState title="No response proposals" description="Proposed containment actions appear here for independent human approval." />
        ) : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Action</th><th>Target</th><th>Status</th><th>Proposer</th></tr></thead>
              <tbody>
                {proposals.map((pr) => (
                  <tr key={pr.id}>
                    <td><code>{pr.action}</code></td>
                    <td><code>{pr.target_id}</code></td>
                    <td><StatusBadge status={pr.status} /></td>
                    <td className="sub">{pr.proposer_kind}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <h2>Applications &amp; Environments</h2>
      <div className="card">
        {apps.length === 0 ? (
          <EmptyState title="No applications registered" description="Register an application below to attach environments and telemetry integrations." />
        ) : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Criticality</th><th>Environments</th></tr></thead>
              <tbody>
                {apps.map((a) => (
                  <tr key={a.id}>
                    <td><strong>{a.name}</strong></td>
                    <td><SeverityBadge severity={a.criticality} /></td>
                    <td className="sub">{(envs[a.id] ?? []).map((en) => `${en.name} (${en.type})`).join(", ") || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {canApp && (
        <div className="grid2">
          <form className="card" onSubmit={createApp}>
            <div className="row">
              <div><label htmlFor="appname">New application</label><input id="appname" name="name" required minLength={2} placeholder="My Service" /></div>
              <div><label htmlFor="crit">Criticality</label><select id="crit" name="criticality"><option>low</option><option value="medium">medium</option><option>high</option><option>critical</option></select></div>
              <button type="submit">Add app</button>
            </div>
          </form>
          {apps.length > 0 && (
            <form className="card" onSubmit={createEnv}>
              <div className="row">
                <div><label htmlFor="envapp">Application</label><select id="envapp" name="appId">{apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></div>
                <div><label htmlFor="envname">Env name</label><input id="envname" name="name" placeholder="production" required minLength={2} /></div>
                <div><label htmlFor="envtype">Type</label><select id="envtype" name="type"><option>production</option><option>staging</option><option>development</option><option>test</option></select></div>
                <button type="submit">Add env</button>
              </div>
            </form>
          )}
        </div>
      )}

      <h2>Integrations &amp; Credentials</h2>
      <div className="card">
        {ints.length === 0 ? (
          <EmptyState title="No integrations configured" description="Create an integration below or use the Integrations wizard." />
        ) : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Type</th><th>Health</th><th>Accepted</th></tr></thead>
              <tbody>
                {ints.map((i) => (
                  <tr key={i.id}>
                    <td><strong>{i.name}</strong></td>
                    <td><code>{i.source_type}</code></td>
                    <td><StatusBadge status={i.health_state ?? "awaiting_events"} /></td>
                    <td>{i.events_accepted ?? 0}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {canApp && allEnvOpts.length > 0 && (
        <form className="card" onSubmit={createInt}>
          <div className="row">
            <div><label htmlFor="inttarget">App / Env</label><select id="inttarget" name="target">{allEnvOpts.map((o) => <option key={o.val} value={o.val}>{o.label}</option>)}</select></div>
            <div><label htmlFor="intname">Integration name</label><input id="intname" name="name" required minLength={2} /></div>
            <div><label htmlFor="inttype">Source</label><select id="inttype" name="source_type"><option>typescript_sdk</option><option>express</option><option>nextjs</option><option>rest_api</option></select></div>
            <button type="submit">Create integration</button>
          </div>
        </form>
      )}
      {["owner", "admin", "security_manager", "developer"].includes(org.role) && ints.length > 0 && (
        <form className="card" onSubmit={issueKey}>
          <div className="row">
            <div><label htmlFor="keyint">Issue key for</label><select id="keyint" name="intId">{ints.map((i) => <option key={i.id} value={i.id}>{i.name}</option>)}</select></div>
            <div><label htmlFor="keytotp">Authenticator code (step-up)</label><input id="keytotp" name="totp" inputMode="numeric" pattern="[0-9]{6}" required placeholder="000000" /></div>
            <button type="submit">Issue ingest key</button>
          </div>
        </form>
      )}

      <h2>Recent Ingested Events</h2>
      <div className="card">
        {events.length === 0 ? (
          <EmptyState title="No events ingested yet" description="Send telemetry from your SDK or integration wizard to inspect live events here." />
        ) : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Event ID</th><th>Type</th><th>Outcome</th><th>State</th><th>Received</th></tr></thead>
              <tbody>
                {events.slice(0, 20).map((e) => (
                  <tr key={e.id}>
                    <td><code>{e.external_event_id}</code></td>
                    <td><code>{e.event_type}</code></td>
                    <td><StatusBadge status={e.outcome} /></td>
                    <td><StatusBadge status={e.processing_state} /></td>
                    <td className="sub">{new Date(e.received_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <h2>Members</h2>
      <div className="card">
        <div className="table-wrap">
          <table>
            <thead><tr><th>Email</th><th>Role</th><th /></tr></thead>
            <tbody>
              {members.map((m) => (
                <tr key={m.id}>
                  <td>{m.email}</td>
                  <td><StatusBadge status={m.role} /></td>
                  <td style={{ textAlign: "right" }}>
                    {manage && m.role !== "owner" && (
                      <button type="button" className="danger btn-sm" onClick={() => act("DELETE", `${base}/members/${m.id}`)}>Remove</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {manage && (
        <>
          <h2>Invite Member</h2>
          <form className="card" onSubmit={invite}>
            <div className="row">
              <div><label htmlFor="email">Email</label><input id="email" name="email" type="email" required placeholder="analyst@company.com" /></div>
              <div><label htmlFor="role">Role</label><select id="role" name="role">{ROLES.map((r) => <option key={r}>{r}</option>)}</select></div>
              <button type="submit">Send invite</button>
            </div>
          </form>
          {invs.length > 0 && (
            <div className="card">
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Email</th><th>Role</th><th>Status</th><th /></tr></thead>
                  <tbody>
                    {invs.map((i) => (
                      <tr key={i.id}>
                        <td>{i.email}</td>
                        <td><StatusBadge status={i.role} /></td>
                        <td><StatusBadge status={i.status} /></td>
                        <td style={{ textAlign: "right" }}>
                          {i.status === "pending" && (
                            <button type="button" className="sec btn-sm" onClick={() => act("POST", `${base}/invitations/${i.id}/revoke`, {})}>Revoke</button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
          <h2>Workspace Settings</h2>
          <form className="card" onSubmit={rename}>
            <div className="row">
              <div><label htmlFor="orgname">Workspace name</label><input id="orgname" name="name" defaultValue={org.name} required minLength={2} maxLength={80} /></div>
              <button type="submit">Save</button>
            </div>
          </form>
        </>
      )}

      {org.role === "owner" && members.some((m) => m.role !== "owner") && (
        <>
          <h2>Transfer Ownership</h2>
          <form className="card" onSubmit={transfer}>
            <div className="row">
              <div><label htmlFor="newowner">New owner</label><select id="newowner" name="memberId">
                {members.filter((m) => m.role !== "owner").map((m) => <option key={m.id} value={m.id}>{m.email} ({m.role})</option>)}
              </select></div>
              <div><label htmlFor="totp">Authenticator code (step-up)</label><input id="totp" name="totp" inputMode="numeric" pattern="[0-9]{6}" required /></div>
              <button type="submit" className="danger">Transfer</button>
            </div>
          </form>
        </>
      )}

      <h2>Audit Log</h2>
      <div className="card">
        {audit.length === 0 ? (
          <EmptyState title="No audit records" description="Security-relevant workspace actions are recorded in a hash-chained ledger." />
        ) : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>#</th><th>Action</th><th>Result</th><th>Time</th></tr></thead>
              <tbody>
                {audit.map((a) => (
                  <tr key={a.seq}>
                    <td><code>{a.seq}</code></td>
                    <td><code>{a.action}</code></td>
                    <td><StatusBadge status={a.result} /></td>
                    <td className="sub">{new Date(a.created_at).toLocaleString()}</td>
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
