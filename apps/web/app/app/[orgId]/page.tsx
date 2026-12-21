"use client";
import { useEffect, useState, use } from "react";
import Link from "next/link";
import { api, errMsg } from "../../../lib/api";
import { AppShell } from "../../../components/AppShell";
import { PostureTrendChart, SeverityBarChart } from "../../../components/SecurityCharts";
const ROLES = ["admin", "security_manager", "analyst", "developer", "auditor", "viewer"];
export default function Org({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params); const base = `/api/v1/organisations/${orgId}`;
  const [org, setOrg] = useState<any>(null); const [members, setMembers] = useState<any[]>([]); const [invs, setInvs] = useState<any[]>([]);
  const [apps, setApps] = useState<any[]>([]); const [envs, setEnvs] = useState<Record<string, any[]>>({});
  const [ints, setInts] = useState<any[]>([]); const [events, setEvents] = useState<any[]>([]); const [incidents, setIncidents] = useState<any[]>([]);
  const [dash, setDash] = useState<any>(null); const [posture, setPosture] = useState<any>(null); const [expiringKeys, setExpiringKeys] = useState<any[]>([]); const [proposals, setProposals] = useState<any[]>([]); const [audit, setAudit] = useState<any[]>([]);
  const [issuedKey, setIssuedKey] = useState(""); const [err, setErr] = useState(""); const [note, setNote] = useState(""); const [mfaNeeded, setMfaNeeded] = useState(false);

  async function load() {
    const o = await api("GET", base);
    if (o.status === 401) { location.href = "/signin"; return; }
    if (!o.ok) { setErr(o.coldStart || o.networkError ? errMsg(o) : "Workspace not found."); return; }
    setOrg(o.data);
    setMembers((await api("GET", `${base}/members`)).data?.members ?? []);
    const a = (await api("GET", `${base}/applications`)).data?.applications ?? [];
    setApps(a);
    const envMap: Record<string, any[]> = {};
    for (const app of a) {
      envMap[app.id] = (await api("GET", `${base}/applications/${app.id}/environments`)).data?.environments ?? [];
    }
    setEnvs(envMap);
    setInts((await api("GET", `${base}/integrations`)).data?.integrations ?? []);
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
  useEffect(() => { load(); }, []);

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
    const r = await api(method, url, body); if (!r.ok) setErr(errMsg(r)); else { setErr(""); load(); }
  }
  if (err && !org) return <p role="alert" className="err">{err}</p>;
  if (!org) return <p>Loading…</p>;
  const manage = ["owner", "admin"].includes(org.role);
  const canApp = ["owner", "admin", "security_manager"].includes(org.role);
  const allEnvOpts = apps.flatMap((a) => (envs[a.id] ?? []).map((en) => ({ val: `${a.id}:${en.id}`, label: `${a.name} / ${en.name} (${en.type})` })));

  return (<AppShell orgId={orgId} orgName={org.name} role={org.role}>
    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
      <div>
        <h1>{org.name}</h1>
        <p style={{ margin: 0 }}>Your role: <b>{org.role}</b></p>
      </div>
      <Link href={`/app/${orgId}/copilot`} className="cite-pill" style={{ textDecoration: "none", padding: "8px 14px", fontSize: 14 }}>
        ✦ Ask AI Copilot
      </Link>
    </div>
    {mfaNeeded && <p className="card err" role="alert">Your role requires two-factor authentication. <Link href="/account/security">Enrol TOTP</Link> to use management features.</p>}
    <p role="status" className="okm">{note}</p><p role="alert" className="err">{err}</p>
    {issuedKey && <div className="card"><b>Ingest API key (copy now — never shown again):</b><p><code>{issuedKey}</code></p></div>}

    {dash?.runtime?.hosted_beta && (
      <div className="card" role="note" style={{ borderColor: "var(--acc)", fontSize: 13.5 }}>
        <strong>Restricted Hosted Beta Profile</strong> · AI: <code>{dash.runtime.ai_provider}</code> · Mail: <code>{dash.runtime.mail_provider}</code> · Worker: <code>{dash.runtime.embedded_worker?.state ?? "dormant"}</code>
        <div style={{ color: "var(--mut)", marginTop: 4 }}>
          Free-tier cloud compute scales to zero when idle (continuous 24/7 monitoring is not claimed). Accepted SDK events remain durable in PostgreSQL and process automatically when the service wakes. Consequential response target execution is disabled in the hosted beta.
        </div>
      </div>
    )}
    {dash && Number(dash.queued_jobs) > 0 && (
      <div className="card" role="status" style={{ borderColor: "var(--med)", fontSize: 13.5 }}>
        <strong>Outbox Processing:</strong> {dash.queued_jobs} durable job(s) queued in PostgreSQL awaiting worker sweep.
      </div>
    )}
    {dash?.runtime?.storage_mb != null && dash.runtime.storage_mb >= dash.runtime.storage_warn_mb && (
      <div className="card err" role="alert" style={{ fontSize: 13.5 }}>
        <strong>Database Storage Warning:</strong> {dash.runtime.storage_mb} MB used (warning threshold: {dash.runtime.storage_warn_mb} MB, hard ingestion stop: {dash.runtime.storage_hard_limit_mb} MB).
      </div>
    )}
    {dash && <div className="card row">
      <div><b>Events</b><br />{dash.events_total}</div>
      <div><b>Alerts</b><br />{dash.alerts_total}</div>
      <div><b>Open incidents</b><br />{dash.open_incidents}</div>
      <div><b>Pending approvals</b><br />{dash.pending_proposals}</div>
      {posture?.metrics && <>
        <div><b>Security Posture</b><br />{posture.score}/100 ({posture.grade})</div>
        <div><b>Open Vulns (KEV)</b><br />{posture.metrics.vulnerabilities.critical + posture.metrics.vulnerabilities.high + posture.metrics.vulnerabilities.medium + posture.metrics.vulnerabilities.low} ({posture.metrics.vulnerabilities.kev} KEV)</div>
        <div><b>Telemetry Coverage</b><br />{posture.metrics.telemetry_coverage_pct}%</div>
      </>}
    </div>}
    {expiringKeys.length > 0 && (
      <div className="card" role="alert" style={{ borderColor: "#f97316", fontSize: 13 }}>
        <strong>Credential Rotation Reminder:</strong> {expiringKeys.length} active ingest key(s) expire within 14 days ({expiringKeys.map((k) => `${k.integration_name} (${k.key_prefix}…)`).join(", ")}). <Link href={`/app/${orgId}/integrations`}>Rotate keys →</Link>
      </div>
    )}
    {posture && (
      <div className="card">
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <h2 style={{ margin: 0 }}>Security Posture &amp; Prioritised Remediation</h2>
          <div className="row" style={{ gap: 8 }}>
            <Link href={`/app/${orgId}/vulnerabilities`} className="badge">Vulnerabilities</Link>
            <Link href={`/app/${orgId}/web-security`} className="badge">Web Security</Link>
            <Link href={`/app/${orgId}/dlp`} className="badge">DLP</Link>
            <Link href={`/app/${orgId}/threat-intel`} className="badge">Threat Intel</Link>
            <Link href={`/app/${orgId}/compliance`} className="badge">Compliance</Link>
          </div>
        </div>
        <div className="grid2" style={{ marginTop: 10, gap: 14 }}>
          <div>
            <div className="muted" style={{ fontSize: 12, marginBottom: 4 }}>Posture Score Trend ({posture.score}/100 · Grade {posture.grade})</div>
            <PostureTrendChart history={posture.history ?? []} currentScore={posture.score} />
          </div>
          <div>
            <div className="muted" style={{ fontSize: 12, marginBottom: 4 }}>Open Incidents by Severity</div>
            <SeverityBarChart counts={posture.metrics.open_incidents} />
          </div>
        </div>
        <p className="muted" style={{ fontSize: 12, marginTop: 6 }}>{posture.disclaimer}</p>
        {posture.recommendations?.length > 0 ? (
          <ul style={{ margin: "8px 0 0", paddingLeft: 18 }}>
            {posture.recommendations.map((rec: any, idx: number) => (
              <li key={idx} style={{ marginBottom: 4 }}>
                <span className="badge">{rec.priority}</span>{" "}
                <Link href={rec.href}><strong>{rec.title}</strong></Link> — <span className="muted">{rec.rationale}</span>
              </li>
            ))}
          </ul>
        ) : <p className="muted" style={{ margin: 0 }}>No urgent posture gaps detected from currently recorded telemetry and scans.</p>}
      </div>
    )}

    <h2>Response Proposals ({proposals.length})</h2>
    <div className="card">{proposals.length === 0 ? <p>No response proposals.</p> : <table><thead><tr><th>Action</th><th>Target</th><th>Status</th><th>Proposer</th></tr></thead><tbody>
      {proposals.map((pr) => <tr key={pr.id}><td><code>{pr.action}</code></td><td><code>{pr.target_id}</code></td><td>{pr.status}</td><td>{pr.proposer_kind}</td></tr>)}
    </tbody></table>}</div>

    <h2>Applications &amp; Environments</h2>
    <div className="card"><table><thead><tr><th>Name</th><th>Criticality</th><th>Environments</th></tr></thead><tbody>
      {apps.map((a) => <tr key={a.id}><td>{a.name}</td><td>{a.criticality}</td><td>{(envs[a.id] ?? []).map((en) => `${en.name} (${en.type})`).join(", ") || "—"}</td></tr>)}
    </tbody></table></div>
    {canApp && <>
      <form className="card" onSubmit={createApp}><div className="row">
        <div><label htmlFor="appname">New application</label><input id="appname" name="name" required minLength={2} /></div>
        <div><label htmlFor="crit">Criticality</label><select id="crit" name="criticality"><option>low</option><option value="medium">medium</option><option>high</option><option>critical</option></select></div>
        <button>Add app</button></div></form>
      {apps.length > 0 && <form className="card" onSubmit={createEnv}><div className="row">
        <div><label htmlFor="envapp">Application</label><select id="envapp" name="appId">{apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></div>
        <div><label htmlFor="envname">Env name</label><input id="envname" name="name" placeholder="production" required minLength={2} /></div>
        <div><label htmlFor="envtype">Type</label><select id="envtype" name="type"><option>production</option><option>staging</option><option>development</option><option>test</option></select></div>
        <button>Add env</button></div></form>}
    </>}

    <h2>Integrations &amp; Credentials</h2>
    <div className="card"><table><thead><tr><th>Name</th><th>Type</th><th>Health</th><th>Accepted</th></tr></thead><tbody>
      {ints.map((i) => <tr key={i.id}><td>{i.name}</td><td>{i.source_type}</td><td>{i.health_state ?? "awaiting_events"}</td><td>{i.events_accepted ?? 0}</td></tr>)}
    </tbody></table></div>
    {canApp && allEnvOpts.length > 0 && <form className="card" onSubmit={createInt}><div className="row">
      <div><label htmlFor="inttarget">App / Env</label><select id="inttarget" name="target">{allEnvOpts.map((o) => <option key={o.val} value={o.val}>{o.label}</option>)}</select></div>
      <div><label htmlFor="intname">Integration name</label><input id="intname" name="name" required minLength={2} /></div>
      <div><label htmlFor="inttype">Source</label><select id="inttype" name="source_type"><option>typescript_sdk</option><option>express</option><option>nextjs</option><option>rest_api</option></select></div>
      <button>Create integration</button></div></form>}
    {["owner", "admin", "security_manager", "developer"].includes(org.role) && ints.length > 0 && <form className="card" onSubmit={issueKey}><div className="row">
      <div><label htmlFor="keyint">Issue key for</label><select id="keyint" name="intId">{ints.map((i) => <option key={i.id} value={i.id}>{i.name}</option>)}</select></div>
      <div><label htmlFor="keytotp">Authenticator code (step-up)</label><input id="keytotp" name="totp" inputMode="numeric" pattern="[0-9]{6}" required /></div>
      <button>Issue ingest key</button></div></form>}

    <h2>Incidents</h2>
    <div className="card">{incidents.length === 0 ? <p>No incidents detected.</p> : <table><thead><tr><th>Title</th><th>Severity</th><th>Status</th><th>Updated</th><th /></tr></thead><tbody>
      {incidents.map((inc) => <tr key={inc.id}><td><Link href={`/app/${orgId}/incidents/${inc.id}`}>{inc.title}</Link></td><td>{inc.severity}</td><td>{inc.status}</td><td>{new Date(inc.updated_at).toLocaleString()}</td><td>
        <Link href={`/app/${orgId}/copilot?scope=incident&incidentId=${inc.id}&prompt=${encodeURIComponent(`Explain incident "${inc.title}" and recommend safe next steps.`)}`}>Investigate with AI</Link>
      </td></tr>)}
    </tbody></table>}</div>
    {allEnvOpts.length > 0 && <form className="card" onSubmit={createIncident}><div className="row">
      <div><label htmlFor="inctarget">App / Env</label><select id="inctarget" name="target">{allEnvOpts.map((o) => <option key={o.val} value={o.val}>{o.label}</option>)}</select></div>
      <div><label htmlFor="inctitle">New incident</label><input id="inctitle" name="title" required minLength={2} /></div>
      <div><label htmlFor="incsev">Severity</label><select id="incsev" name="severity"><option>low</option><option value="medium">medium</option><option>high</option><option>critical</option></select></div>
      <button>Create incident</button></div></form>}
    {["owner", "security_manager"].includes(org.role) && <form className="card" onSubmit={createPolicy}><div className="row">
      <div><label htmlFor="polname">Enable response policy (session.revoke)</label><input id="polname" name="name" defaultValue="Default Policy" required minLength={2} /></div>
      <button>Create policy</button></div></form>}

    <h2>Recent ingested events</h2>
    <div className="card">{events.length === 0 ? <p>No events yet.</p> : <table><thead><tr><th>Event ID</th><th>Type</th><th>Outcome</th><th>State</th><th>Received</th></tr></thead><tbody>
      {events.slice(0, 20).map((e) => <tr key={e.id}><td><code>{e.external_event_id}</code></td><td>{e.event_type}</td><td>{e.outcome}</td><td>{e.processing_state}</td><td>{new Date(e.received_at).toLocaleString()}</td></tr>)}
    </tbody></table>}</div>

    <h2>Members</h2>
    <div className="card"><table><thead><tr><th>Email</th><th>Role</th><th /></tr></thead><tbody>
      {members.map((m) => <tr key={m.id}><td>{m.email}</td><td>{m.role}</td><td>
        {manage && m.role !== "owner" && <button className="sec" onClick={() => act("DELETE", `${base}/members/${m.id}`)}>Remove</button>}
      </td></tr>)}
    </tbody></table></div>
    {manage && <><h2>Invite</h2>
      <form className="card" onSubmit={invite}><div className="row">
        <div><label htmlFor="email">Email</label><input id="email" name="email" type="email" required /></div>
        <div><label htmlFor="role">Role</label><select id="role" name="role">{ROLES.map((r) => <option key={r}>{r}</option>)}</select></div>
        <button>Send invite</button></div></form>
      <div className="card"><table><thead><tr><th>Email</th><th>Role</th><th>Status</th><th /></tr></thead><tbody>
        {invs.map((i) => <tr key={i.id}><td>{i.email}</td><td>{i.role}</td><td>{i.status}</td><td>
          {i.status === "pending" && <button className="sec" onClick={() => act("POST", `${base}/invitations/${i.id}/revoke`, {})}>Revoke</button>}</td></tr>)}
      </tbody></table></div>
      <h2>Workspace settings</h2>
      <form className="card" onSubmit={rename}><div className="row">
        <div><label htmlFor="orgname">Workspace name</label><input id="orgname" name="name" defaultValue={org.name} required minLength={2} maxLength={80} /></div>
        <button>Save</button></div></form></>}
    {org.role === "owner" && members.some((m) => m.role !== "owner") && <><h2>Transfer ownership</h2>
      <form className="card" onSubmit={transfer}><div className="row">
        <div><label htmlFor="newowner">New owner</label><select id="newowner" name="memberId">
          {members.filter((m) => m.role !== "owner").map((m) => <option key={m.id} value={m.id}>{m.email} ({m.role})</option>)}
        </select></div>
        <div><label htmlFor="totp">Authenticator code (step-up)</label><input id="totp" name="totp" inputMode="numeric" pattern="[0-9]{6}" required /></div>
        <button>Transfer</button></div></form></>}
    <h2>Audit log</h2>
    <div className="card">{audit.length === 0 ? <p>No access, or no records.</p> : <table><thead><tr><th>#</th><th>Action</th><th>Result</th><th>Time</th></tr></thead><tbody>
      {audit.map((a) => <tr key={a.seq}><td>{a.seq}</td><td>{a.action}</td><td>{a.result}</td><td>{new Date(a.created_at).toLocaleString()}</td></tr>)}
    </tbody></table>}</div>
  </AppShell>);
}
