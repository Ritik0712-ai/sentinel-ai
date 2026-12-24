"use client";
import { use, useEffect, useState } from "react";
import { AppShell } from "../../../../components/AppShell";
import { PageHeader, StatusBanner } from "../../../../components/ui/Primitives";
import { api, errMsg } from "../../../../lib/api";

interface AppRow { id: string; name: string; criticality: string; }
interface EnvRow { id: string; application_id: string; name: string; type: string; }
interface IntRow {
  id: string; application_id: string; environment_id: string; name: string; source_type: string; status: string;
  monitoring_mode?: "TEST" | "STAGING" | "PRODUCTION"; daily_event_quota?: number; low_risk_sample_rate?: number; retention_days?: number;
  health_state: string; events_accepted: number; events_rejected?: number;
  last_receipt_at?: string | null; last_heartbeat_at?: string | null;
  last_rejected_at?: string | null; last_rejection_reason?: string | null; last_event_type?: string | null;
}
interface Template {
  id: string; name: string; language: string; description: string;
  envSnippet: string; codeSnippet: string; installNote: string;
  automaticallyMonitored?: string[];
  requiresAppInstrumentation?: string[];
}
interface EventGroup { category: string; events: { type: string; description: string; exampleAttributes: string }[]; }

export default function IntegrationsPage({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params);
  const [orgName, setOrgName] = useState("");
  const [role, setRole] = useState("");
  const [apps, setApps] = useState<AppRow[]>([]);
  const [envs, setEnvs] = useState<EnvRow[]>([]);
  const [integrations, setIntegrations] = useState<IntRow[]>([]);
  const [templates, setTemplates] = useState<Template[]>([]);
  const [catalog, setCatalog] = useState<EventGroup[]>([]);
  const [endpoint, setEndpoint] = useState("");
  const [prodEnabled, setProdEnabled] = useState(false);
  const [selectedFw, setSelectedFw] = useState("express");
  const [monitoringMode, setMonitoringMode] = useState<"TEST" | "STAGING" | "PRODUCTION">("STAGING");
  const [dailyQuota, setDailyQuota] = useState(5000);
  const [sampleRate, setSampleRate] = useState(1.0);
  const [retentionDays, setRetentionDays] = useState(30);
  const [appId, setAppId] = useState("");
  const [envId, setEnvId] = useState("");
  const [intName, setIntName] = useState("");
  const [stepUpCode, setStepUpCode] = useState("");
  const [mintedToken, setMintedToken] = useState<{ token: string; key_prefix: string; integrationId: string } | null>(null);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState("");

  async function load() {
    const [o, a, i, t] = await Promise.all([
      api<{ id: string; name: string; role: string }>("GET", `/api/v1/organisations/${orgId}`),
      api<{ applications: AppRow[] }>("GET", `/api/v1/organisations/${orgId}/applications`),
      api<{ integrations: IntRow[] }>("GET", `/api/v1/organisations/${orgId}/integrations`),
      api<{ ingest_endpoint: string; production_monitoring_enabled?: boolean; templates: Template[]; event_catalog: EventGroup[] }>("GET", `/api/v1/organisations/${orgId}/integrations/templates`),
    ]);
    if (o.ok && o.data) { setOrgName(o.data.name); setRole(o.data.role); }
    if (a.ok && a.data) {
      setApps(a.data.applications);
      if (!appId && a.data.applications[0]) setAppId(a.data.applications[0].id);
    }
    if (i.ok && i.data) setIntegrations(i.data.integrations);
    if (t.ok && t.data) {
      setEndpoint(t.data.ingest_endpoint);
      setProdEnabled(Boolean(t.data.production_monitoring_enabled));
      setTemplates(t.data.templates);
      setCatalog(t.data.event_catalog);
    }
  }

  useEffect(() => { void load(); }, [orgId]);

  useEffect(() => {
    if (!appId) { setEnvs([]); setEnvId(""); return; }
    api<{ environments: EnvRow[] }>("GET", `/api/v1/organisations/${orgId}/applications/${appId}/environments`).then((r) => {
      if (r.ok && r.data) {
        setEnvs(r.data.environments);
        setEnvId(r.data.environments[0]?.id ?? "");
      }
    });
  }, [orgId, appId]);

  async function createIntegrationAndMint(e: React.FormEvent) {
    e.preventDefault();
    setErr(""); setMsg(""); setBusy(true);
    try {
      const created = await api<{ id: string; name: string }>("POST", `/api/v1/organisations/${orgId}/integrations`, {
        application_id: appId,
        environment_id: envId,
        name: intName.trim() || `${selectedFw}-telemetry`,
        source_type: selectedFw,
        monitoring_mode: monitoringMode,
        daily_event_quota: Number(dailyQuota),
        low_risk_sample_rate: Number(sampleRate),
        retention_days: Number(retentionDays),
      });
      if (!created.ok || !created.data) { setErr(errMsg(created)); return; }
      setIntName("");
      if (stepUpCode.trim().length >= 6) {
        const st = await api("POST", "/api/v1/account/step-up", { method: "totp", code: stepUpCode.trim() });
        if (!st.ok) {
          setMsg(`Integration '${created.data.name}' created. Enter a valid 6-digit TOTP code to mint its scoped ingest credential.`);
          await load();
          return;
        }
        const cred = await api<{ token: string; key_prefix: string }>(
          "POST",
          `/api/v1/organisations/${orgId}/integrations/${created.data.id}/credentials`,
          { expires_in_days: 90 },
        );
        if (cred.ok && cred.data) {
          setMintedToken({ token: cred.data.token, key_prefix: cred.data.key_prefix, integrationId: created.data.id });
          setStepUpCode("");
          setMsg(`Integration '${created.data.name}' created and scoped credential minted (shown once below).`);
        } else {
          setErr(errMsg(cred));
        }
      } else {
        setMsg(`Integration '${created.data.name}' created. Complete TOTP step-up to mint a scoped key.`);
      }
      await load();
    } finally {
      setBusy(false);
    }
  }

  async function runConnectivityTest(id: string) {
    setErr(""); setMsg("");
    const r = await api<{ accepted: number; receipts?: { id: string }[] }>(
      "POST",
      `/api/v1/organisations/${orgId}/integrations/${id}/test-event`,
      {},
    );
    if (r.ok) {
      setMsg(`Synthetic connectivity heartbeat accepted (receipt ${r.data?.receipts?.[0]?.id?.slice(0, 8) ?? "ok"}). Integration health updated.`);
      await load();
    } else {
      setErr(errMsg(r));
    }
  }

  async function runHealthCheck(id: string) {
    setErr(""); setMsg("");
    const r = await api<{ state: string; alerted: boolean }>(
      "POST",
      `/api/v1/organisations/${orgId}/integrations/${id}/health-check`,
      { stale_after_minutes: 1440 },
    );
    if (r.ok && r.data) {
      setMsg(`Health evaluated: ${r.data.state}${r.data.alerted ? " (stale alert queued)" : ""}.`);
      await load();
    } else {
      setErr(errMsg(r));
    }
  }

  function copyText(label: string, text: string) {
    navigator.clipboard?.writeText(text).then(() => {
      setCopied(label);
      setTimeout(() => setCopied(""), 1800);
    }).catch(() => {});
  }

  const activeTpl = templates.find((t) => t.id === selectedFw) ?? templates[0];
  const appNameMap = new Map(apps.map((a) => [a.id, a.name]));

  return (
    <AppShell orgId={orgId} orgName={orgName} role={role}>
      <PageHeader
        breadcrumbs={[{ label: "Overview", href: `/app/${orgId}` }, { label: "Integrations" }]}
        title="Integrations & Telemetry Setup Wizard"
        subtitle={<>Connect Node.js/Express, Next.js, Java Spring Boot, Python FastAPI, Django, or REST services using scoped, non-blocking HTTPS ingestion. Endpoint: <code>{endpoint || "/api/v1/ingest/events"}</code></>}
      />

      {msg && <StatusBanner tone="success" role="status">{msg}</StatusBanner>}
      {err && <StatusBanner tone="error" role="alert">{err}</StatusBanner>}

      <section className="card" style={{ padding: 18, marginBottom: 18 }}>
        <h2 style={{ marginTop: 0 }}>1. Integration Setup Wizard</h2>
        <div className="row" style={{ flexWrap: "wrap", gap: 8, marginBottom: 14 }}>
          {templates.map((t) => (
            <button
              key={t.id}
              type="button"
              className={selectedFw === t.id ? "" : "sec"}
              onClick={() => setSelectedFw(t.id)}
            >
              {t.name}
            </button>
          ))}
        </div>

        <form onSubmit={createIntegrationAndMint} className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: 12, marginBottom: 14 }}>
          <div>
            <label htmlFor="wiz-app">Application</label>
            <select id="wiz-app" value={appId} onChange={(e) => setAppId(e.target.value)} required>
              {apps.length === 0 && <option value="">Register an application in Overview first</option>}
              {apps.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.criticality})</option>)}
            </select>
          </div>
          <div>
            <label htmlFor="wiz-env">Environment</label>
            <select id="wiz-env" value={envId} onChange={(e) => setEnvId(e.target.value)} required>
              {envs.length === 0 && <option value="">Create an environment first</option>}
              {envs.map((ev) => <option key={ev.id} value={ev.id}>{ev.name} ({ev.type})</option>)}
            </select>
          </div>
          <div>
            <label htmlFor="wiz-name">Integration Name</label>
            <input id="wiz-name" value={intName} onChange={(e) => setIntName(e.target.value)} placeholder={`${selectedFw}-staging-telemetry`} />
          </div>
          <div>
            <label htmlFor="wiz-mode">Monitoring Mode</label>
            <select id="wiz-mode" value={monitoringMode} onChange={(e) => setMonitoringMode(e.target.value as any)}>
              <option value="TEST">TEST (optional test-account allowlist)</option>
              <option value="STAGING">STAGING (all app users, pseudonymised)</option>
              <option value="PRODUCTION" disabled={!prodEnabled}>
                {prodEnabled ? "PRODUCTION (all app users)" : "PRODUCTION (disabled in hosted beta)"}
              </option>
            </select>
          </div>
          <div>
            <label htmlFor="wiz-quota">Daily App Quota</label>
            <input id="wiz-quota" type="number" min={10} max={1000000} value={dailyQuota} onChange={(e) => setDailyQuota(Number(e.target.value))} />
          </div>
          <div>
            <label htmlFor="wiz-sample">Low-Risk Sample Rate (0–1)</label>
            <input id="wiz-sample" type="number" step="0.1" min={0} max={1} value={sampleRate} onChange={(e) => setSampleRate(Number(e.target.value))} />
          </div>
          <div>
            <label htmlFor="wiz-ret">Retention (days)</label>
            <input id="wiz-ret" type="number" min={7} max={365} value={retentionDays} onChange={(e) => setRetentionDays(Number(e.target.value))} />
          </div>
          <div>
            <label htmlFor="wiz-totp">6-Digit TOTP (optional to mint key now)</label>
            <input id="wiz-totp" value={stepUpCode} onChange={(e) => setStepUpCode(e.target.value)} placeholder="123456" inputMode="numeric" maxLength={6} />
          </div>
          <div style={{ display: "flex", alignItems: "flex-end" }}>
            <button type="submit" disabled={busy || !appId || !envId} style={{ width: "100%" }}>
              {busy ? "Creating..." : "Create Integration"}
            </button>
          </div>
        </form>

        {mintedToken && (
          <div className="card" style={{ padding: 12, marginBottom: 14, borderColor: "var(--acc)" }}>
            <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
              <strong>Scoped Ingest Key (shown once — prefix <code>{mintedToken.key_prefix}</code>)</strong>
              <div className="row" style={{ gap: 8 }}>
                <button type="button" className="sec" onClick={() => copyText("key", mintedToken.token)}>
                  {copied === "key" ? "Copied!" : "Copy Key"}
                </button>
                <button type="button" className="sec" onClick={() => void runConnectivityTest(mintedToken.integrationId)}>
                  Send Connectivity Test
                </button>
              </div>
            </div>
            <pre style={{ margin: "8px 0 0", overflowX: "auto", fontSize: 12 }}><code>{mintedToken.token}</code></pre>
          </div>
        )}

        {activeTpl && (
          <div>
            <p className="mut" style={{ marginBottom: 8 }}>
              <strong>{activeTpl.name}</strong> ({activeTpl.language}) — {activeTpl.description} {activeTpl.installNote}
            </p>
            <div className="grid2" style={{ gap: 12, marginBottom: 12 }}>
              <div className="card" style={{ padding: 12 }}>
                <strong style={{ fontSize: 13 }}>Monitored Automatically (Middleware)</strong>
                <ul style={{ margin: "6px 0 0", paddingLeft: 18, fontSize: 12.5 }}>
                  {(activeTpl.automaticallyMonitored ?? []).map((item, idx) => <li key={idx}>{item}</li>)}
                </ul>
              </div>
              <div className="card" style={{ padding: 12 }}>
                <strong style={{ fontSize: 13 }}>Requires Application-Specific Instrumentation</strong>
                <ul style={{ margin: "6px 0 0", paddingLeft: 18, fontSize: 12.5 }}>
                  {(activeTpl.requiresAppInstrumentation ?? []).map((item, idx) => <li key={idx}>{item}</li>)}
                </ul>
              </div>
            </div>
            <p className="mut" style={{ fontSize: 12, marginBottom: 10 }}>
              <strong>Privacy &amp; Identity:</strong> Users do not need to be manually registered in Sentinel. Derive stable, app-scoped pseudonymous actor IDs locally with <code>SENTINEL_ACTOR_HMAC_KEY</code> (<code>usr_&lt;hmac&gt;</code>). Never transmit passwords, raw emails, JWTs, cookies, or file contents. <code>SENTINEL_TEST_EMAIL</code> is no longer required.
            </p>
            <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
              <strong style={{ fontSize: 13 }}>Environment Variables</strong>
              <button type="button" className="sec" onClick={() => copyText("env", activeTpl.envSnippet)}>
                {copied === "env" ? "Copied!" : "Copy .env"}
              </button>
            </div>
            <pre style={{ padding: 10, borderRadius: 8, overflowX: "auto", fontSize: 12, background: "var(--elev)" }}>
              <code>{activeTpl.envSnippet}</code>
            </pre>

            <div className="row" style={{ justifyContent: "space-between", alignItems: "center", margin: "10px 0 4px" }}>
              <strong style={{ fontSize: 13 }}>Reusable Non-Blocking Integration Code</strong>
              <button type="button" className="sec" onClick={() => copyText("code", activeTpl.codeSnippet)}>
                {copied === "code" ? "Copied!" : "Copy Code"}
              </button>
            </div>
            <pre style={{ padding: 12, borderRadius: 8, overflowX: "auto", fontSize: 12, background: "var(--elev)", maxHeight: 320 }}>
              <code>{activeTpl.codeSnippet}</code>
            </pre>
          </div>
        )}
      </section>

      <section className="card" style={{ padding: 18, marginBottom: 18 }}>
        <h2 style={{ marginTop: 0 }}>2. Integration Health &amp; Delivery Diagnostics ({integrations.length})</h2>
        {integrations.length === 0 ? (
          <p className="mut">No integrations registered yet. Use the wizard above to connect your first application.</p>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Application</th>
                  <th>Framework</th>
                  <th>Health</th>
                  <th>Accepted</th>
                  <th>Rejected</th>
                  <th>Last Event</th>
                  <th>Diagnostics</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {integrations.map((it) => (
                  <tr key={it.id}>
                    <td><strong>{it.name}</strong></td>
                    <td>{appNameMap.get(it.application_id) ?? it.application_id.slice(0, 8)}</td>
                    <td><code>{it.source_type}</code></td>
                    <td><span className="badge">{it.health_state || "awaiting_events"}</span></td>
                    <td>{it.events_accepted ?? 0}</td>
                    <td style={{ color: (it.events_rejected ?? 0) > 0 ? "var(--bad)" : undefined }}>{it.events_rejected ?? 0}</td>
                    <td style={{ fontSize: 12 }}>
                      {it.last_event_type ? <code>{it.last_event_type}</code> : <span className="mut">—</span>}
                      {it.last_receipt_at && <div className="mut">{new Date(it.last_receipt_at).toLocaleString()}</div>}
                    </td>
                    <td style={{ fontSize: 12, maxWidth: 220 }}>
                      {it.last_rejection_reason ? <span className="err">{it.last_rejection_reason}</span> : <span className="mut">No delivery errors</span>}
                    </td>
                    <td>
                      <div className="row" style={{ gap: 6 }}>
                        <button type="button" className="sec" onClick={() => void runConnectivityTest(it.id)}>Test</button>
                        <button type="button" className="sec" onClick={() => void runHealthCheck(it.id)}>Check</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card" style={{ padding: 18 }}>
        <h2 style={{ marginTop: 0 }}>3. Supported Security Telemetry Events</h2>
        <p className="mut">Never transmit passwords, JWTs, session cookies, or private file contents. Sensitive keys are automatically redacted on ingest.</p>
        {catalog.map((grp) => (
          <details key={grp.category} open={grp.category === "API Security"} style={{ marginBottom: 10 }}>
            <summary style={{ cursor: "pointer", fontWeight: 600, padding: "6px 0" }}>{grp.category} ({grp.events.length})</summary>
            <table>
              <thead><tr><th>Event Type</th><th>Description</th><th>Recommended Metadata Attributes</th></tr></thead>
              <tbody>
                {grp.events.map((ev) => (
                  <tr key={ev.type}>
                    <td><code>{ev.type}</code></td>
                    <td>{ev.description}</td>
                    <td className="mut" style={{ fontSize: 12 }}>{ev.exampleAttributes}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>
        ))}
      </section>
    </AppShell>
  );
}
