"use client";
import { use, useCallback, useEffect, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  Gavel,
  Laptop,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Wifi,
  WifiOff,
} from "lucide-react";
import { AppShell } from "../../../../components/AppShell";
import { FleetPanel } from "../../../../components/FleetPanel";
import { api } from "../../../../lib/api";
import {
  CodeBlock,
  EmptyState,
  LoadingSkeleton,
  MetricCard,
  PageHeader,
  SeverityBadge,
  StatusBadge,
  StatusBanner,
} from "../../../../components/ui/Primitives";

interface EndpointDevice {
  id: string;
  hostname: string;
  display_name: string;
  os_family: "macos" | "linux" | "windows";
  os_version: string | null;
  architecture: string | null;
  hardware_model: string | null;
  agent_version: string | null;
  status: string;
  last_heartbeat_at: string | null;
  capabilities: Record<string, unknown>;
  blind_spots: string[];
}

interface EndpointFinding {
  id: string;
  device_id: string;
  hostname: string;
  device_name: string;
  category: string;
  check_code: string;
  advisory_id: string | null;
  title: string;
  severity: string;
  confidence: string;
  status: string;
  evidence: Record<string, unknown>;
  remediation: string | null;
  mitre_attack_ref: string | null;
  feed_updated_at: string | null;
  last_observed_at: string;
}

interface EndpointEvent {
  id: string;
  device_id: string;
  hostname: string;
  event_type: string;
  severity: string;
  summary: string;
  occurred_at: string;
}

interface EndpointResponse {
  id: string;
  device_id: string;
  hostname: string;
  action: string;
  target_ref: string;
  dry_run_preview: string;
  execution_mode: string;
  status: string;
  proposer_kind: string;
  created_at: string;
}

interface OverviewPayload {
  summary: {
    total_devices: number;
    active_devices: number;
    offline_devices: number;
    open_findings: number;
    critical_or_high_findings: number;
    pending_responses: number;
    listening_ports?: number;
    active_connections?: number;
    software_packages?: number;
  };
  devices: EndpointDevice[];
  findings: EndpointFinding[];
  recent_events: EndpointEvent[];
  response_proposals: EndpointResponse[];
  latest_ports?: Array<{ hostname: string; protocol: string; port: number; bind_address: string; bind_scope: string; process_name?: string; pid?: number | null }>;
  latest_connections?: Array<{ hostname: string; protocol: string; state: string; local_endpoint: string; remote_endpoint: string; is_loopback?: boolean; process_name?: string; pid?: number | null }>;
  latest_processes?: Array<{ hostname: string; pid?: number; name: string; executable_path?: string; privilege_level?: string; cpu_pct?: number; mem_pct?: number }>;
  software_inventory?: Array<{ id: string; hostname: string; package_name: string; installed_version: string; ecosystem: string; last_seen_at: string }>;
  ingest_endpoint: string;
}

type Tab = "devices" | "findings" | "network" | "processes" | "software" | "responses" | "events";

function errMsg(r: { data?: unknown }, fallback: string): string {
  const e = (r.data as { error?: { message?: string } } | null)?.error?.message;
  return e || fallback;
}

export default function EndpointsPage({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params);
  const [data, setData] = useState<OverviewPayload | null>(null);
  const [tab, setTab] = useState<Tab>("devices");
  const [categoryFilter, setCategoryFilter] = useState<string>("all");
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  // Enrollment form
  const [hostname, setHostname] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [osFamily, setOsFamily] = useState<"macos" | "linux" | "windows">("macos");
  const [attested, setAttested] = useState(false);
  const [mintedCred, setMintedCred] = useState<{ deviceId: string; hostname: string; raw_key: string; key_prefix: string; rotated?: boolean; revoked_count?: number } | null>(null);

  // Proposal form
  const [propDeviceId, setPropDeviceId] = useState("");
  const [propAction, setPropAction] = useState("review_service");
  const [propTarget, setPropTarget] = useState("");
  const [propMode, setPropMode] = useState<"recommendation_only" | "synthetic_lab">("recommendation_only");

  const load = useCallback(async () => {
    setLoading(true);
    setErr("");
    const r = await api<OverviewPayload>("GET", `/api/v1/organisations/${orgId}/endpoint/overview`);
    if (r.ok && r.data) {
      setData(r.data);
      if (!propDeviceId && r.data.devices[0]) setPropDeviceId(r.data.devices[0].id);
    } else {
      setErr(errMsg(r, "Failed to load endpoint security overview"));
    }
    setLoading(false);
  }, [orgId, propDeviceId]);

  useEffect(() => { void load(); }, [load]);

  async function enroll(e: React.FormEvent) {
    e.preventDefault();
    setErr("");
    setMsg("");
    const r = await api<EndpointDevice>("POST", `/api/v1/organisations/${orgId}/endpoint/devices`, {
      hostname: hostname.trim(),
      display_name: displayName.trim() || hostname.trim(),
      os_family: osFamily,
      ownership_attested: attested,
    });
    if (!r.ok || !r.data) {
      setErr(errMsg(r, "Device enrollment failed"));
      return;
    }
    setHostname("");
    setDisplayName("");
    setMsg(`Enrolled device '${r.data.display_name}'. Mint a scoped device credential below to connect the local agent.`);
    await load();
  }

  async function mintCredential(dev: EndpointDevice) {
    setErr("");
    setMsg("");
    const r = await api<{ raw_key: string; key_prefix: string }>(
      "POST",
      `/api/v1/organisations/${orgId}/endpoint/devices/${dev.id}/credentials`,
      { expires_in_days: 90 },
    );
    if (!r.ok || !r.data) {
      setErr(errMsg(r, "Failed to mint device credential (requires MFA for privileged roles)"));
      return;
    }
    setMintedCred({ deviceId: dev.id, hostname: dev.hostname, raw_key: r.data.raw_key, key_prefix: r.data.key_prefix });
  }

  async function rotateCredential(dev: EndpointDevice) {
    setErr("");
    setMsg("");
    const r = await api<{ raw_key: string; key_prefix: string; revoked_count?: number }>(
      "POST",
      `/api/v1/organisations/${orgId}/endpoint/devices/${dev.id}/credentials/rotate`,
      { expires_in_days: 90 },
    );
    if (!r.ok || !r.data) {
      setErr(errMsg(r, "Failed to rotate device credential (requires MFA for privileged roles)"));
      return;
    }
    setMintedCred({
      deviceId: dev.id,
      hostname: dev.hostname,
      raw_key: r.data.raw_key,
      key_prefix: r.data.key_prefix,
      rotated: true,
      revoked_count: r.data.revoked_count,
    });
    setMsg(`Rotated credential for '${dev.display_name}' (${r.data.revoked_count ?? 0} previous key(s) revoked).`);
  }

  async function toggleStatus(dev: EndpointDevice) {
    const next = dev.status === "paused" ? "active" : "paused";
    const r = await api("PATCH", `/api/v1/organisations/${orgId}/endpoint/devices/${dev.id}/status`, { status: next });
    if (!r.ok) setErr(errMsg(r, "Status update failed"));
    else { setMsg(`Device '${dev.display_name}' marked ${next}.`); await load(); }
  }

  async function revokeDevice(dev: EndpointDevice) {
    const r = await api("POST", `/api/v1/organisations/${orgId}/endpoint/devices/${dev.id}/revoke`, {});
    if (!r.ok) setErr(errMsg(r, "Revocation failed"));
    else { setMsg(`Revoked device '${dev.display_name}' and all active credentials.`); await load(); }
  }

  async function checkAvailability() {
    setErr("");
    const r = await api<{ checked: number }>("POST", `/api/v1/organisations/${orgId}/endpoint/devices/check-availability`, { stale_minutes: 15 });
    if (!r.ok) setErr(errMsg(r, "Availability check failed"));
    else { setMsg(`Availability check complete: ${r.data?.checked ?? 0} overdue device(s) flagged.`); await load(); }
  }

  async function runOsvCheck(dev: EndpointDevice) {
    setErr("");
    setMsg(`Checking software inventory for ${dev.display_name} against free OSV feed...`);
    const r = await api<{ feed_status: string; vulnerabilities_found: number | null; note: string }>(
      "POST",
      `/api/v1/organisations/${orgId}/endpoint/devices/${dev.id}/osv-check`,
      {},
    );
    if (!r.ok || !r.data) setErr(errMsg(r, "OSV check failed"));
    else {
      setMsg(`[${r.data.feed_status}] ${r.data.note} (Matches: ${r.data.vulnerabilities_found ?? "unknown"})`);
      await load();
    }
  }

  async function approvePortBaseline(f: EndpointFinding) {
    const port = Number(f.evidence?.port);
    const protocol = f.evidence?.protocol === "udp" ? "udp" : "tcp";
    const bindScope =
      f.evidence?.bind_scope === "all_interfaces" || f.evidence?.bind_scope === "specific_interface"
        ? f.evidence.bind_scope
        : "loopback";
    const r = await api("POST", `/api/v1/organisations/${orgId}/endpoint/devices/${f.device_id}/port-baselines`, {
      protocol,
      port,
      process_name: typeof f.evidence?.process_name === "string" ? f.evidence.process_name : undefined,
      bind_scope: bindScope,
      notes: "Approved from Endpoints dashboard",
    });
    if (!r.ok) setErr(errMsg(r, "Failed to approve port baseline"));
    else { setMsg(`Approved ${protocol.toUpperCase()}/${port} to baseline and resolved finding.`); await load(); }
  }

  async function updateFinding(findingId: string, status: string) {
    const r = await api("PATCH", `/api/v1/organisations/${orgId}/endpoint/findings/${findingId}`, { status });
    if (!r.ok) setErr(errMsg(r, "Failed to update finding"));
    else { setMsg(`Finding marked ${status}.`); await load(); }
  }

  async function submitProposal(e: React.FormEvent) {
    e.preventDefault();
    setErr("");
    setMsg("");
    const r = await api<{ status: string; separation_of_duties_note?: string }>(
      "POST",
      `/api/v1/organisations/${orgId}/endpoint/responses`,
      {
        device_id: propDeviceId,
        action: propAction,
        target_ref: propTarget.trim(),
        execution_mode: propMode,
      },
    );
    if (!r.ok || !r.data) setErr(errMsg(r, "Failed to create proposal"));
    else {
      setPropTarget("");
      setMsg(`Response proposal created (${r.data.status}). ${r.data.separation_of_duties_note ?? ""}`);
      await load();
    }
  }

  async function decideProposal(id: string, decision: "approve" | "reject") {
    setErr("");
    const r = await api("POST", `/api/v1/organisations/${orgId}/endpoint/responses/${id}/${decision}`, {});
    if (!r.ok) setErr(errMsg(r, `Failed to ${decision} proposal`));
    else { setMsg(`Proposal ${decision}d.`); await load(); }
  }

  const filteredFindings = (data?.findings ?? []).filter((f) => categoryFilter === "all" || f.category === categoryFilter);

  return (
    <AppShell orgId={orgId}>
      <PageHeader
        breadcrumbs={[{ label: "Overview", href: `/app/${orgId}` }, { label: "Endpoints & Devices" }]}
        title="Endpoints & Devices"
        subtitle="Local-first endpoint monitoring: listening ports, active TCP connections, process snapshots, File Integrity Monitoring, OS security posture, and governed response proposals."
        actions={
          <div className="btn-group">
            <button type="button" className="sec" onClick={checkAvailability}>
              <RefreshCw size={14} aria-hidden="true" />
              <span>Check Offline Agents</span>
            </button>
            <Link href={`/app/${orgId}/copilot`} className="btn">
              <Sparkles size={14} aria-hidden="true" />
              <span>Ask AI Analyst</span>
            </Link>
          </div>
        }
      />

      {err && <StatusBanner tone="error" role="alert">{err}</StatusBanner>}
      {msg && <StatusBanner tone="success" role="status">{msg}</StatusBanner>}

      <div className="kpi-grid">
        <MetricCard label="Enrolled Devices" value={data?.summary.total_devices ?? 0} icon={<Laptop size={14} />} />
        <MetricCard label="Active Online" value={data?.summary.active_devices ?? 0} icon={<Wifi size={14} />} tone="accent" />
        <MetricCard label="Offline / Overdue" value={data?.summary.offline_devices ?? 0} icon={<WifiOff size={14} />} tone={(data?.summary.offline_devices ?? 0) > 0 ? "warn" : "default"} />
        <MetricCard label="Open Findings" value={data?.summary.open_findings ?? 0} icon={<ShieldAlert size={14} />} />
        <MetricCard label="High / Critical" value={data?.summary.critical_or_high_findings ?? 0} icon={<AlertTriangle size={14} />} tone={(data?.summary.critical_or_high_findings ?? 0) > 0 ? "high" : "default"} />
        <MetricCard label="Pending Approvals" value={data?.summary.pending_responses ?? 0} icon={<Gavel size={14} />} />
      </div>

      <div className="tabs" role="tablist" aria-label="Endpoint security sections">
        {(["devices", "findings", "network", "processes", "software", "responses", "events"] as Tab[]).map((t) => (
          <button key={t} type="button" role="tab" aria-selected={tab === t} className={`tab-btn${tab === t ? " active" : ""}`} onClick={() => setTab(t)}>
            {t === "devices" ? `Devices (${data?.devices.length ?? 0})` :
             t === "findings" ? `Findings (${data?.findings.length ?? 0})` :
             t === "network" ? `Ports & Connections (${(data?.latest_ports?.length ?? 0)}/${(data?.latest_connections?.length ?? 0)})` :
             t === "processes" ? `Processes (${data?.latest_processes?.length ?? 0})` :
             t === "software" ? `Software (${data?.software_inventory?.length ?? 0})` :
             t === "responses" ? `Safe Responses (${data?.response_proposals.length ?? 0})` :
             `Telemetry Feed (${data?.recent_events.length ?? 0})`}
          </button>
        ))}
      </div>

      {mintedCred && (
        <div className="card" style={{ borderColor: "var(--acc-border)", marginBottom: 16 }}>
          <div className="card-title-row">
            <h3>
              {mintedCred.rotated ? "Rotated" : "One-Time"} Device Credential — {mintedCred.hostname}
            </h3>
            <button type="button" className="sec btn-sm" onClick={() => setMintedCred(null)}>Dismiss Secret</button>
          </div>
          <p className="sub" style={{ marginBottom: 8 }}>
            {mintedCred.rotated
              ? `Previous active key(s) revoked (${mintedCred.revoked_count ?? 0}). Update your local agent with the rotated token below:`
              : <>Save this credential now; it is scoped strictly to <code>device:ingest</code> for this device and will not be shown again.</>}
          </p>
          <CodeBlock
            label={mintedCred.rotated ? "Rotate Local Agent Token" : "Native Agent Enrollment Commands"}
            code={
              mintedCred.rotated
                ? `python3 agents/sentinel-agent/sentinel_agent.py rotate-token \\\n  --token ${mintedCred.raw_key}\n\npython3 agents/sentinel-agent/sentinel_agent.py once`
                : `python3 agents/sentinel-agent/sentinel_agent.py enroll \\\n  --api-url ${data?.ingest_endpoint ?? "http://127.0.0.1:4000/api/v1/endpoint/ingest"} \\\n  --device-id ${mintedCred.deviceId} \\\n  --token ${mintedCred.raw_key}\n\npython3 agents/sentinel-agent/sentinel_agent.py once`
            }
          />
        </div>
      )}

      {loading && !data ? (
        <LoadingSkeleton variant="page" />
      ) : tab === "devices" ? (
        <div className="grid2">
          <div className="card">
            <h2 style={{ marginTop: 0 }}>Enroll Authorized Device</h2>
            <p className="sub">Only enroll personal machines, development laptops, or servers you own or are explicitly authorized to monitor.</p>
            <form onSubmit={enroll} style={{ display: "grid", gap: 10 }}>
              <label>
                Hostname
                <input required value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="ritik-macbook-air.local" />
              </label>
              <label>
                Display Name
                <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="MacBook Air M2 (Primary Dev)" />
              </label>
              <label>
                Operating System
                <select value={osFamily} onChange={(e) => setOsFamily(e.target.value as "macos" | "linux" | "windows")}>
                  <option value="macos">macOS (Verified on Apple Silicon M2)</option>
                  <option value="linux">Linux / Ubuntu (Collector implemented — requires Linux test)</option>
                  <option value="windows">Windows 11 (Collector scaffold — requires Windows test)</option>
                </select>
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <input type="checkbox" checked={attested} onChange={(e) => setAttested(e.target.checked)} style={{ width: "auto" }} />
                <span>I own this device or have explicit authorization to monitor it.</span>
              </label>
              <button type="submit" disabled={!attested || !hostname.trim()}>Enroll Device</button>
            </form>
          </div>

          <div className="card">
            <h2 style={{ marginTop: 0 }}>Enrolled Devices</h2>
            {(data?.devices.length ?? 0) === 0 ? (
              <p className="sub">No devices enrolled yet. Enroll your local machine on the left to start offline-capable endpoint monitoring.</p>
            ) : (
              <div style={{ display: "grid", gap: 12 }}>
                {data!.devices.map((d) => (
                  <div key={d.id} style={{ border: "1px solid var(--border, #2a3342)", borderRadius: 8, padding: 12 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                      <strong>{d.display_name}</strong>
                      <span className="badge">{d.status}</span>
                    </div>
                    <div className="sub" style={{ fontSize: 12, marginTop: 4 }}>
                      {d.hostname} · {d.os_family} {d.os_version ?? ""} {d.architecture ?? ""} {d.hardware_model ? `(${d.hardware_model})` : ""}
                    </div>
                    <div className="sub" style={{ fontSize: 12 }}>
                      Last heartbeat: {d.last_heartbeat_at ? new Date(d.last_heartbeat_at).toLocaleString() : "Awaiting first agent check-in"}
                    </div>
                    {Array.isArray(d.blind_spots) && d.blind_spots.length > 0 && (
                      <details style={{ marginTop: 6, fontSize: 12 }}>
                        <summary>Monitoring blind spots & permissions ({d.blind_spots.length})</summary>
                        <ul style={{ margin: "4px 0 0 16px" }}>
                          {d.blind_spots.map((b, i) => <li key={i}>{b}</li>)}
                        </ul>
                      </details>
                    )}
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 10 }}>
                      <button className="sec" onClick={() => mintCredential(d)}>Mint Agent Key</button>
                      {d.status !== "revoked" && <button className="sec" onClick={() => rotateCredential(d)}>Rotate Key</button>}
                      <button className="sec" onClick={() => runOsvCheck(d)}>Check OSV Packages</button>
                      <button className="sec" onClick={() => toggleStatus(d)}>{d.status === "paused" ? "Resume" : "Pause"}</button>
                      {d.status !== "revoked" && <button className="sec" onClick={() => revokeDevice(d)}>Revoke</button>}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="card" style={{ gridColumn: "1 / -1" }}>
            <div className="card-title-row">
              <h2 style={{ margin: 0 }}>Persistent Background Monitoring &amp; Local Notifications (v3.2)</h2>
              <span className="badge badge-info">Opt-In User Login Session</span>
            </div>
            <p className="sub" style={{ marginBottom: 12 }}>
              Background persistence runs <strong>only while your user account is logged in</strong> (macOS <code>launchd</code> LaunchAgent, Linux <code>systemd --user</code>, or Windows per-user Task). Pre-login system daemons and privileged components are never installed automatically.
            </p>
            <div className="grid2">
              <CodeBlock
                label="Opt-in Background Service Lifecycle"
                code={`# Preview template without installing:\npython3 agents/sentinel-agent/sentinel_agent.py service-template\n\n# Install login-session service (explicit consent required):\npython3 agents/sentinel-agent/sentinel_agent.py service-install --authorize --interval 60\n\n# Manual lifecycle controls:\npython3 agents/sentinel-agent/sentinel_agent.py start   # or stop | restart | pause | resume | status\npython3 agents/sentinel-agent/sentinel_agent.py service-uninstall`}
              />
              <CodeBlock
                label="Local Notifications, Quiet Hours & Summaries"
                code={`# Configure quiet hours & duplicate suppression (1h default):\npython3 agents/sentinel-agent/sentinel_agent.py notify-config \\\n  --min-severity medium --dedup-seconds 3600 \\\n  --quiet-start 22:00 --quiet-end 07:00\n\n# Inspect / acknowledge alerts & print weekly summary:\npython3 agents/sentinel-agent/sentinel_agent.py notify-list --unacked\npython3 agents/sentinel-agent/sentinel_agent.py notify-ack --all\npython3 agents/sentinel-agent/sentinel_agent.py summary --period weekly`}
              />
            </div>
          </div>
        </div>
      ) : tab === "findings" ? (
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8, marginBottom: 12 }}>
            <h2 style={{ margin: 0 }}>Endpoint Findings</h2>
            <select value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)} style={{ width: "auto" }}>
              <option value="all">All Categories</option>
              <option value="port">Listening Ports</option>
              <option value="process">Processes</option>
              <option value="fim">File Integrity (FIM)</option>
              <option value="config">OS Security Config</option>
              <option value="vulnerability">OS / Package Vulns</option>
              <option value="availability">Agent Availability</option>
            </select>
          </div>
          {filteredFindings.length === 0 ? (
            <p className="sub">No endpoint findings match this filter.</p>
          ) : (
            <div style={{ display: "grid", gap: 10 }}>
              {filteredFindings.map((f) => (
                <div key={f.id} style={{ border: "1px solid var(--border, #2a3342)", borderRadius: 8, padding: 12 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                    <div>
                      <span className="badge" style={{ marginRight: 6 }}>{f.severity.toUpperCase()}</span>
                      <span className="badge" style={{ marginRight: 6 }}>{f.category}</span>
                      {f.mitre_attack_ref && <span className="badge" style={{ marginRight: 6 }}>{f.mitre_attack_ref}</span>}
                      <strong>{f.title}</strong>
                    </div>
                    <span className="badge">{f.status}</span>
                  </div>
                  <div className="sub" style={{ fontSize: 12, marginTop: 4 }}>
                    Device: {f.device_name} ({f.hostname}) · Confidence: {f.confidence} · Last observed: {new Date(f.last_observed_at).toLocaleString()}
                    {f.feed_updated_at && ` · Feed updated: ${new Date(f.feed_updated_at).toLocaleString()}`}
                  </div>
                  {f.remediation && <p style={{ fontSize: 13, margin: "6px 0" }}>{f.remediation}</p>}
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    {f.category === "port" && f.status === "open" && (
                      <button onClick={() => approvePortBaseline(f)}>Approve Port to Baseline</button>
                    )}
                    {f.status !== "acknowledged" && <button className="sec" onClick={() => updateFinding(f.id, "acknowledged")}>Acknowledge</button>}
                    {f.status !== "resolved" && <button className="sec" onClick={() => updateFinding(f.id, "resolved")}>Mark Resolved</button>}
                    {f.status !== "false_positive" && <button className="sec" onClick={() => updateFinding(f.id, "false_positive")}>False Positive</button>}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : tab === "network" ? (
        <div className="grid2">
          <div className="card">
            <h2 style={{ marginTop: 0 }}>Listening Ports ({data?.latest_ports?.length ?? 0})</h2>
            <p className="sub">Observed listening sockets from the latest agent snapshot. An open port is not automatically a vulnerability.</p>
            {(data?.latest_ports?.length ?? 0) === 0 ? (
              <p className="sub">No listening port snapshots reported yet.</p>
            ) : (
              <div style={{ display: "grid", gap: 6, maxHeight: 420, overflowY: "auto" }}>
                {data!.latest_ports!.map((p, i) => (
                  <div key={i} style={{ borderBottom: "1px solid var(--border, #2a3342)", paddingBottom: 6, fontSize: 13 }}>
                    <span className="badge" style={{ marginRight: 6 }}>{p.protocol.toUpperCase()}/{p.port}</span>
                    <span className="badge" style={{ marginRight: 6 }}>{p.bind_scope}</span>
                    <strong>{p.process_name ?? "unknown"}</strong> <span className="sub">({p.bind_address} · {p.hostname})</span>
                  </div>
                ))}
              </div>
            )}
          </div>
          <div className="card">
            <h2 style={{ marginTop: 0 }}>Active Network Connections ({data?.latest_connections?.length ?? 0})</h2>
            <p className="sub">Observed ESTABLISHED TCP connections for the current user (non-root safe).</p>
            {(data?.latest_connections?.length ?? 0) === 0 ? (
              <p className="sub">No active connection snapshots reported yet.</p>
            ) : (
              <div style={{ display: "grid", gap: 6, maxHeight: 420, overflowY: "auto" }}>
                {data!.latest_connections!.map((c, i) => (
                  <div key={i} style={{ borderBottom: "1px solid var(--border, #2a3342)", paddingBottom: 6, fontSize: 12 }}>
                    <span className="badge" style={{ marginRight: 6 }}>{c.is_loopback ? "loopback" : "external"}</span>
                    <strong>{c.process_name ?? "unknown"}</strong>: <code>{c.local_endpoint}</code> → <code>{c.remote_endpoint}</code>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      ) : tab === "processes" ? (
        <div className="card">
          <h2 style={{ marginTop: 0 }}>Process Snapshot ({data?.latest_processes?.length ?? 0})</h2>
          <p className="sub">Periodic process snapshots (never collects raw command lines or environment variables; short-lived processes between intervals may not appear).</p>
          {(data?.latest_processes?.length ?? 0) === 0 ? (
            <p className="sub">No process snapshots reported yet.</p>
          ) : (
            <div style={{ display: "grid", gap: 6, maxHeight: 480, overflowY: "auto" }}>
              {data!.latest_processes!.map((pr, i) => (
                <div key={i} style={{ borderBottom: "1px solid var(--border, #2a3342)", paddingBottom: 6, fontSize: 13 }}>
                  <span className="badge" style={{ marginRight: 6 }}>{pr.privilege_level ?? "user"}</span>
                  <strong>{pr.name}</strong> (PID {pr.pid ?? "?"}) · CPU {pr.cpu_pct ?? 0}% · MEM {pr.mem_pct ?? 0}%
                  <div className="sub" style={{ fontSize: 11 }}>{pr.executable_path ?? "unknown"} · {pr.hostname}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : tab === "software" ? (
        <div className="card">
          <h2 style={{ marginTop: 0 }}>Installed Software Inventory ({data?.software_inventory?.length ?? 0})</h2>
          <p className="sub">Packages reported by enrolled devices. Use <strong>Check OSV Packages</strong> on the Devices tab to query free public OSV advisories (stale/offline feeds never report &ldquo;0 vulnerabilities&rdquo;).</p>
          {(data?.software_inventory?.length ?? 0) === 0 ? (
            <p className="sub">No software inventory reported yet.</p>
          ) : (
            <div style={{ display: "grid", gap: 6, maxHeight: 480, overflowY: "auto" }}>
              {data!.software_inventory!.map((s) => (
                <div key={s.id} style={{ borderBottom: "1px solid var(--border, #2a3342)", paddingBottom: 6, fontSize: 13 }}>
                  <span className="badge" style={{ marginRight: 6 }}>{s.ecosystem}</span>
                  <strong>{s.package_name}</strong> <code>{s.installed_version}</code> · <span className="sub">{s.hostname}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : tab === "responses" ? (
        <div className="grid2">
          <div className="card">
            <h2 style={{ marginTop: 0 }}>Propose Governed Endpoint Action</h2>
            <p className="sub">
              Default-deny policy: arbitrary shell commands are prohibited. Single-operator local workspaces stay in <code>recommendation_only</code> mode to preserve separation of duties.
            </p>
            <form onSubmit={submitProposal} style={{ display: "grid", gap: 10 }}>
              <label>
                Target Device
                <select value={propDeviceId} onChange={(e) => setPropDeviceId(e.target.value)} required>
                  <option value="">Select device...</option>
                  {(data?.devices ?? []).map((d) => <option key={d.id} value={d.id}>{d.display_name} ({d.hostname})</option>)}
                </select>
              </label>
              <label>
                Allowlisted Action
                <select value={propAction} onChange={(e) => setPropAction(e.target.value)}>
                  <option value="review_service">Review Listening Service (Recommendation)</option>
                  <option value="review_process">Review Process Snapshot (Recommendation)</option>
                  <option value="review_firewall">Review OS Firewall Config (Recommendation)</option>
                  <option value="update_package">Upgrade Vulnerable Package (Recommendation)</option>
                  <option value="review_file">Review FIM Change (Recommendation)</option>
                  <option value="restore_baseline">Restore Verified Baseline (Recommendation)</option>
                  <option value="lab_stop_test_process">Synthetic Lab: Stop Test Process (lab: prefix only)</option>
                  <option value="lab_quarantine_test_file">Synthetic Lab: Quarantine Test File (lab: prefix only)</option>
                </select>
              </label>
              <label>
                Execution Mode
                <select value={propMode} onChange={(e) => setPropMode(e.target.value as "recommendation_only" | "synthetic_lab")}>
                  <option value="recommendation_only">Recommendation Only (No Host Mutation)</option>
                  <option value="synthetic_lab">Synthetic Lab Only (Requires lab: Target Prefix)</option>
                </select>
              </label>
              <label>
                Target Reference
                <input required value={propTarget} onChange={(e) => setPropTarget(e.target.value)} placeholder="e.g. tcp:8080 or lab:test-proc-1" />
              </label>
              <button type="submit" disabled={!propDeviceId || !propTarget.trim()}>Create Proposal with Dry-Run Preview</button>
            </form>
          </div>
          <div className="card">
            <h2 style={{ marginTop: 0 }}>Response Proposals</h2>
            {(data?.response_proposals.length ?? 0) === 0 ? (
              <p className="sub">No endpoint response proposals yet.</p>
            ) : (
              <div style={{ display: "grid", gap: 10 }}>
                {data!.response_proposals.map((rp) => (
                  <div key={rp.id} style={{ border: "1px solid var(--border, #2a3342)", borderRadius: 8, padding: 12 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                      <strong>{rp.action} → {rp.target_ref}</strong>
                      <span className="badge">{rp.status}</span>
                    </div>
                    <div className="sub" style={{ fontSize: 12, marginTop: 4 }}>{rp.hostname} · Mode: {rp.execution_mode} · Proposer: {rp.proposer_kind}</div>
                    <pre style={{ fontSize: 11, whiteSpace: "pre-wrap", background: "rgba(0,0,0,0.2)", padding: 8, borderRadius: 6, marginTop: 6 }}>{rp.dry_run_preview}</pre>
                    {rp.status === "pending_approval" && (
                      <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
                        <button onClick={() => decideProposal(rp.id, "approve")}>Approve</button>
                        <button className="sec" onClick={() => decideProposal(rp.id, "reject")}>Reject</button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="card">
          <h2 style={{ marginTop: 0 }}>Recent Endpoint Telemetry</h2>
          {(data?.recent_events.length ?? 0) === 0 ? (
            <p className="sub">No endpoint telemetry received yet. Run <code>python3 agents/sentinel-agent/sentinel_agent.py once</code> after enrolling.</p>
          ) : (
            <div style={{ display: "grid", gap: 8 }}>
              {data!.recent_events.map((ev) => (
                <div key={ev.id} style={{ borderBottom: "1px solid var(--border, #2a3342)", paddingBottom: 8 }}>
                  <span className="badge" style={{ marginRight: 6 }}>{ev.severity}</span>
                  <code>{ev.event_type}</code> · <strong>{ev.hostname}</strong> · <span className="sub">{new Date(ev.occurred_at).toLocaleString()}</span>
                  <div style={{ fontSize: 13, marginTop: 2 }}>{ev.summary}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
      <FleetPanel orgId={orgId} />
    </AppShell>
  );
}
