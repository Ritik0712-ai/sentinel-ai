"use client";
import { useCallback, useEffect, useState } from "react";
import { api } from "../lib/api";
import { StatusBadge, StatusBanner } from "./ui/Primitives";

interface FleetDevice {
  id: string; display_name: string; hostname: string; os_family: string;
  agent_version: string | null; is_offline: boolean; open_findings: number;
  latest_doctor_score: number | null; latest_doctor_coverage: number | null;
  last_heartbeat_at: string | null;
}
interface FleetGroup { id: string; name: string; monitoring_interval_sec: number; offline_threshold_minutes: number; notify_min_severity: string; device_count: number; }
interface VersionRow { version: string; count: number; }

export function FleetPanel({ orgId }: { orgId: string }) {
  const [devices, setDevices] = useState<FleetDevice[]>([]);
  const [groups, setGroups] = useState<FleetGroup[]>([]);
  const [versions, setVersions] = useState<VersionRow[]>([]);
  const [osFilter, setOsFilter] = useState("");
  const [groupFilter, setGroupFilter] = useState("");
  const [gName, setGName] = useState("");
  const [gInterval, setGInterval] = useState(60);
  const [gSev, setGSev] = useState("medium");
  const [assignGroup, setAssignGroup] = useState("");
  const [assignDevice, setAssignDevice] = useState("");
  const [msg, setMsg] = useState<{ tone: "success" | "error"; text: string } | null>(null);

  const load = useCallback(async () => {
    const qs = new URLSearchParams();
    if (osFilter) qs.set("os_family", osFilter);
    if (groupFilter) qs.set("group_id", groupFilter);
    const r = await api("GET", `/api/v1/organisations/${orgId}/fleet/overview${qs.toString() ? `?${qs}` : ""}`);
    if (r.ok && r.data) {
      setDevices(r.data.devices ?? []);
      setGroups(r.data.groups ?? []);
      setVersions(r.data.agent_versions ?? []);
    }
  }, [orgId, osFilter, groupFilter]);

  useEffect(() => { void load(); }, [load]);

  async function createGroup(e: React.FormEvent) {
    e.preventDefault();
    const r = await api("POST", `/api/v1/organisations/${orgId}/fleet/groups`, {
      name: gName, monitoring_interval_sec: gInterval, notify_min_severity: gSev,
    });
    if (!r.ok) { setMsg({ tone: "error", text: (r.data as { error?: { message?: string } })?.error?.message ?? "Could not create group." }); return; }
    setGName("");
    setMsg({ tone: "success", text: "Device group & policy created." });
    await load();
  }

  async function assign() {
    if (!assignGroup || !assignDevice) return;
    const r = await api("POST", `/api/v1/organisations/${orgId}/fleet/groups/${assignGroup}/devices`, { device_id: assignDevice });
    if (r.ok) { setMsg({ tone: "success", text: "Device assigned to group." }); await load(); }
  }

  return (
    <section className="card" style={{ marginTop: 18 }}>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8, marginBottom: 12 }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 16 }}>Fleet Management, Groups &amp; Policies (M4.3)</h2>
          <p className="sub" style={{ margin: "2px 0 0", fontSize: 12.5 }}>Organize devices by group, filter by OS, track agent versions and offline hosts. Arbitrary remote command execution is permanently disabled.</p>
        </div>
        <div className="row" style={{ gap: 8 }}>
          <select aria-label="Filter fleet by OS" value={osFilter} onChange={(e) => setOsFilter(e.target.value)} style={{ width: "auto" }}>
            <option value="">All OS</option>
            <option value="macos">macOS</option>
            <option value="linux">Linux</option>
            <option value="windows">Windows</option>
          </select>
          <select aria-label="Filter fleet by group" value={groupFilter} onChange={(e) => setGroupFilter(e.target.value)} style={{ width: "auto" }}>
            <option value="">All groups</option>
            {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
          </select>
        </div>
      </div>

      {msg && <StatusBanner tone={msg.tone}>{msg.text}</StatusBanner>}

      <div className="grid2" style={{ gap: 14, marginBottom: 14 }}>
        <form onSubmit={createGroup} className="col" style={{ gap: 8, border: "1px solid var(--bd)", borderRadius: 8, padding: 12 }}>
          <strong style={{ fontSize: 13 }}>Create Device Group &amp; Policy</strong>
          <input placeholder="Group name (e.g. Engineering Laptops)" value={gName} onChange={(e) => setGName(e.target.value)} required />
          <div className="row" style={{ gap: 8 }}>
            <input type="number" min={30} max={3600} value={gInterval} onChange={(e) => setGInterval(Number(e.target.value))} aria-label="Interval seconds" />
            <select aria-label="Minimum notification severity" value={gSev} onChange={(e) => setGSev(e.target.value)}>
              <option value="low">Notify: low+</option>
              <option value="medium">Notify: medium+</option>
              <option value="high">Notify: high+</option>
              <option value="critical">Notify: critical</option>
            </select>
          </div>
          <button type="submit">Create Group</button>
        </form>

        <div className="col" style={{ gap: 8, border: "1px solid var(--bd)", borderRadius: 8, padding: 12 }}>
          <strong style={{ fontSize: 13 }}>Assign Device &amp; Agent Version Inventory</strong>
          <div className="row" style={{ gap: 8 }}>
            <select aria-label="Select group" value={assignGroup} onChange={(e) => setAssignGroup(e.target.value)}>
              <option value="">Group…</option>
              {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
            </select>
            <select aria-label="Select device" value={assignDevice} onChange={(e) => setAssignDevice(e.target.value)}>
              <option value="">Device…</option>
              {devices.map((d) => <option key={d.id} value={d.id}>{d.display_name}</option>)}
            </select>
            <button type="button" className="sec" onClick={assign}>Assign</button>
          </div>
          <div className="sub" style={{ fontSize: 12 }}>
            Agent versions: {versions.length === 0 ? "none yet" : versions.map((v) => `${v.version} (${v.count})`).join(" · ")}
          </div>
          <div className="sub" style={{ fontSize: 12 }}>
            Groups: {groups.length === 0 ? "none created" : groups.map((g) => `${g.name} [${g.device_count}, ${g.monitoring_interval_sec}s]`).join(" · ")}
          </div>
        </div>
      </div>

      {devices.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Device</th><th>OS</th><th>Agent</th><th>Health</th><th>Doctor Score</th><th>Findings</th></tr></thead>
            <tbody>
              {devices.map((d) => (
                <tr key={d.id}>
                  <td><strong>{d.display_name}</strong><div className="muted" style={{ fontSize: 11.5 }}>{d.hostname}</div></td>
                  <td>{d.os_family}</td>
                  <td><code>{d.agent_version ?? "—"}</code></td>
                  <td><StatusBadge status={d.is_offline ? "offline" : "active"} /></td>
                  <td>{d.latest_doctor_score !== null ? `${d.latest_doctor_score}/100 (${d.latest_doctor_coverage ?? 0}%)` : "Unassessed"}</td>
                  <td>{d.open_findings}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
