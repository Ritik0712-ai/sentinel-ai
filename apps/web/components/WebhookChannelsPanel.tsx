"use client";
import { useEffect, useState } from "react";
import { api } from "../lib/api";

export function WebhookChannelsPanel({ orgId }: { orgId: string }) {
  const [channels, setChannels] = useState<any[]>([]);
  const [name, setName] = useState("");
  const [channelType, setChannelType] = useState<"discord" | "slack" | "teams" | "generic">("discord");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [minSev, setMinSev] = useState<"low" | "medium" | "high" | "critical">("high");
  const [secret, setSecret] = useState("");
  const [msg, setMsg] = useState("");

  async function load() {
    const r = await api<{ channels: any[] }>("GET", `/api/v1/organisations/${orgId}/webhook-channels`);
    if (r.ok && r.data) setChannels(r.data.channels ?? []);
  }
  useEffect(() => { void load(); }, [orgId]);

  async function addChannel(e: React.FormEvent) {
    e.preventDefault();
    setMsg(""); setSecret("");
    const r = await api<{ signing_secret?: string }>("POST", `/api/v1/organisations/${orgId}/webhook-channels`, {
      name, channel_type: channelType, webhook_url: webhookUrl, min_severity: minSev,
    });
    if (r.ok) {
      setName(""); setWebhookUrl("");
      if (r.data?.signing_secret) setSecret(r.data.signing_secret);
      setMsg("Outbound HTTPS alert webhook registered (SSRF-validated, HMAC-SHA256 signed).");
      load();
    } else {
      setMsg((r.data as any)?.error?.message ?? "Failed to add webhook");
    }
  }

  async function testChannel(id: string) {
    const r = await api<{ delivered: boolean; status: string }>("POST", `/api/v1/organisations/${orgId}/webhook-channels/${id}/test`, {});
    if (r.ok && r.data) setMsg(`Test alert delivery: ${r.data.delivered ? "Delivered" : "Failed"} (${r.data.status})`);
    load();
  }

  return (
    <div className="card" style={{ marginTop: 16 }}>
      <h2 style={{ marginTop: 0 }}>Outbound Alert Webhooks (Slack / Discord / Teams)</h2>
      <p className="muted" style={{ fontSize: 13 }}>
        Free real-time incident alerting without consuming email quotas. All URLs require HTTPS and pass SSRF validation.
      </p>
      {msg && <p className="okm">{msg}</p>}
      {secret && <p style={{ fontSize: 12 }}>HMAC signing secret (shown once): <code>{secret}</code></p>}
      <form onSubmit={addChannel} className="row" style={{ gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
        <input placeholder="Channel name (e.g. #sec-alerts)" value={name} onChange={(e) => setName(e.target.value)} required />
        <select value={channelType} onChange={(e) => setChannelType(e.target.value as any)} style={{ width: "auto" }}>
          <option value="discord">Discord</option>
          <option value="slack">Slack</option>
          <option value="teams">Microsoft Teams</option>
          <option value="generic">Generic HMAC</option>
        </select>
        <input placeholder="https://discord.com/api/webhooks/..." value={webhookUrl} onChange={(e) => setWebhookUrl(e.target.value)} required style={{ minWidth: 260 }} />
        <select value={minSev} onChange={(e) => setMinSev(e.target.value as any)} style={{ width: "auto" }}>
          <option value="critical">Critical only</option>
          <option value="high">High+</option>
          <option value="medium">Medium+</option>
          <option value="low">All</option>
        </select>
        <button type="submit">Add Webhook</button>
      </form>
      {channels.length > 0 && (
        <table>
          <thead><tr><th>Name</th><th>Type</th><th>Min Severity</th><th>Last Status</th><th /></tr></thead>
          <tbody>
            {channels.map((ch) => (
              <tr key={ch.id}>
                <td><strong>{ch.name}</strong></td>
                <td><span className="badge">{ch.channel_type}</span></td>
                <td>{ch.min_severity}</td>
                <td><code>{ch.last_status ?? "never"}</code></td>
                <td><button type="button" className="sec" onClick={() => testChannel(ch.id)}>Send Test</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
