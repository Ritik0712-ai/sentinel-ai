"use client";
import { useEffect, useState, use } from "react";
import Link from "next/link";
import { api, errMsg } from "../../../../lib/api";
import { Sparkles } from "lucide-react";
import { AppShell } from "../../../../components/AppShell";
import { WebhookChannelsPanel } from "../../../../components/WebhookChannelsPanel";
import { PageHeader, StatusBadge, StatusBanner } from "../../../../components/ui/Primitives";

export default function ResponsesPage({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params);
  const base = `/api/v1/organisations/${orgId}`;
  const [proposals, setProposals] = useState<any[]>([]);
  const [policies, setPolicies] = useState<any[]>([]);
  const [totp, setTotp] = useState("");
  const [msg, setMsg] = useState(""); const [err, setErr] = useState("");

  async function load() {
    const r = await api("GET", `${base}/responses`);
    if (r.status === 401) { location.href = "/signin"; return; }
    setProposals(r.data?.proposals ?? []);
    setPolicies((await api("GET", `${base}/policies`)).data?.policies ?? []);
  }
  useEffect(() => { load(); }, []);

  async function stepUp() {
    const r = await api("POST", "/api/v1/account/step-up", { method: "totp", code: totp });
    if (!r.ok) { setErr(errMsg(r)); return false; }
    return true;
  }
  async function approve(p: any) {
    setErr(""); setMsg("");
    if (!(await stepUp())) return;
    const r = await api("POST", `${base}/responses/${p.id}/approve`, { digest: p.digest, version: p.version });
    if (r.ok) { setMsg("Proposal approved and queued for isolated execution."); load(); } else setErr(errMsg(r));
  }
  async function freeze(active: boolean) {
    setErr(""); setMsg("");
    if (!(await stepUp())) return;
    const r = await api("POST", `${base}/automation/${active ? "freeze" : "unfreeze"}`, active ? { reason: "Operator emergency freeze" } : {});
    if (r.ok) setMsg(active ? "Automation frozen." : "Automation unfrozen."); else setErr(errMsg(r));
  }

  return (
    <AppShell orgId={orgId}>
      <PageHeader
        breadcrumbs={[{ label: "Overview", href: `/app/${orgId}` }, { label: "Response Centre" }]}
        title="Responses, Policies & Freeze"
        subtitle="Human-governed SOAR policies, emergency automation freeze, and outbound alert webhooks."
        actions={
          <Link
            href={`/app/${orgId}/copilot?prompt=${encodeURIComponent("What immediate containment actions should I consider under our response policy?")}`}
            className="btn btn-sec"
          >
            <Sparkles size={14} aria-hidden="true" />
            <span>Ask AI for containment guidance</span>
          </Link>
        }
      />
      {msg && <StatusBanner tone="success" role="status">{msg}</StatusBanner>}
      {err && <StatusBanner tone="error" role="alert">{err}</StatusBanner>}
      <div className="card row">
        <div><label htmlFor="su">Authenticator code (required for approve / freeze)</label><input id="su" value={totp} onChange={(e) => setTotp(e.target.value)} inputMode="numeric" placeholder="123456" /></div>
        <button className="sec" onClick={() => freeze(true)}>Freeze automation</button>
        <button className="sec" onClick={() => freeze(false)}>Unfreeze</button>
      </div>
      <h2>Active Security Policies</h2>
      <div className="card">
        <table><thead><tr><th>Name</th><th>Status</th><th>Version</th><th>Allowed Actions</th></tr></thead><tbody>
          {policies.map((p) => <tr key={p.id}><td><strong>{p.name}</strong></td><td><StatusBadge status={p.status} /></td><td>{p.current_version}</td><td><code>{(p.allowed_actions ?? []).join(", ")}</code></td></tr>)}
        </tbody></table>
      </div>
      <h2>Response Proposals</h2>
      <div className="card">
        <table><thead><tr><th>Action</th><th>Target</th><th>Proposer</th><th>Status</th><th /></tr></thead><tbody>
          {proposals.map((p) => <tr key={p.id}><td><code>{p.action}</code></td><td><code>{p.target_id}</code></td><td>{p.proposer_kind}</td><td><span className="badge">{p.status}</span></td><td>
            {p.status === "pending_approval" && <button onClick={() => approve(p)}>Approve</button>}
          </td></tr>)}
        </tbody></table>
      </div>
      <WebhookChannelsPanel orgId={orgId} />
    </AppShell>
  );
}
