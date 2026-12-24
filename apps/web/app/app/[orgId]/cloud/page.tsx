"use client";
import { useCallback, useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { Cloud } from "lucide-react";
import { AppShell } from "../../../../components/AppShell";
import { api } from "../../../../lib/api";
import { EmptyState, LoadingSkeleton, MetricCard, PageHeader, SeverityBadge, StatusBadge, StatusBanner } from "../../../../components/ui/Primitives";

interface CloudAccount { id: string; provider: "aws" | "azure"; account_identifier: string; display_name: string; default_region: string; last_assessment_at: string | null; last_score: number | null; }
interface CloudFinding { id: string; account_name: string; provider: string; check_code: string; resource_id: string; title: string; severity: string; status: string; is_drift: boolean; remediation: string; evidence: string | null; }

export default function CloudSecurityPage() {
  const { orgId } = useParams<{ orgId: string }>();
  const [accounts, setAccounts] = useState<CloudAccount[]>([]);
  const [findings, setFindings] = useState<CloudFinding[]>([]);
  const [summary, setSummary] = useState({ accounts: 0, open_findings: 0, critical: 0, drift_findings: 0 });
  const [provider, setProvider] = useState<"aws" | "azure">("aws");
  const [acctId, setAcctId] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [owned, setOwned] = useState(false);
  const [readOnly, setReadOnly] = useState(false);
  const [selectedAcct, setSelectedAcct] = useState("");
  const [snapJson, setSnapJson] = useState('{\n  "s3_buckets": [],\n  "security_groups": [],\n  "iam": { "root_mfa_enabled": true, "stale_access_keys": 0, "wildcard_admin_policies": 0 },\n  "cloudtrail_enabled": true\n}');
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState<{ tone: "success" | "error"; text: string } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    const r = await api("GET", `/api/v1/organisations/${orgId}/cloud/overview`);
    if (r.ok && r.data) {
      setAccounts(r.data.accounts ?? []);
      setFindings(r.data.findings ?? []);
      setSummary(r.data.summary ?? { accounts: 0, open_findings: 0, critical: 0, drift_findings: 0 });
      if (!selectedAcct && r.data.accounts?.[0]?.id) setSelectedAcct(r.data.accounts[0].id);
    }
    setLoading(false);
  }, [orgId, selectedAcct]);

  useEffect(() => { void load(); }, [load]);

  async function register(e: React.FormEvent) {
    e.preventDefault();
    setMsg(null);
    const r = await api("POST", `/api/v1/organisations/${orgId}/cloud/accounts`, {
      provider, account_identifier: acctId, display_name: displayName, ownership_attested: owned, read_only_attested: readOnly,
    });
    if (!r.ok) { setMsg({ tone: "error", text: (r.data as { error?: { message?: string } })?.error?.message ?? "Registration failed." }); return; }
    setAcctId(""); setDisplayName(""); setOwned(false); setReadOnly(false);
    setMsg({ tone: "success", text: "Authorized read-only cloud account registered." });
    await load();
  }

  async function assess(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedAcct) return;
    let body: unknown;
    try { body = JSON.parse(snapJson); } catch { setMsg({ tone: "error", text: "Snapshot JSON is invalid." }); return; }
    const r = await api("POST", `/api/v1/organisations/${orgId}/cloud/accounts/${selectedAcct}/assessments`, body);
    if (!r.ok) { setMsg({ tone: "error", text: (r.data as { error?: { message?: string } })?.error?.message ?? "Assessment failed." }); return; }
    setMsg({ tone: "success", text: `Assessment complete: score ${r.data.score}/100, ${r.data.failed_checks} finding(s), drift +${r.data.drift.added}/-${r.data.drift.resolved}. Recommendation-only.` });
    await load();
  }

  return (
    <AppShell orgId={orgId}>
      <PageHeader
        breadcrumbs={[{ label: "Overview", href: `/app/${orgId}` }, { label: "Cloud Security (CSPM)" }]}
        title="Cloud Security Posture Management"
        subtitle="Read-only AWS and Azure control-plane metadata assessments with drift detection. Remediation is strictly recommendation-only."
      />
      {msg && <StatusBanner tone={msg.tone}>{msg.text}</StatusBanner>}
      <div className="kpi-grid">
        <MetricCard label="Authorized Accounts" value={summary.accounts} />
        <MetricCard label="Open Findings" value={summary.open_findings} tone={summary.open_findings > 0 ? "warn" : "ok"} />
        <MetricCard label="Critical Exposure" value={summary.critical} tone={summary.critical > 0 ? "crit" : "ok"} />
        <MetricCard label="Config Drift" value={summary.drift_findings} subtext="New since last scan" />
      </div>

      <div className="grid2" style={{ marginBottom: 16 }}>
        <form onSubmit={register} className="card col">
          <h3 style={{ marginTop: 0 }}>Register Cloud Account (Read-Only)</h3>
          <select aria-label="Cloud provider" value={provider} onChange={(e) => setProvider(e.target.value as "aws" | "azure")}>
            <option value="aws">AWS (S3, SG, IAM, EBS, CloudTrail, Backup)</option>
            <option value="azure">Azure (Storage, NSG, RBAC, Key Vault, Activity Log)</option>
          </select>
          <input placeholder="Account / Subscription ID" value={acctId} onChange={(e) => setAcctId(e.target.value)} required />
          <input placeholder="Display name" value={displayName} onChange={(e) => setDisplayName(e.target.value)} required />
          <label className="row" style={{ gap: 8, fontSize: 12.5 }}><input type="checkbox" checked={owned} onChange={(e) => setOwned(e.target.checked)} style={{ width: "auto" }} />I own or am authorized to assess this account.</label>
          <label className="row" style={{ gap: 8, fontSize: 12.5 }}><input type="checkbox" checked={readOnly} onChange={(e) => setReadOnly(e.target.checked)} style={{ width: "auto" }} />Read-only metadata only (no object contents, no mutations).</label>
          <button type="submit" disabled={!owned || !readOnly}>Register Account</button>
        </form>

        <form onSubmit={assess} className="card col">
          <h3 style={{ marginTop: 0 }}>Ingest Read-Only Metadata Snapshot</h3>
          <p className="muted" style={{ fontSize: 12.5, marginTop: 0 }}>Run <code>node scripts/collect-cloud-posture.mjs --confirm-readonly</code> (dry-run by default) and paste the sanitised JSON.</p>
          <select aria-label="Select cloud account" value={selectedAcct} onChange={(e) => setSelectedAcct(e.target.value)}>
            <option value="">Select account…</option>
            {accounts.map((a) => <option key={a.id} value={a.id}>{a.display_name} ({a.provider.toUpperCase()})</option>)}
          </select>
          <textarea rows={5} value={snapJson} onChange={(e) => setSnapJson(e.target.value)} />
          <button type="submit" disabled={!selectedAcct}>Evaluate Snapshot</button>
        </form>
      </div>

      {loading ? <LoadingSkeleton variant="table" /> : findings.length === 0 ? (
        <EmptyState icon={<Cloud size={26} />} title="No cloud posture findings" description="Register an authorized AWS or Azure account and evaluate a read-only metadata snapshot." />
      ) : (
        <section className="card table-wrap">
          <h3 style={{ marginTop: 0 }}>Cloud Configuration Findings ({findings.length})</h3>
          <table className="table">
            <thead><tr><th>Severity</th><th>Finding</th><th>Resource</th><th>Status</th><th>Remediation</th></tr></thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id}>
                  <td><SeverityBadge severity={f.severity} />{f.is_drift && <div className="pill" style={{ marginTop: 4 }}>drift</div>}</td>
                  <td><strong>{f.title}</strong><div className="muted" style={{ fontSize: 12 }}>{f.account_name} · {f.check_code}</div></td>
                  <td><code>{f.resource_id}</code></td>
                  <td><StatusBadge status={f.status} /></td>
                  <td style={{ fontSize: 12.5 }}>{f.remediation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </AppShell>
  );
}
