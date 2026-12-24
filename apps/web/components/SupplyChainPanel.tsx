"use client";
import { useCallback, useEffect, useState } from "react";
import { api } from "../lib/api";
import { CodeBlock, StatusBadge, StatusBanner } from "./ui/Primitives";

interface RepoRef { id: string; name: string; }
interface ScanRow { id: string; lockfile_name: string | null; components_count: number; total_findings: number; new_findings_count: number; existing_findings_count: number; resolved_findings_count: number; created_at: string; }
interface PrProposal { id: string; repository_name: string; title: string; branch_name: string; patch_preview: string; status: string; auto_merge_allowed: boolean; created_at: string; }

export function SupplyChainPanel({ orgId, repos, onChanged }: { orgId: string; repos: RepoRef[]; onChanged?: () => void }) {
  const [repoId, setRepoId] = useState("");
  const [lockfileName, setLockfileName] = useState("package-lock.json");
  const [content, setContent] = useState("");
  const [scans, setScans] = useState<ScanRow[]>([]);
  const [prs, setPrs] = useState<PrProposal[]>([]);
  const [pkg, setPkg] = useState("");
  const [fromVer, setFromVer] = useState("");
  const [toVer, setToVer] = useState("");
  const [attested, setAttested] = useState(false);
  const [msg, setMsg] = useState<{ tone: "success" | "error"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const activeRepo = repoId || repos[0]?.id || "";

  const load = useCallback(async () => {
    const prRes = await api<{ proposals: PrProposal[] }>("GET", `/api/v1/organisations/${orgId}/remediation-prs`);
    if (prRes.ok && prRes.data) setPrs(prRes.data.proposals ?? []);
    if (activeRepo) {
      const scRes = await api<{ scans: ScanRow[] }>("GET", `/api/v1/organisations/${orgId}/repositories/${activeRepo}/scans`);
      if (scRes.ok && scRes.data) setScans(scRes.data.scans ?? []);
    }
  }, [orgId, activeRepo]);

  useEffect(() => { void load(); }, [load]);

  async function runLockfileScan(e: React.FormEvent) {
    e.preventDefault();
    if (!activeRepo) return;
    setBusy(true); setMsg(null);
    const res = await api("POST", `/api/v1/organisations/${orgId}/repositories/${activeRepo}/scan-lockfile`, {
      lockfile_name: lockfileName,
      content,
    });
    setBusy(false);
    if (!res.ok) { setMsg({ tone: "error", text: (res.data as { error?: { message?: string } })?.error?.message ?? "Lockfile scan failed." }); return; }
    setMsg({ tone: "success", text: `Extracted ${res.data.components_extracted} component(s). Diff: +${res.data.diff.new_findings} new / ${res.data.diff.existing_findings} existing / ${res.data.diff.resolved_findings} resolved.` });
    setContent("");
    await load();
    onChanged?.();
  }

  async function proposePr(e: React.FormEvent) {
    e.preventDefault();
    if (!activeRepo) return;
    setBusy(true); setMsg(null);
    const res = await api("POST", `/api/v1/organisations/${orgId}/remediation-prs`, {
      repository_id: activeRepo,
      package_name: pkg,
      from_version: fromVer,
      to_version: toVer,
      authorization_attested: attested,
    });
    setBusy(false);
    if (!res.ok) { setMsg({ tone: "error", text: (res.data as { error?: { message?: string } })?.error?.message ?? "PR proposal failed." }); return; }
    setMsg({ tone: "success", text: "Reviewed remediation PR proposal created (auto-merge permanently disabled)." });
    setPkg(""); setFromVer(""); setToVer(""); setAttested(false);
    await load();
  }

  async function decidePr(id: string, action: "approve" | "reject") {
    const res = await api("POST", `/api/v1/organisations/${orgId}/remediation-prs/${id}/${action}`, {});
    if (!res.ok) { setMsg({ tone: "error", text: (res.data as { error?: { message?: string } })?.error?.message ?? `Could not ${action} proposal (step-up MFA may be required).` }); return; }
    setMsg({ tone: "success", text: `Proposal ${action === "approve" ? "approved for manual PR creation" : "rejected"}.` });
    await load();
  }

  if (repos.length === 0) return null;

  return (
    <section className="col" style={{ gap: 16, marginTop: 16 }}>
      {msg && <StatusBanner tone={msg.tone}>{msg.text}</StatusBanner>}
      <div className="grid2">
        <div className="card">
          <h3 style={{ marginTop: 0 }}>Lockfile SBOM Scanner &amp; Diff History</h3>
          <form onSubmit={runLockfileScan} className="col">
            <select aria-label="Target repository" value={activeRepo} onChange={(e) => setRepoId(e.target.value)}>
              {repos.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
            </select>
            <select aria-label="Lockfile format" value={lockfileName} onChange={(e) => setLockfileName(e.target.value)}>
              <option value="package-lock.json">package-lock.json (npm)</option>
              <option value="pnpm-lock.yaml">pnpm-lock.yaml (pnpm)</option>
              <option value="requirements.txt">requirements.txt (PyPI)</option>
              <option value="go.mod">go.mod (Go)</option>
              <option value="pom.xml">pom.xml (Maven)</option>
            </select>
            <textarea rows={4} placeholder="Paste lockfile content to extract direct + transitive SBOM components and compute historical scan diff..." value={content} onChange={(e) => setContent(e.target.value)} required />
            <button type="submit" disabled={busy}>Scan Lockfile &amp; Diff</button>
          </form>
          {scans.length > 0 && (
            <div className="table-wrap" style={{ marginTop: 12 }}>
              <table className="table">
                <thead><tr><th>Lockfile</th><th>SBOM</th><th>Diff (+New / Keep / Fixed)</th><th>When</th></tr></thead>
                <tbody>
                  {scans.slice(0, 6).map((s) => (
                    <tr key={s.id}>
                      <td>{s.lockfile_name ?? "—"}</td>
                      <td>{s.components_count}</td>
                      <td>+{s.new_findings_count} / {s.existing_findings_count} / {s.resolved_findings_count}</td>
                      <td className="muted">{new Date(s.created_at).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <h3 style={{ marginTop: 0 }}>Reviewed Remediation PR Queue</h3>
          <p className="muted" style={{ fontSize: 12.5, marginTop: 0 }}>
            Propose dependency bumps with explicit authorization and human approval. Auto-merge is strictly disabled.
          </p>
          <form onSubmit={proposePr} className="col">
            <input placeholder="Package name (e.g. lodash)" value={pkg} onChange={(e) => setPkg(e.target.value)} required />
            <div className="row" style={{ gap: 8 }}>
              <input placeholder="Current version" value={fromVer} onChange={(e) => setFromVer(e.target.value)} required />
              <input placeholder="Target fixed version" value={toVer} onChange={(e) => setToVer(e.target.value)} required />
            </div>
            <label className="row" style={{ gap: 8, alignItems: "center", fontSize: 12.5 }}>
              <input type="checkbox" checked={attested} onChange={(e) => setAttested(e.target.checked)} style={{ width: "auto" }} />
              I attest write authorization is separately granted; never auto-merge.
            </label>
            <button type="submit" disabled={busy || !attested}>Propose Remediation PR</button>
          </form>
        </div>
      </div>

      {prs.length > 0 && (
        <div className="card">
          <h3 style={{ marginTop: 0 }}>PR Proposals ({prs.length})</h3>
          <div className="col" style={{ gap: 10 }}>
            {prs.map((p) => (
              <div key={p.id} style={{ border: "1px solid var(--bd)", borderRadius: 8, padding: 12 }}>
                <div className="row" style={{ justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                  <div>
                    <strong>{p.title}</strong>
                    <div className="muted" style={{ fontSize: 12 }}>{p.repository_name} · branch <code>{p.branch_name}</code> · auto-merge disabled</div>
                  </div>
                  <StatusBadge status={p.status} />
                </div>
                <div style={{ marginTop: 8 }}>
                  <CodeBlock label="Patch Preview" code={p.patch_preview} />
                </div>
                {p.status === "pending_approval" && (
                  <div className="row" style={{ gap: 8, marginTop: 8 }}>
                    <button type="button" onClick={() => decidePr(p.id, "approve")}>Approve (MFA)</button>
                    <button type="button" className="sec" onClick={() => decidePr(p.id, "reject")}>Reject</button>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
