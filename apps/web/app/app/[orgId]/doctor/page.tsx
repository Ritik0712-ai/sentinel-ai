"use client";
import { useCallback, useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { CheckCircle2, RefreshCw, ShieldCheck, Sparkles, Stethoscope, AlertTriangle } from "lucide-react";
import { AppShell } from "../../../../components/AppShell";
import { api } from "../../../../lib/api";
import { EmptyState, LoadingSkeleton, MetricCard, PageHeader, SeverityBadge, StatusBadge, StatusBanner } from "../../../../components/ui/Primitives";

interface DoctorDevice { id: string; hostname: string; display_name: string; os_family: string; status: string; last_heartbeat_at: string | null; }
interface DoctorRun {
  id: string; scope_label: string; score: number | null; grade: string | null; coverage_pct: number;
  total_checks: number; verified_checks: number; unverified_count?: number; passed_count: number; failed_count: number;
  unknown_count: number; inaccessible_count: number; unsupported_count: number; stale_count: number;
  assessment_status?: "unassessed" | "partial" | "complete";
  coverage_warning?: string | null;
  limitations: string[]; scoring_methodology: string; ai_explanation: string | null; created_at: string;
}
interface DoctorCheck {
  id: string; device_name: string; check_code: string; category: string; title: string;
  status: "pass" | "fail" | "unknown" | "inaccessible" | "unsupported" | "stale";
  severity: string; confidence: string; resolution_state: string; dismissal_reason: string | null;
  explanation: string; recommended_remediation: string; remediation_steps: string[];
  expected_effect: string; potential_consequences: string; verification_instructions: string;
  observed_at: string;
}

const STATUS_FILTERS = ["all", "fail", "pass", "stale", "inaccessible", "unknown", "unsupported"] as const;

export default function SecurityDoctorPage() {
  const { orgId } = useParams<{ orgId: string }>();
  const [devices, setDevices] = useState<DoctorDevice[]>([]);
  const [deviceId, setDeviceId] = useState("");
  const [latestRun, setLatestRun] = useState<DoctorRun | null>(null);
  const [checks, setChecks] = useState<DoctorCheck[]>([]);
  const [filter, setFilter] = useState<string>("all");
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [explaining, setExplaining] = useState(false);
  const [dismissId, setDismissId] = useState<string | null>(null);
  const [dismissReason, setDismissReason] = useState("");
  const [msg, setMsg] = useState<{ kind: "ok" | "err" | "info"; text: string } | null>(null);

  const load = useCallback(async (selectedDevice = deviceId) => {
    setLoading(true);
    const qs = selectedDevice ? `?device_id=${encodeURIComponent(selectedDevice)}` : "";
    const res = await api<{ devices: DoctorDevice[]; latest_run: DoctorRun | null; checks: DoctorCheck[] }>("GET", `/api/v1/organisations/${orgId}/doctor/overview${qs}`);
    if (res.ok && res.data) {
      setDevices(res.data.devices ?? []);
      setLatestRun(res.data.latest_run ?? null);
      setChecks(res.data.checks ?? []);
    } else {
      setMsg({ kind: "err", text: (res.data as { error?: { message?: string } })?.error?.message ?? "Failed to load Security Doctor overview." });
    }
    setLoading(false);
  }, [orgId, deviceId]);

  useEffect(() => { void load(deviceId); }, [load, deviceId]);

  async function runCheck() {
    setRunning(true);
    setMsg(null);
    const res = await api("POST", `/api/v1/organisations/${orgId}/doctor/run`, deviceId ? { device_id: deviceId } : {});
    setRunning(false);
    if (!res.ok) { setMsg({ kind: "err", text: (res.data as { error?: { message?: string } })?.error?.message ?? "Security check failed." }); return; }
    setMsg({ kind: "ok", text: "Deterministic security check complete. Review verified findings and coverage below." });
    await load(deviceId);
  }

  async function updateCheck(id: string, resolution_state: string, dismissal_reason?: string) {
    const res = await api("PATCH", `/api/v1/organisations/${orgId}/doctor/checks/${id}`, {
      resolution_state,
      ...(dismissal_reason ? { dismissal_reason } : {}),
    });
    if (!res.ok) { setMsg({ kind: "err", text: (res.data as { error?: { message?: string } })?.error?.message ?? "Update failed." }); return; }
    setDismissId(null);
    setDismissReason("");
    setMsg({ kind: "ok", text: `Finding marked as ${resolution_state}.` });
    await load(deviceId);
  }

  async function explainRun() {
    if (!latestRun) return;
    setExplaining(true);
    const res = await api<{ explanation: string }>("POST", `/api/v1/organisations/${orgId}/doctor/runs/${latestRun.id}/explain`, {});
    setExplaining(false);
    if (!res.ok) { setMsg({ kind: "err", text: (res.data as { error?: { message?: string } })?.error?.message ?? "Could not generate priority summary." }); return; }
    await load(deviceId);
  }

  const visibleChecks = filter === "all" ? checks : checks.filter((c) => c.status === filter);

  return (
    <AppShell orgId={orgId}>
      <PageHeader
        breadcrumbs={[{ label: "Overview", href: `/app/${orgId}` }, { label: "Security Doctor" }]}
        title="Sentinel Security Doctor"
        subtitle="Deterministic, explainable host security checks and guided remediation. No arbitrary commands are executed on your device."
        actions={
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <select aria-label="Filter by device" value={deviceId} onChange={(e) => setDeviceId(e.target.value)} style={{ width: "auto", minWidth: 180 }}>
              <option value="">All enrolled devices</option>
              {devices.map((d) => (
                <option key={d.id} value={d.id}>{d.display_name || d.hostname}</option>
              ))}
            </select>
            <button type="button" onClick={runCheck} disabled={running}>
              {running ? <RefreshCw size={14} className="spin" /> : <Stethoscope size={14} />}
              {running ? "Running Check…" : latestRun ? "Rescan" : "Run Security Check"}
            </button>
          </div>
        }
      />

      {msg && <StatusBanner tone={msg.kind === "err" ? "error" : msg.kind === "ok" ? "success" : "info"}>{msg.text}</StatusBanner>}

      {loading ? (
        <LoadingSkeleton variant="cards" />
      ) : !latestRun ? (
        <EmptyState
          icon={<ShieldCheck size={28} />}
          title="No Security Doctor check run yet"
          description="Run your first deterministic check across enrolled endpoints to score verified controls, surface blind spots, and build a guided remediation checklist."
          action={<button type="button" onClick={runCheck} disabled={running}><Stethoscope size={14} /> Run Security Check</button>}
        />
      ) : (
        <>
          {(() => {
            const st = latestRun.assessment_status ?? (latestRun.verified_checks === 0 ? "unassessed" : latestRun.coverage_pct < 75 ? "partial" : "complete");
            const isPartial = st === "partial";
            const scoreLabel = latestRun.score !== null
              ? isPartial ? `${latestRun.score}/100*` : `${latestRun.score}/100`
              : "Unassessed";
            const scoreSub = isPartial
              ? `Verified subset only · Partial (${latestRun.coverage_pct}% coverage)`
              : latestRun.grade ? `Grade ${latestRun.grade} · Complete coverage` : "No verified checks";
            const scoreTone = isPartial ? "warn" : latestRun.score === null ? "default" : latestRun.score >= 80 ? "ok" : latestRun.score >= 60 ? "warn" : "crit";
            return (
              <>
                {latestRun.coverage_warning && (
                  <StatusBanner tone={isPartial ? "warn" : "info"}>{latestRun.coverage_warning}</StatusBanner>
                )}
                <div className="kpi-grid">
                  <MetricCard label={isPartial ? "Verified Subset Score" : "Verified Score"} value={scoreLabel} subtext={scoreSub} tone={scoreTone} />
                  <MetricCard label="Assessment Coverage" value={`${latestRun.coverage_pct}%`} subtext={`${latestRun.verified_checks}/${latestRun.total_checks} verified · ${isPartial ? "Partial" : st === "complete" ? "Complete" : "Unassessed"}`} tone={isPartial ? "warn" : st === "complete" ? "ok" : "default"} />
                  <MetricCard label="Passed" value={latestRun.passed_count} tone="ok" />
                  <MetricCard label="Failed" value={latestRun.failed_count} tone={latestRun.failed_count > 0 ? "crit" : "ok"} />
                  <MetricCard label="Unknown / Stale" value={latestRun.unknown_count + latestRun.stale_count} subtext={`${latestRun.unknown_count} unknown · ${latestRun.stale_count} stale`} />
                  <MetricCard label="Inaccessible / Unsup." value={latestRun.inaccessible_count + latestRun.unsupported_count} subtext={`${latestRun.inaccessible_count} blocked · ${latestRun.unsupported_count} unsup.`} />
                </div>
              </>
            );
          })()}

          <section className="card" style={{ marginBottom: 16 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap", marginBottom: 8 }}>
              <div>
                <h2 style={{ margin: 0, fontSize: 16 }}>Explainable Scoring & Coverage Limitations</h2>
                <p className="sub" style={{ margin: "4px 0 0" }}>{latestRun.scoring_methodology}</p>
              </div>
              <button type="button" className="sec" onClick={explainRun} disabled={explaining}>
                <Sparkles size={14} /> {explaining ? "Summarizing…" : "Generate Priority Summary"}
              </button>
            </div>
            {latestRun.ai_explanation && (
              <div className="banner info" style={{ marginTop: 10 }}>
                <div style={{ fontSize: 13 }}>{latestRun.ai_explanation}</div>
              </div>
            )}
            {Array.isArray(latestRun.limitations) && latestRun.limitations.length > 0 && (
              <ul style={{ margin: "10px 0 0", paddingLeft: 18, fontSize: 12.5, color: "var(--mut)" }}>
                {latestRun.limitations.map((lim, i) => <li key={i}>{lim}</li>)}
              </ul>
            )}
          </section>

          <section className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, marginBottom: 12 }}>
              <h2 style={{ margin: 0, fontSize: 16 }}>Guided Remediation Centre ({visibleChecks.length})</h2>
              <div className="tabs" role="tablist" aria-label="Filter checks by status">
                {STATUS_FILTERS.map((st) => (
                  <button key={st} type="button" className={`tab-btn${filter === st ? " active" : ""}`} onClick={() => setFilter(st)}>
                    {st === "all" ? "All" : st}
                  </button>
                ))}
              </div>
            </div>

            {visibleChecks.length === 0 ? (
              <p className="sub">No checks match the selected status filter.</p>
            ) : (
              <div className="col" style={{ gap: 12 }}>
                {visibleChecks.map((chk) => (
                  <article key={chk.id} style={{ border: "1px solid var(--bd)", borderRadius: 10, padding: 14, background: "var(--bg2)" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
                      <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                        {chk.status === "pass" ? <CheckCircle2 size={15} style={{ color: "var(--ok)" }} /> : chk.status === "fail" ? <AlertTriangle size={15} style={{ color: "var(--crit)" }} /> : <ShieldCheck size={15} style={{ color: "var(--mut)" }} />}
                        <strong style={{ fontSize: 14 }}>{chk.title}</strong>
                        <span className="pill">{chk.device_name}</span>
                        <SeverityBadge severity={chk.severity} />
                        <StatusBadge status={chk.status} />
                        {chk.resolution_state !== "open" && <StatusBadge status={chk.resolution_state} />}
                      </div>
                      <span className="sub" style={{ fontSize: 12 }}>{chk.check_code} · confidence: {chk.confidence}</span>
                    </div>

                    <p style={{ margin: "8px 0 6px", fontSize: 13 }}>{chk.explanation}</p>
                    {chk.dismissal_reason && (
                      <p className="sub" style={{ fontSize: 12 }}>Dismissal justification: {chk.dismissal_reason}</p>
                    )}

                    {chk.status !== "pass" && (
                      <div className="grid2" style={{ gap: 10, marginTop: 10, fontSize: 12.5 }}>
                        <div>
                          <div style={{ fontWeight: 600, marginBottom: 4 }}>Step-by-step remediation</div>
                          <ol style={{ margin: 0, paddingLeft: 18, color: "var(--mut)" }}>
                            {(chk.remediation_steps ?? []).map((s, idx) => <li key={idx}>{s}</li>)}
                          </ol>
                        </div>
                        <div className="col" style={{ gap: 4, color: "var(--mut)" }}>
                          <div><strong style={{ color: "var(--fg)" }}>Expected effect:</strong> {chk.expected_effect}</div>
                          <div><strong style={{ color: "var(--fg)" }}>Potential consequences:</strong> {chk.potential_consequences}</div>
                          <div><strong style={{ color: "var(--fg)" }}>Verification:</strong> {chk.verification_instructions}</div>
                        </div>
                      </div>
                    )}

                    {chk.status === "fail" && (
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 10, alignItems: "center" }}>
                        {chk.resolution_state !== "acknowledged" && (
                          <button type="button" className="sec" onClick={() => updateCheck(chk.id, "acknowledged")}>Acknowledge</button>
                        )}
                        {chk.resolution_state !== "dismissed" && (
                          <button type="button" className="sec" onClick={() => { setDismissId(chk.id); setDismissReason(""); }}>Dismiss with justification</button>
                        )}
                        {chk.resolution_state !== "open" && (
                          <button type="button" className="ghost" onClick={() => updateCheck(chk.id, "open")}>Reopen</button>
                        )}
                      </div>
                    )}

                    {dismissId === chk.id && (
                      <div style={{ marginTop: 10, display: "flex", gap: 8, flexWrap: "wrap" }}>
                        <input
                          placeholder="Justified dismissal reason (min 5 chars)..."
                          value={dismissReason}
                          onChange={(e) => setDismissReason(e.target.value)}
                          style={{ flex: 1, minWidth: 240 }}
                        />
                        <button type="button" onClick={() => updateCheck(chk.id, "dismissed", dismissReason)}>Confirm Dismiss</button>
                        <button type="button" className="ghost" onClick={() => setDismissId(null)}>Cancel</button>
                      </div>
                    )}
                  </article>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </AppShell>
  );
}
