"use client";
import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { AppShell } from "../../../../components/AppShell";
import { api } from "../../../../lib/api";
import { PageHeader, StatusBadge } from "../../../../components/ui/Primitives";

export default function CompliancePage() {
  const { orgId } = useParams<{ orgId: string }>();
  const [org, setOrg] = useState<{ name: string; role: string } | null>(null);
  const [data, setData] = useState<any>(null);
  const [digest, setDigest] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    Promise.all([
      api<{ name: string; role: string }>("GET", `/api/v1/organisations/${orgId}`),
      api("GET", `/api/v1/organisations/${orgId}/compliance/readiness`),
    ]).then(([o, c]) => {
      if (o.ok) setOrg(o.data);
      if (c.ok) setData(c.data);
    });
  }, [orgId]);

  async function generateDigest() {
    setBusy(true);
    const r = await api<{ markdown: string }>("POST", `/api/v1/organisations/${orgId}/reports/weekly-digest`, {});
    setBusy(false);
    if (r.ok && r.data) setDigest(r.data.markdown);
  }

  return (
    <AppShell orgId={orgId} orgName={org?.name} role={org?.role}>
      <PageHeader
        breadcrumbs={[{ label: "Overview", href: `/app/${orgId}` }, { label: "Compliance Readiness" }]}
        title="Compliance Readiness & Executive Digest"
        subtitle="OWASP API Security Top 10 (2023) & NIST CSF 2.0 self-assessment mapping based on live workspace controls."
        actions={
          <button type="button" onClick={generateDigest} disabled={busy}>
            {busy ? "Generating…" : "Generate Weekly Executive Digest"}
          </button>
        }
      />

      {data && (
        <div className="card" style={{ marginBottom: 16 }}>
          <p className="muted" style={{ fontSize: 12, marginTop: 0 }}>{data.disclaimer}</p>
          <table className="table">
            <thead><tr><th>Framework</th><th>Control</th><th>Status</th><th>Live Workspace Evidence</th></tr></thead>
            <tbody>
              {(data.controls ?? []).map((c: any, idx: number) => (
                <tr key={idx}>
                  <td><span className="badge">{c.framework}</span></td>
                  <td><strong>{c.control_id}</strong></td>
                  <td>
                    <span className="badge" style={{
                      background: c.status === "implemented" ? "#10b981" : c.status === "partial" ? "#eab308" : "#f97316",
                      color: "#fff",
                    }}>{c.status}</span>
                  </td>
                  <td style={{ fontSize: 13 }}>{c.evidence}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {digest && (
        <div className="card">
          <h3>Weekly Security Posture Digest (Markdown)</h3>
          <pre style={{ whiteSpace: "pre-wrap", fontSize: 12.5, padding: 12, borderRadius: 8, background: "var(--elev)" }}>
            <code>{digest}</code>
          </pre>
        </div>
      )}
    </AppShell>
  );
}
