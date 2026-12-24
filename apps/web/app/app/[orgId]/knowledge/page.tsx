"use client";
import { useEffect, useState, use } from "react";
import { api, errMsg } from "../../../../lib/api";
import { AppShell } from "../../../../components/AppShell";
import { PageHeader, StatusBadge, StatusBanner } from "../../../../components/ui/Primitives";

export default function KnowledgePage({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params);
  const base = `/api/v1/organisations/${orgId}/knowledge/documents`;
  const [docs, setDocs] = useState<any[]>([]);
  const [msg, setMsg] = useState(""); const [err, setErr] = useState("");

  async function load() {
    const r = await api("GET", base);
    if (r.status === 401) { location.href = "/signin"; return; }
    setDocs(r.data?.documents ?? []);
  }
  useEffect(() => { load(); }, []);

  async function upload(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault(); setErr(""); setMsg("");
    const f = new FormData(e.currentTarget);
    const r = await api("POST", base, { title: f.get("title"), source_type: f.get("source_type"), content: f.get("content") });
    if (r.ok) { setMsg("Document uploaded (pending review)."); (e.currentTarget as HTMLFormElement).reset(); load(); } else setErr(errMsg(r));
  }
  async function act(url: string, method = "POST") {
    const r = await api(method, url, method === "POST" ? {} : undefined);
    if (r.ok) load(); else setErr(errMsg(r));
  }

  return (
    <AppShell orgId={orgId}>
      <PageHeader
        breadcrumbs={[{ label: "Overview", href: `/app/${orgId}` }, { label: "Knowledge Base" }]}
        title="Security Knowledge & Playbooks (RAG)"
        subtitle="Approved playbooks, runbooks, and policies indexed into pgvector + full-text search for grounded AI investigations."
      />
      {msg && <StatusBanner tone="success" role="status">{msg}</StatusBanner>}
      {err && <StatusBanner tone="error" role="alert">{err}</StatusBanner>}
      <form className="card" onSubmit={upload}>
        <div className="row">
          <div><label htmlFor="ktitle">Title</label><input id="ktitle" name="title" required minLength={2} /></div>
          <div><label htmlFor="ktype">Source type</label><select id="ktype" name="source_type"><option>playbook</option><option>policy</option><option>mitre</option><option>owasp</option><option>runbook</option></select></div>
        </div>
        <label htmlFor="kcontent">Content</label>
        <textarea id="kcontent" name="content" rows={4} required minLength={10} />
        <button>Upload document</button>
      </form>
      <div className="card">
        <table><thead><tr><th>Title</th><th>Type</th><th>Scope</th><th>Status</th><th /></tr></thead><tbody>
          {docs.map((d) => <tr key={d.id}><td><strong>{d.title}</strong></td><td><code>{d.source_type}</code></td><td>{d.scope_type}</td><td><StatusBadge status={d.status} /></td><td>
            {d.scope_type === "tenant" && d.status === "pending_review" && <button className="sec" onClick={() => act(`${base}/${d.id}/approve`)}>Approve</button>}
            {d.scope_type === "tenant" && d.status === "approved" && <button className="sec" onClick={() => act(`${base}/${d.id}/revoke`)}>Revoke</button>}
            {d.scope_type === "tenant" && <button className="sec" style={{ marginLeft: 6 }} onClick={() => act(`${base}/${d.id}`, "DELETE")}>Delete</button>}
          </td></tr>)}
        </tbody></table>
      </div>
    </AppShell>
  );
}
