"use client";
import { use, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { api, errMsg } from "../../../../lib/api";
import { ActionLink } from "../../../../components/ui/Primitives";
import { AppShell } from "../../../../components/AppShell";
import { CopilotMarkdown, type CitationRef } from "../../../../components/CopilotMarkdown";

interface ThreadSummary {
  id: string;
  title: string;
  scope_kind: "organisation" | "application" | "environment" | "incident";
  application_id: string | null;
  environment_id: string | null;
  incident_id: string | null;
  updated_at: string;
}

interface ChatMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  citations?: CitationRef[];
  follow_ups?: string[];
  recommended_actions?: { kind: string; label: string; href: string; incidentId?: string; suggestedTarget?: string }[];
  provider?: string;
  model?: string;
  latency_ms?: number;
  created_at?: string;
}

export default function CopilotPage({ params }: { params: Promise<{ orgId: string }> }) {
  const { orgId } = use(params);
  const base = `/api/v1/organisations/${orgId}/copilot`;

  const [org, setOrg] = useState<any>(null);
  const [boot, setBoot] = useState<any>(null);
  const [threads, setThreads] = useState<ThreadSummary[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [scopeVal, setScopeVal] = useState<string>("organisation:");
  const [input, setInput] = useState("");
  const [streamingText, setStreamingText] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [offlineMsg, setOfflineMsg] = useState("");
  const [lastFailedPrompt, setLastFailedPrompt] = useState("");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameText, setRenameText] = useState("");
  const [inspected, setInspected] = useState<{ cite: CitationRef; detail: any; loading: boolean; error?: string } | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const feedEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    feedEndRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [messages, streamingText]);

  async function loadThreads() {
    const r = await api("GET", `${base}/threads`);
    if (r.ok) setThreads(r.data.threads ?? []);
    return (r.data?.threads ?? []) as ThreadSummary[];
  }

  async function openThread(tid: string) {
    setErr(""); setOfflineMsg("");
    const r = await api("GET", `${base}/threads/${tid}`);
    if (r.status === 401) { location.href = "/signin"; return; }
    if (!r.ok) { setErr(errMsg(r)); return; }
    const th: ThreadSummary = r.data.thread;
    setActiveId(th.id);
    setMessages(r.data.messages ?? []);
    const targetId = th.incident_id ?? th.environment_id ?? th.application_id ?? "";
    setScopeVal(`${th.scope_kind}:${targetId}`);
  }

  useEffect(() => {
    (async () => {
      const o = await api("GET", `/api/v1/organisations/${orgId}`);
      if (o.status === 401) { location.href = "/signin"; return; }
      if (o.ok) setOrg(o.data);

      const b = await api("GET", `${base}/bootstrap`);
      if (!b.ok) {
        setErr(errMsg(b));
        return;
      }
      setBoot(b.data);
      const list = await loadThreads();

      // Support deep-link ?scope=...&incidentId=...&prompt=... or ?thread=...
      const sp = new URLSearchParams(location.search);
      const qThread = sp.get("thread");
      const qScope = sp.get("scope");
      const qInc = sp.get("incidentId");
      const qApp = sp.get("applicationId");
      const qPrompt = sp.get("prompt");

      if (qThread) {
        await openThread(qThread);
      } else if (qScope === "incident" && qInc) {
        setScopeVal(`incident:${qInc}`);
        if (qPrompt) setInput(qPrompt);
      } else if (qScope === "application" && qApp) {
        setScopeVal(`application:${qApp}`);
        if (qPrompt) setInput(qPrompt);
      } else if (qPrompt) {
        setInput(qPrompt);
      } else if (list[0]) {
        await openThread(list[0].id);
      }
    })();
  }, [orgId]);

  function parseScopeValue(v: string) {
    const [kind, id] = v.split(":");
    return {
      scope_kind: (kind || "organisation") as "organisation" | "application" | "environment" | "incident",
      application_id: kind === "application" && id ? id : null,
      environment_id: kind === "environment" && id ? id : null,
      incident_id: kind === "incident" && id ? id : null,
    };
  }

  async function handleScopeChange(next: string) {
    setScopeVal(next);
    if (activeId) {
      const r = await api("PATCH", `${base}/threads/${activeId}`, parseScopeValue(next));
      if (!r.ok) setErr(errMsg(r));
      else loadThreads();
    }
  }

  function startNewConversation() {
    abortRef.current?.abort();
    setActiveId(null);
    setMessages([]);
    setStreamingText("");
    setErr("");
    setOfflineMsg("");
  }

  async function ensureThread(initialTitle?: string): Promise<string | null> {
    if (activeId) return activeId;
    const payload = {
      ...parseScopeValue(scopeVal),
      title: initialTitle ? initialTitle.slice(0, 72) : "New security conversation",
    };
    const r = await api("POST", `${base}/threads`, payload);
    if (!r.ok) { setErr(errMsg(r)); return null; }
    const createdId = r.data.id as string;
    setActiveId(createdId);
    await loadThreads();
    return createdId;
  }

  async function sendPrompt(questionText: string, opts?: { regenerate?: boolean }) {
    const q = questionText.trim();
    if (!opts?.regenerate && q.length < 2) return;
    setErr(""); setOfflineMsg(""); setLastFailedPrompt("");
    const tid = await ensureThread(q || undefined);
    if (!tid) return;

    if (!opts?.regenerate) {
      setInput("");
      setMessages((prev) => [...prev, { id: `tmp-${Date.now()}`, role: "user", content: q }]);
    } else {
      setMessages((prev) => (prev[prev.length - 1]?.role === "assistant" ? prev.slice(0, -1) : prev));
    }

    const ctl = new AbortController();
    abortRef.current = ctl;
    setBusy(true);
    setStreamingText("");

    try {
      const res = await fetch(`${base}/threads/${tid}/messages`, {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(opts?.regenerate ? { stream: true, regenerate: true } : { question: q, stream: true }),
        signal: ctl.signal,
      });

      if (!res.ok || !res.body) {
        let j: any = null;
        try { j = await res.json(); } catch {}
        const msg = j?.error?.message ?? `Request failed (${res.status})`;
        if (res.status === 503 || j?.error?.code === "ai_unavailable") setOfflineMsg(msg);
        else setErr(msg);
        if (q) setLastFailedPrompt(q);
        setBusy(false);
        return;
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      let currentEvent = "message";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop() ?? "";
        for (const line of lines) {
          if (line.startsWith("event:")) {
            currentEvent = line.slice(6).trim();
          } else if (line.startsWith("data:")) {
            const raw = line.slice(5).trim();
            if (!raw) continue;
            const payload = JSON.parse(raw);
            if (currentEvent === "user_message") {
              setMessages((prev) => {
                const copy = [...prev];
                if (copy[copy.length - 1]?.id.startsWith("tmp-")) copy[copy.length - 1] = payload;
                return copy;
              });
            } else if (currentEvent === "delta") {
              setStreamingText((prev) => prev + (payload.delta ?? ""));
            } else if (currentEvent === "done") {
              setStreamingText("");
              if (payload.assistant_message) {
                setMessages((prev) => [...prev, payload.assistant_message]);
              }
              loadThreads();
            } else if (currentEvent === "error") {
              setStreamingText("");
              if (payload.code === "ai_unavailable") setOfflineMsg(payload.message);
              else setErr(payload.message ?? "AI generation failed");
              if (q) setLastFailedPrompt(q);
            } else if (currentEvent === "cancelled") {
              setStreamingText((prev) => (prev ? prev + "\n\n*[Generation stopped]*" : ""));
            }
          }
        }
      }
    } catch (e: any) {
      if (e?.name !== "AbortError") {
        setOfflineMsg("Connection interrupted or local AI model unreachable.");
        if (q) setLastFailedPrompt(q);
      }
    } finally {
      setBusy(false);
      abortRef.current = null;
    }
  }

  function stopGeneration() {
    abortRef.current?.abort();
    setBusy(false);
  }

  async function saveRename(tid: string) {
    if (!renameText.trim()) { setRenamingId(null); return; }
    const r = await api("PATCH", `${base}/threads/${tid}`, { title: renameText.trim() });
    setRenamingId(null);
    if (r.ok) loadThreads(); else setErr(errMsg(r));
  }

  async function deleteThread(tid: string) {
    const r = await api("DELETE", `${base}/threads/${tid}`);
    if (!r.ok) { setErr(errMsg(r)); return; }
    if (activeId === tid) startNewConversation();
    loadThreads();
  }

  async function inspectCitation(cite: CitationRef) {
    setInspected({ cite, detail: null, loading: true });
    const r = await api("GET", `${base}/evidence/${encodeURIComponent(cite.kind)}/${encodeURIComponent(cite.id)}`);
    if (r.ok) setInspected({ cite, detail: r.data, loading: false });
    else setInspected({ cite, detail: null, loading: false, error: errMsg(r) });
  }

  async function copyMessage(id: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1500);
    } catch {}
  }

  const apps = boot?.scopes?.applications ?? [];
  const envs = boot?.scopes?.environments ?? [];
  const incs = boot?.scopes?.incidents ?? [];
  const groups = boot?.suggestion_groups ?? [];

  return (
    <AppShell orgId={orgId} orgName={org?.name} role={org?.role}>
      <div className="copilot-wrap">
        {/* Left Conversation Rail */}
        <section className="copilot-threads" aria-label="Copilot conversations">
          <button type="button" onClick={startNewConversation} style={{ marginTop: 0, width: "100%" }}>
            + New conversation
          </button>
          <div style={{ fontSize: 12, color: "var(--mut)", marginTop: 4 }}>Conversations ({threads.length})</div>
          {threads.length === 0 && <p style={{ fontSize: 13, color: "var(--mut)" }}>No saved conversations yet.</p>}
          {threads.map((th) => (
            <div key={th.id} className={`thread-item${activeId === th.id ? " active" : ""}`}>
              {renamingId === th.id ? (
                <div>
                  <input
                    aria-label="Conversation title"
                    value={renameText}
                    onChange={(e) => setRenameText(e.target.value)}
                    onKeyDown={(e) => { if (e.key === "Enter") saveRename(th.id); }}
                  />
                  <div style={{ display: "flex", gap: 6, marginTop: 4 }}>
                    <button type="button" className="sec" style={{ marginTop: 0, padding: "4px 8px", minHeight: 28, fontSize: 12 }} onClick={() => saveRename(th.id)}>Save</button>
                    <button type="button" className="sec" style={{ marginTop: 0, padding: "4px 8px", minHeight: 28, fontSize: 12 }} onClick={() => setRenamingId(null)}>Cancel</button>
                  </div>
                </div>
              ) : (
                <>
                  <div onClick={() => openThread(th.id)} style={{ fontWeight: 600, fontSize: 13, lineHeight: 1.35 }}>
                    {th.title}
                  </div>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 4 }}>
                    <span className="badge" style={{ fontSize: 11 }}>{th.scope_kind}</span>
                    <span style={{ display: "flex", gap: 6 }}>
                      <button
                        type="button"
                        className="sec"
                        aria-label={`Rename ${th.title}`}
                        style={{ marginTop: 0, padding: "2px 6px", minHeight: 24, fontSize: 11 }}
                        onClick={() => { setRenamingId(th.id); setRenameText(th.title); }}
                      >
                        Rename
                      </button>
                      <button
                        type="button"
                        className="sec"
                        aria-label={`Delete ${th.title}`}
                        style={{ marginTop: 0, padding: "2px 6px", minHeight: 24, fontSize: 11 }}
                        onClick={() => deleteThread(th.id)}
                      >
                        Delete
                      </button>
                    </span>
                  </div>
                </>
              )}
            </div>
          ))}
        </section>

        {/* Main Chat Area */}
        <section className="copilot-main" aria-label="Sentinel AI Copilot">
          <header className="copilot-topbar">
            <div style={{ fontWeight: 700, fontSize: 16 }}>Sentinel AI Copilot</div>
            <div style={{ flex: 1, minWidth: 200, maxWidth: 420 }}>
              <select aria-label="Security scope" value={scopeVal} onChange={(e) => handleScopeChange(e.target.value)} style={{ minHeight: 34, padding: "4px 8px" }}>
                <option value="organisation:">Scope: Entire Authorised Workspace</option>
                {apps.map((a: any) => <option key={`app-${a.id}`} value={`application:${a.id}`}>Application: {a.name} ({a.criticality})</option>)}
                {envs.map((e: any) => <option key={`env-${e.id}`} value={`environment:${e.id}`}>Environment: {e.name} ({e.type})</option>)}
                {incs.map((inc: any) => <option key={`inc-${inc.id}`} value={`incident:${inc.id}`}>Incident: {inc.title} ({inc.severity})</option>)}
              </select>
            </div>
            {boot?.ai && (
              <span className="badge" title="Active local inference engine">
                {boot.ai.provider} · {boot.ai.model}
              </span>
            )}
          </header>

          <div className="copilot-feed">
            {offlineMsg && (
              <div role="alert" className="card" style={{ borderColor: "var(--bad)", margin: 0 }}>
                <strong className="err">AI Service Unavailable:</strong> {offlineMsg}
                <div style={{ fontSize: 13, color: "var(--mut)", marginTop: 4 }}>
                  Deterministic detection, incident management, and approval workflows remain active. Ensure local Ollama is running (`ollama serve`).
                </div>
                {lastFailedPrompt && (
                  <button type="button" className="sec" onClick={() => sendPrompt(lastFailedPrompt)}>Retry question</button>
                )}
              </div>
            )}
            {err && <p role="alert" className="err" style={{ margin: 0 }}>{err}</p>}

            {messages.length === 0 && !streamingText && !busy && (
              <div>
                <h1 style={{ fontSize: 22, marginBottom: 4 }}>Organisation-Aware Security Intelligence</h1>
                <p style={{ color: "var(--mut)", marginTop: 0 }}>
                  Ask across authorised applications, telemetry, detection rules, incidents, playbooks, integration health, and response policies. Every claim cites verifiable workspace evidence.
                </p>
                <div className="suggest-grid">
                  {groups.map((g: any) => (
                    <div key={g.category} className="card" style={{ margin: 0 }}>
                      <div style={{ fontWeight: 700, fontSize: 13, color: "var(--acc)", marginBottom: 6 }}>{g.category}</div>
                      {g.questions.map((q: string) => (
                        <button key={q} type="button" className="chip" style={{ display: "block", width: "100%" }} onClick={() => sendPrompt(q)}>
                          {q}
                        </button>
                      ))}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {messages.map((m, idx) => {
              const isLastAi = m.role === "assistant" && idx === messages.length - 1;
              return m.role === "user" ? (
                <div key={m.id} className="msg-user">
                  <div style={{ fontSize: 11, color: "var(--mut)", marginBottom: 4 }}>You</div>
                  <div style={{ whiteSpace: "pre-wrap" }}>{m.content}</div>
                </div>
              ) : (
                <div key={m.id} className="msg-ai">
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, marginBottom: 6 }}>
                    <span style={{ fontSize: 12, fontWeight: 700, color: "var(--acc)" }}>
                      Sentinel AI Copilot {m.model ? `(${m.model})` : ""}
                    </span>
                    <span style={{ display: "flex", gap: 6 }}>
                      <button
                        type="button"
                        className="sec"
                        style={{ marginTop: 0, padding: "3px 8px", minHeight: 26, fontSize: 12 }}
                        onClick={() => copyMessage(m.id, m.content)}
                      >
                        {copiedId === m.id ? "Copied" : "Copy"}
                      </button>
                      {isLastAi && !busy && (
                        <button
                          type="button"
                          className="sec"
                          style={{ marginTop: 0, padding: "3px 8px", minHeight: 26, fontSize: 12 }}
                          onClick={() => sendPrompt("", { regenerate: true })}
                        >
                          Regenerate
                        </button>
                      )}
                    </span>
                  </div>

                  <CopilotMarkdown content={m.content} citations={m.citations ?? []} onInspect={inspectCitation} />

                  {(m.citations?.length ?? 0) > 0 && (
                    <div style={{ marginTop: 12, paddingTop: 10, borderTop: "1px solid var(--line)" }}>
                      <div style={{ fontSize: 12, color: "var(--mut)", marginBottom: 4 }}>Verified Evidence Citations (click to inspect):</div>
                      <div>
                        {m.citations!.map((c) => (
                          <button key={c.id} type="button" className="cite-pill" onClick={() => inspectCitation(c)}>
                            [{c.ref}] {c.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  {(m.recommended_actions?.length ?? 0) > 0 && (
                    <div style={{ marginTop: 10 }}>
                      <div style={{ fontSize: 12, color: "var(--mut)", marginBottom: 4 }}>Policy-Controlled Next Steps:</div>
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                        {m.recommended_actions!.map((act, ai) => (
                          <Link key={ai} href={act.href} className="cite-pill">
                            → {act.label}
                          </Link>
                        ))}
                      </div>
                    </div>
                  )}

                  {isLastAi && (m.follow_ups?.length ?? 0) > 0 && !busy && (
                    <div style={{ marginTop: 10 }}>
                      <div style={{ fontSize: 12, color: "var(--mut)" }}>Suggested follow-ups:</div>
                      <div>
                        {m.follow_ups!.map((fq, fi) => (
                          <button key={fi} type="button" className="chip" onClick={() => sendPrompt(fq)}>
                            {fq}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}

            {(busy || streamingText) && (
              <div className="msg-ai" aria-live="polite">
                <div style={{ fontSize: 12, fontWeight: 700, color: "var(--acc)", marginBottom: 6 }}>
                  Sentinel AI Copilot {busy ? "· Analysing authorised evidence…" : ""}
                </div>
                {streamingText ? (
                  <CopilotMarkdown content={streamingText} citations={[]} onInspect={inspectCitation} />
                ) : (
                  <p style={{ color: "var(--mut)", margin: 0 }}>Retrieving scoped workspace telemetry, playbooks, and incident context…</p>
                )}
              </div>
            )}
            <div ref={feedEndRef} />
          </div>

          <form
            className="copilot-composer"
            onSubmit={(e) => {
              e.preventDefault();
              if (!busy) sendPrompt(input);
            }}
          >
            <div style={{ display: "flex", gap: 8, alignItems: "flex-end" }}>
              <textarea
                id="copilot-input"
                aria-label="Ask Sentinel AI Copilot"
                rows={2}
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    if (!busy && input.trim().length >= 2) sendPrompt(input);
                  }
                }}
                placeholder="Ask about detected threats, incidents, compromised accounts, rules, integration health, or containment…"
                style={{ flex: 1, resize: "vertical", minHeight: 44 }}
              />
              {busy ? (
                <button type="button" className="sec" style={{ marginTop: 0 }} onClick={stopGeneration}>
                  Stop
                </button>
              ) : (
                <button type="submit" style={{ marginTop: 0 }} disabled={input.trim().length < 2}>
                  Send
                </button>
              )}
            </div>
          </form>
        </section>
      </div>

      {/* Live Authorised Evidence Inspector Drawer */}
      {inspected && (
        <div className="drawer-backdrop" onClick={() => setInspected(null)}>
          <aside className="drawer-panel" aria-label="Evidence inspector" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="badge">{inspected.cite.kind}</span>
              <button type="button" className="sec" style={{ marginTop: 0 }} onClick={() => setInspected(null)}>Close</button>
            </div>
            <h2 style={{ marginTop: 12 }}>{inspected.cite.label}</h2>
            <p style={{ fontSize: 13, color: "var(--mut)" }}>{inspected.cite.snippet}</p>
            {inspected.loading && <p>Verifying permissions and loading live record…</p>}
            {inspected.error && <p role="alert" className="err">{inspected.error}</p>}
            {inspected.detail && (
              <>
                <div className="md-code">
                  <pre style={{ margin: 0, whiteSpace: "pre-wrap" }}>{JSON.stringify(inspected.detail.record, null, 2)}</pre>
                </div>
                <p>
                  <ActionLink href={inspected.detail.href ?? inspected.cite.href}>
                    Open in {inspected.cite.kind} view
                  </ActionLink>
                </p>
              </>
            )}
          </aside>
        </div>
      )}
    </AppShell>
  );
}
