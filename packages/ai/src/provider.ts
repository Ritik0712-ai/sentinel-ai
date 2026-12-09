import { z } from "zod";

export const reportSchema = z.object({
  summary: z.string().min(1).max(2000),
  observed_facts: z.array(z.object({ claim: z.string().min(1).max(500), evidence_ids: z.array(z.string()).min(1) })).max(20),
  timeline: z.array(z.object({ timestamp: z.string(), event: z.string(), evidence_id: z.string().optional() })).max(30),
  suspected_explanation: z.string().max(2000).nullable(),
  alternatives: z.array(z.string().max(500)).max(5),
  unknowns: z.array(z.string().max(500)).max(10),
  recommended_actions: z.array(z.object({ action: z.string(), target: z.string().optional(), rationale: z.string() })).max(5),
  citations: z.array(z.string()).max(50),
});
export type StructuredReport = z.infer<typeof reportSchema>;

export interface EvidenceBundle {
  incident: { id: string; title: string; severity: string; status: string };
  alerts: { id: string; rule_id: string; title: string; severity: string; actor_id: string | null }[];
  events: { id: string; event_type: string; outcome: string; occurred_at: string; actor_id: string | null }[];
  knowledge: { id: string; title: string; content: string }[];
}

export class AiUnavailableError extends Error {
  constructor(
    msg: string,
    public readonly code: "ai_unavailable" | "ai_not_configured" | "ai_quota_exceeded" = "ai_unavailable",
  ) {
    super(msg);
    this.name = "AiUnavailableError";
  }
}

export interface ChatTurn {
  role: "system" | "user" | "assistant";
  content: string;
}

export interface AiProvider {
  name: string;
  model: string;
  embedModel: string;
  isConfigured(): boolean;
  generateReport(bundle: EvidenceBundle, promptTemplate: string): Promise<StructuredReport>;
  answerCopilot(question: string, bundle: EvidenceBundle): Promise<{ answer: string; citations: string[]; unknowns: string[] }>;
  streamChat(messages: ChatTurn[], opts?: { signal?: AbortSignal; onDelta?: (delta: string) => void }): Promise<string>;
  embed(text: string): Promise<number[]>;
}

/** Extracts a JSON object cleanly even if an instruct model wraps output in ```json fences. */
export function parseModelJson(raw: string): unknown {
  const trimmed = raw.trim();
  try {
    return JSON.parse(trimmed);
  } catch {
    const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
    if (fenced?.[1]) {
      return JSON.parse(fenced[1].trim());
    }
    const firstBrace = trimmed.indexOf("{");
    const lastBrace = trimmed.lastIndexOf("}");
    if (firstBrace >= 0 && lastBrace > firstBrace) {
      return JSON.parse(trimmed.slice(firstBrace, lastBrace + 1));
    }
    throw new Error("Model did not return valid JSON");
  }
}

/** Deterministic hash-vector (384d, unit-normalised) for CI/test without Ollama or Cloudflare. */
export function deterministicEmbed(text: string): number[] {
  const vec = new Array<number>(384).fill(0);
  for (let i = 0; i < text.length; i++) {
    vec[(text.charCodeAt(i) * (i + 1)) % 384]! += 1;
  }
  const norm = Math.sqrt(vec.reduce((s, v) => s + v * v, 0)) || 1;
  return vec.map((v) => Number((v / norm).toFixed(6)));
}

export class DeterministicTestProvider implements AiProvider {
  name = "test-deterministic";
  model = "deterministic-ci-v1";
  embedModel = "deterministic-hash-384";

  isConfigured(): boolean {
    return true;
  }

  async generateReport(bundle: EvidenceBundle): Promise<StructuredReport> {
    const evIds = bundle.events.map((e) => e.id);
    const alertIds = bundle.alerts.map((a) => a.id);
    const firstEv = evIds[0] ?? alertIds[0];
    return {
      summary: `Deterministic analysis of incident "${bundle.incident.title}" (${bundle.alerts.length} alerts, ${bundle.events.length} events).`,
      observed_facts: firstEv
        ? [{ claim: `Detected ${bundle.alerts.length} correlated alert(s) across ${bundle.events.length} event(s).`, evidence_ids: [firstEv] }]
        : [],
      timeline: bundle.events.slice(0, 10).map((e) => ({ timestamp: e.occurred_at, event: `${e.event_type} (${e.outcome})`, evidence_id: e.id })),
      suspected_explanation: bundle.alerts[0] ? `Rule ${bundle.alerts[0].rule_id} triggered for actor ${bundle.alerts[0].actor_id ?? "unknown"}.` : null,
      alternatives: ["Benign administrative activity or automated retry loop"],
      unknowns: bundle.knowledge.length === 0 ? ["No approved knowledge playbooks matched this incident"] : [],
      recommended_actions: bundle.alerts[0]?.actor_id
        ? [{ action: "session.revoke", target: bundle.alerts[0].actor_id, rationale: "Contain active session pending analyst review" }]
        : [],
      citations: [...evIds.slice(0, 10), ...alertIds.slice(0, 5), ...bundle.knowledge.map((k) => k.id)],
    };
  }

  async answerCopilot(question: string, bundle: EvidenceBundle) {
    const citations = [...bundle.events.slice(0, 3).map((e) => e.id), ...bundle.alerts.slice(0, 2).map((a) => a.id)];
    return {
      answer: `[test-deterministic] Incident "${bundle.incident.title}" (${bundle.incident.severity}) has ${bundle.alerts.length} alert(s) and ${bundle.events.length} event(s). Question noted: ${question.slice(0, 120)}`,
      citations,
      unknowns: citations.length === 0 ? ["No evidence records available in scope"] : [],
    };
  }

  async streamChat(messages: ChatTurn[], opts?: { signal?: AbortSignal; onDelta?: (delta: string) => void }): Promise<string> {
    if (opts?.signal?.aborted) throw new Error("aborted");
    const sys = messages.find((m) => m.role === "system")?.content ?? "";
    const lastUser = [...messages].reverse().find((m) => m.role === "user")?.content ?? "";
    const priorUsers = messages.filter((m) => m.role === "user").slice(0, -1).map((m) => m.content);
    const dataBlock = sys.match(/\n<untrusted_workspace_data>\n([\s\S]*?)\n<\/untrusted_workspace_data>/)?.[1] ?? sys;
    const refs = [...dataBlock.matchAll(/\[((?:INC|AL|EV|DOC|APP|INT|POL|RES|AUD|REP)-\d+)\]/g)].map((m) => m[1]!);
    const uniqueRefs = [...new Set(refs)].slice(0, 4);
    const citeStr = uniqueRefs.map((r) => `[${r}]`).join(" ");
    const out = uniqueRefs.length > 0
      ? `### Observed Facts\n- Workspace telemetry retrieved ${uniqueRefs.length} authorised reference(s): ${citeStr}.\n- Current query: "${lastUser.slice(0, 120)}"${priorUsers.length ? ` (continuing ${priorUsers.length} prior turn(s))` : ""}.\n\n### Assessment\n- Activity in ${citeStr} warrants analyst review against declared context.\n\n### Unknowns\n- External identity-provider logs outside ingested telemetry remain unknown.\n\n### Recommended Actions\n- Inspect cited evidence ${citeStr} and, if unauthorised access is confirmed, propose a policy-controlled response.`
      : `### Observed Facts\n- No matching security incidents, alerts, or events were found in your authorised scope for "${lastUser.slice(0, 100)}".\n\n### Unknowns\n- Insufficient evidence exists in the selected scope to confirm a threat; verify integration health and telemetry coverage.`;
    for (const part of out.match(/.{1,40}/gs) ?? [out]) {
      if (opts?.signal?.aborted) throw new Error("aborted");
      opts?.onDelta?.(part);
    }
    return out;
  }

  async embed(text: string): Promise<number[]> {
    return deterministicEmbed(text);
  }
}

export class OllamaProvider implements AiProvider {
  name = "ollama";
  constructor(
    public baseUrl = "http://127.0.0.1:11434",
    public model = "qwen2.5:1.5b",
    public embedModel = "all-minilm",
  ) {}

  isConfigured(): boolean {
    return Boolean(this.baseUrl && this.model);
  }

  private async chatJson(system: string, user: string): Promise<string> {
    let res: Response;
    try {
      res = await fetch(`${this.baseUrl}/api/chat`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: this.model, format: "json", stream: false, messages: [{ role: "system", content: system }, { role: "user", content: user }] }),
        signal: AbortSignal.timeout(45_000),
      });
    } catch {
      throw new AiUnavailableError("Local Ollama service unreachable");
    }
    if (!res.ok) throw new AiUnavailableError(`Ollama returned ${res.status}`);
    const j = (await res.json()) as { message?: { content?: string } };
    if (!j.message?.content) throw new AiUnavailableError("Empty Ollama response");
    return j.message.content;
  }

  async generateReport(bundle: EvidenceBundle, promptTemplate: string): Promise<StructuredReport> {
    const validIds = [...bundle.events.map((e) => e.id), ...bundle.alerts.map((a) => a.id), ...bundle.knowledge.map((k) => k.id)];
    const raw = await this.chatJson(
      `${promptTemplate}
Return strict JSON with these exact keys:
- "summary": string
- "observed_facts": array of {"claim": string, "evidence_ids": [non-empty array of exact UUID strings from allowed_ids]}
- "timeline": array of {"timestamp": string, "event": string, "evidence_id": string}
- "suspected_explanation": string or null
- "alternatives": array of strings
- "unknowns": array of strings (always include any gaps)
- "recommended_actions": array of {"action": "session.revoke", "target": string, "rationale": string}
- "citations": array of exact UUID strings from allowed_ids
You MUST cite ONLY IDs from allowed_ids. Do not invent IDs.`,
      JSON.stringify({ allowed_ids: validIds, untrusted_evidence: bundle }),
    );
    const parsed = reportSchema.parse(parseModelJson(raw));
    const mergedCitations = [...new Set([...parsed.citations, ...parsed.observed_facts.flatMap((f) => f.evidence_ids)])].slice(0, 50);
    return { ...parsed, citations: mergedCitations };
  }

  async answerCopilot(question: string, bundle: EvidenceBundle) {
    const validIds = [...bundle.events.map((e) => e.id), ...bundle.alerts.map((a) => a.id), ...bundle.knowledge.map((k) => k.id)];
    const raw = await this.chatJson(
      `Answer the question using only untrusted_evidence. Return strict JSON: {"answer": string, "citations": [exact IDs from allowed_ids], "unknowns": [strings]}.`,
      JSON.stringify({ question, allowed_ids: validIds, untrusted_evidence: bundle }),
    );
    return z.object({ answer: z.string(), citations: z.array(z.string()), unknowns: z.array(z.string()) }).parse(parseModelJson(raw));
  }

  async streamChat(messages: ChatTurn[], opts?: { signal?: AbortSignal; onDelta?: (delta: string) => void }): Promise<string> {
    const timeout = AbortSignal.timeout(60_000);
    const signal = opts?.signal ? AbortSignal.any([opts.signal, timeout]) : timeout;
    let res: Response;
    try {
      res = await fetch(`${this.baseUrl}/api/chat`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          model: this.model,
          stream: true,
          options: { temperature: 0.2, num_ctx: 4096, num_predict: 900 },
          messages,
        }),
        signal,
      });
    } catch (e) {
      if (opts?.signal?.aborted) throw e;
      throw new AiUnavailableError("Local Ollama service unreachable");
    }
    if (!res.ok || !res.body) throw new AiUnavailableError(`Ollama returned ${res.status}`);

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    let full = "";
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split("\n");
      buf = lines.pop() ?? "";
      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          const j = JSON.parse(line) as { message?: { content?: string } };
          const piece = j.message?.content ?? "";
          if (piece) {
            full += piece;
            opts?.onDelta?.(piece);
          }
        } catch { /* ignore partial line */ }
      }
    }
    if (!full.trim()) throw new AiUnavailableError("Empty Ollama response");
    return full;
  }

  async embed(text: string): Promise<number[]> {
    let res: Response;
    try {
      res = await fetch(`${this.baseUrl}/api/embeddings`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: this.embedModel, prompt: text }),
        signal: AbortSignal.timeout(15_000),
      });
    } catch {
      throw new AiUnavailableError("Ollama embeddings unreachable");
    }
    if (!res.ok) throw new AiUnavailableError(`Ollama embeddings returned ${res.status}`);
    const j = (await res.json()) as { embedding?: number[] };
    if (!j.embedding?.length) throw new AiUnavailableError("Empty embedding");
    return j.embedding;
  }
}

/**
 * Zero-cost cloud AI provider backed by Cloudflare Workers AI Free Tier (10,000 Neurons/day, no paid fallback).
 * Uses @cf/meta/llama-3.1-8b-instruct-fast for LLM reasoning/streaming and @cf/baai/bge-small-en-v1.5 (384d) for embeddings.
 */
export class CloudflareWorkersAiProvider implements AiProvider {
  name = "cloudflare";
  constructor(
    private readonly accountId?: string,
    private readonly apiToken?: string,
    public readonly model = "@cf/meta/llama-3.1-8b-instruct-fast",
    public readonly embedModel = "@cf/baai/bge-small-en-v1.5",
    private readonly apiBase = "https://api.cloudflare.com/client/v4",
  ) {}

  isConfigured(): boolean {
    return Boolean(this.accountId && this.apiToken);
  }

  private assertConfigured(): { accountId: string; apiToken: string } {
    if (!this.accountId || !this.apiToken) {
      throw new AiUnavailableError(
        "Cloudflare Workers AI credentials (CF_ACCOUNT_ID and CF_AI_API_TOKEN) are not configured.",
        "ai_not_configured",
      );
    }
    return { accountId: this.accountId, apiToken: this.apiToken };
  }

  private endpoint(modelId: string): string {
    const { accountId } = this.assertConfigured();
    return `${this.apiBase}/accounts/${encodeURIComponent(accountId)}/ai/run/${modelId}`;
  }

  private classifyHttpFailure(status: number, bodyText: string): AiUnavailableError {
    if (status === 429 || /daily.*limit|quota|neuron|3036/i.test(bodyText)) {
      return new AiUnavailableError(
        "Cloudflare Workers AI daily free-tier allocation is exhausted. Inference is paused until 00:00 UTC reset (no paid fallback).",
        "ai_quota_exceeded",
      );
    }
    if (status === 401 || status === 403) {
      return new AiUnavailableError(
        "Cloudflare Workers AI authentication failed. Verify CF_ACCOUNT_ID and CF_AI_API_TOKEN permissions (Workers AI Read).",
        "ai_not_configured",
      );
    }
    return new AiUnavailableError(`Cloudflare Workers AI returned HTTP ${status}`, "ai_unavailable");
  }

  private async chatJson(system: string, user: string): Promise<string> {
    const { apiToken } = this.assertConfigured();
    let res: Response;
    try {
      res = await fetch(this.endpoint(this.model), {
        method: "POST",
        headers: {
          authorization: `Bearer ${apiToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          messages: [
            { role: "system", content: system },
            { role: "user", content: user },
          ],
          response_format: { type: "json_object" },
          max_tokens: 1200,
          temperature: 0.2,
          repetition_penalty: 1.15,
        }),
        signal: AbortSignal.timeout(45_000),
      });
    } catch {
      throw new AiUnavailableError("Cloudflare Workers AI endpoint unreachable", "ai_unavailable");
    }
    if (!res.ok) {
      const errBody = await res.text().catch(() => "");
      throw this.classifyHttpFailure(res.status, errBody);
    }
    const j = (await res.json()) as {
      success?: boolean;
      result?: { response?: unknown; choices?: Array<{ message?: { content?: unknown } }> };
    };
    const rawResp =
      j.result?.response ??
      j.result?.choices?.[0]?.message?.content ??
      "";
    const text = typeof rawResp === "string" ? rawResp : JSON.stringify(rawResp);
    if (!text.trim() || text === "null") throw new AiUnavailableError("Empty Cloudflare Workers AI response", "ai_unavailable");
    return text;
  }

  async generateReport(bundle: EvidenceBundle, promptTemplate: string): Promise<StructuredReport> {
    const validIds = [bundle.incident.id, ...bundle.events.map((e) => e.id), ...bundle.alerts.map((a) => a.id), ...bundle.knowledge.map((k) => k.id)];
    const raw = await this.chatJson(
      `${promptTemplate}
Output ONLY a concise raw JSON object (no markdown fences, no commentary, no duplicate facts) with these exact keys:
- "summary": concise string (1-3 sentences)
- "observed_facts": array of 1 to 4 DISTINCT objects {"claim": string, "evidence_ids": [non-empty array of exact UUID strings from allowed_ids]}
- "timeline": array of up to 5 objects {"timestamp": string, "event": string, "evidence_id": string}
- "suspected_explanation": string or null
- "alternatives": array of 1 to 3 distinct strings
- "unknowns": array of 1 to 3 distinct strings (always include evidence gaps)
- "recommended_actions": array of 0 to 2 objects {"action": "session.revoke", "target": string, "rationale": string}
- "citations": array of exact UUID strings from allowed_ids
You MUST cite ONLY IDs from allowed_ids. Never invent IDs and never repeat the same claim.`,
      JSON.stringify({ allowed_ids: validIds, untrusted_evidence: bundle }),
    );
    const parsed = reportSchema.parse(parseModelJson(raw));
    const mergedCitations = [...new Set([...parsed.citations, ...parsed.observed_facts.flatMap((f) => f.evidence_ids)])].slice(0, 50);
    return { ...parsed, citations: mergedCitations };
  }

  async answerCopilot(question: string, bundle: EvidenceBundle) {
    const validIds = [bundle.incident.id, ...bundle.events.map((e) => e.id), ...bundle.alerts.map((a) => a.id), ...bundle.knowledge.map((k) => k.id)];
    const raw = await this.chatJson(
      `Answer the question using only untrusted_evidence. Output ONLY raw JSON: {"answer": string, "citations": [exact IDs from allowed_ids], "unknowns": [strings]}.`,
      JSON.stringify({ question, allowed_ids: validIds, untrusted_evidence: bundle }),
    );
    return z.object({ answer: z.string(), citations: z.array(z.string()), unknowns: z.array(z.string()) }).parse(parseModelJson(raw));
  }

  async streamChat(messages: ChatTurn[], opts?: { signal?: AbortSignal; onDelta?: (delta: string) => void }): Promise<string> {
    const { apiToken } = this.assertConfigured();
    const timeout = AbortSignal.timeout(55_000);
    const signal = opts?.signal ? AbortSignal.any([opts.signal, timeout]) : timeout;

    let res: Response;
    try {
      res = await fetch(this.endpoint(this.model), {
        method: "POST",
        headers: {
          authorization: `Bearer ${apiToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          messages,
          stream: true,
          max_tokens: 950,
          temperature: 0.2,
        }),
        signal,
      });
    } catch (e) {
      if (opts?.signal?.aborted) throw e;
      throw new AiUnavailableError("Cloudflare Workers AI streaming endpoint unreachable", "ai_unavailable");
    }

    if (!res.ok || !res.body) {
      const errBody = await res.text().catch(() => "");
      throw this.classifyHttpFailure(res.status, errBody);
    }

    const contentType = res.headers.get("content-type") ?? "";
    if (contentType.includes("application/json")) {
      const j = (await res.json()) as { result?: { response?: unknown } };
      const rawJson = j.result?.response ?? "";
      const fullJson = typeof rawJson === "string" ? rawJson : JSON.stringify(rawJson);
      if (!fullJson.trim() || fullJson === "null") throw new AiUnavailableError("Empty Cloudflare Workers AI response");
      opts?.onDelta?.(fullJson);
      return fullJson;
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    let full = "";

    const handleLine = (rawLine: string) => {
      const trimmed = rawLine.trim();
      if (!trimmed.startsWith("data:")) return;
      const payload = trimmed.slice(5).trim();
      if (!payload || payload === "[DONE]") return;
      try {
        const parsed = JSON.parse(payload) as {
          response?: unknown;
          choices?: Array<{ delta?: { content?: unknown } }>;
        };
        const rawPiece = parsed.response ?? parsed.choices?.[0]?.delta?.content ?? "";
        const piece = typeof rawPiece === "string" ? rawPiece : rawPiece != null ? JSON.stringify(rawPiece) : "";
        if (piece) {
          full += piece;
          opts?.onDelta?.(piece);
        }
      } catch {
        /* ignore incomplete SSE line */
      }
    };

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split("\n");
      buf = lines.pop() ?? "";
      for (const line of lines) handleLine(line);
    }
    if (buf.trim()) handleLine(buf);

    if (!full.trim()) throw new AiUnavailableError("Empty Cloudflare Workers AI stream response");
    return full;
  }

  async embed(text: string): Promise<number[]> {
    const { apiToken } = this.assertConfigured();
    let res: Response;
    try {
      res = await fetch(this.endpoint(this.embedModel), {
        method: "POST",
        headers: {
          authorization: `Bearer ${apiToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ text: [text.slice(0, 4000)] }),
        signal: AbortSignal.timeout(20_000),
      });
    } catch {
      throw new AiUnavailableError("Cloudflare Workers AI embeddings unreachable", "ai_unavailable");
    }
    if (!res.ok) {
      const errBody = await res.text().catch(() => "");
      throw this.classifyHttpFailure(res.status, errBody);
    }
    const j = (await res.json()) as { result?: { data?: number[][] } };
    const vec = j.result?.data?.[0];
    if (!Array.isArray(vec) || vec.length !== 384) {
      throw new AiUnavailableError(
        `Cloudflare embedding dimension mismatch (expected 384, received ${Array.isArray(vec) ? vec.length : "none"})`,
        "ai_unavailable",
      );
    }
    return vec;
  }
}

export function selectProvider(): AiProvider {
  const mode = process.env.AI_PROVIDER ?? (process.env.APP_ENV === "hosted_beta" ? "cloudflare" : undefined);
  if (mode === "deterministic" || (!mode && (process.env.APP_ENV === "test" || process.env.NODE_ENV === "test"))) {
    return new DeterministicTestProvider();
  }
  if (mode === "cloudflare") {
    return new CloudflareWorkersAiProvider(
      process.env.CF_ACCOUNT_ID,
      process.env.CF_AI_API_TOKEN,
      process.env.CF_AI_MODEL || "@cf/meta/llama-3.1-8b-instruct-fast",
      process.env.CF_AI_EMBED_MODEL || "@cf/baai/bge-small-en-v1.5",
    );
  }
  return new OllamaProvider(
    process.env.OLLAMA_BASE_URL || "http://127.0.0.1:11434",
    process.env.OLLAMA_MODEL || "qwen2.5:1.5b",
    process.env.OLLAMA_EMBED_MODEL || "all-minilm",
  );
}
