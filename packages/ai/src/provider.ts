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
  constructor(msg: string) { super(msg); }
}

export interface AiProvider {
  name: string;
  model: string;
  generateReport(bundle: EvidenceBundle, promptTemplate: string): Promise<StructuredReport>;
  answerCopilot(question: string, bundle: EvidenceBundle): Promise<{ answer: string; citations: string[]; unknowns: string[] }>;
  embed(text: string): Promise<number[]>;
}

/** Deterministic hash-vector (384d, unit-normalised) for CI/test without Ollama. */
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

  async embed(text: string): Promise<number[]> {
    return deterministicEmbed(text);
  }
}

export class OllamaProvider implements AiProvider {
  name = "ollama";
  constructor(public baseUrl = "http://127.0.0.1:11434", public model = "qwen2.5:1.5b", public embedModel = "all-minilm") {}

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
    const raw = await this.chatJson(
      `${promptTemplate}\nReturn strict JSON matching {summary, observed_facts:[{claim,evidence_ids}], timeline:[{timestamp,event,evidence_id}], suspected_explanation, alternatives, unknowns, recommended_actions:[{action,target,rationale}], citations}. Cite ONLY IDs present in the provided untrusted_evidence.`,
      JSON.stringify({ untrusted_evidence: bundle }),
    );
    return reportSchema.parse(JSON.parse(raw));
  }

  async answerCopilot(question: string, bundle: EvidenceBundle) {
    const raw = await this.chatJson(
      "Answer using only untrusted_evidence. Return JSON {answer, citations, unknowns}. Cite only exact IDs from evidence.",
      JSON.stringify({ question, untrusted_evidence: bundle }),
    );
    return z.object({ answer: z.string(), citations: z.array(z.string()), unknowns: z.array(z.string()) }).parse(JSON.parse(raw));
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

export function selectProvider(): AiProvider {
  if (process.env.AI_PROVIDER === "deterministic" || process.env.NODE_ENV === "test") {
    return new DeterministicTestProvider();
  }
  return new OllamaProvider(process.env.OLLAMA_BASE_URL, process.env.OLLAMA_MODEL);
}
