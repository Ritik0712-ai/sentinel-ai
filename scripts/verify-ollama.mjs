import { OllamaProvider } from "../packages/ai/dist/index.js";

const p = new OllamaProvider(process.env.OLLAMA_BASE_URL ?? "http://127.0.0.1:11434", process.env.OLLAMA_MODEL ?? "qwen2.5:1.5b", process.env.OLLAMA_EMBED_MODEL ?? "all-minilm");
const t0 = Date.now();
const vec = await p.embed("Repeated authentication failure for user");
console.log(`Embed OK: dim=${vec.length} latency=${Date.now() - t0}ms`);
const t1 = Date.now();
const rep = await p.generateReport({
  incident: { id: "inc-1", title: "Repeated auth failures", severity: "medium", status: "detected" },
  alerts: [{ id: "al-1", rule_id: "RULE-01", title: "5 failures", severity: "medium", actor_id: "bob" }],
  events: [{ id: "ev-1", event_type: "authentication.failure", outcome: "failure", occurred_at: new Date().toISOString(), actor_id: "bob" }],
  knowledge: [],
}, "Analyse scoped incident evidence and cite ONLY provided IDs.");
console.log(`Report OK: citations=${rep.citations.join(",")} latency=${Date.now() - t1}ms`);
