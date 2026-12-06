import { createHmac } from "node:crypto";
import { SentinelClient } from "../packages/sdk/dist/index.js";
import { OllamaProvider, runInvestigation } from "../packages/ai/dist/index.js";
import { makeApp, signUpVerified, enrolTotp } from "../apps/api/src/test-helpers.js";
import { processNextJob, handleEventProcess } from "../apps/worker/src/processor.js";

process.env.AI_PROVIDER = "ollama";
process.env.OLLAMA_BASE_URL = "http://localhost:11434";
process.env.OLLAMA_MODEL = "qwen2.5:1.5b";
process.env.OLLAMA_EMBED_MODEL = "all-minilm";

function totp(secret) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = "";
  for (const ch of secret.replace(/=+$/, "").toUpperCase()) bits += A.indexOf(ch).toString(2).padStart(5, "0");
  const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  const ctr = Buffer.alloc(8); ctr.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = createHmac("sha1", Buffer.from(out)).update(ctr).digest();
  const o = h[h.length - 1] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000)).padStart(6, "0");
}

const t = makeApp();
try {
  const owner = await signUpVerified(t.app, "liveAi");
  const { secret } = await enrolTotp(owner);
  const orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Live AI Org", slug: "live-ai-" + Date.now().toString(36) })).json.id;
  const appId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications`, { name: "Live App", criticality: "high" })).json.id;
  const envId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications/${appId}/environments`, { name: "prod", type: "production" })).json.id;
  const intId = (await owner.req("POST", `/api/v1/organisations/${orgId}/integrations`, { application_id: appId, environment_id: envId, name: "SDK", source_type: "typescript_sdk" })).json.id;

  await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
  const cred = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations/${intId}/credentials`, {});
  const fetchFn = async (url, init) => {
    const u = new URL(String(url));
    const r = await t.app.inject({ method: init?.method ?? "GET", url: u.pathname + u.search, headers: init?.headers, payload: init?.body });
    return new Response(r.body, { status: r.statusCode, headers: r.headers });
  };
  const sdk = new SentinelClient({ endpoint: "http://localhost:4000", apiKey: cred.json.token, fetchFn });

  // 1. Upload + approve playbook (real all-minilm 384d embedding)
  const doc = await owner.req("POST", `/api/v1/organisations/${orgId}/knowledge/documents`, {
    title: "Bulk Export Containment", source_type: "playbook",
    content: "When resource.bulk_export occurs, review the actor identity and propose session.revoke if unauthorised.",
  });
  await owner.req("POST", `/api/v1/organisations/${orgId}/knowledge/documents/${doc.json.id}/approve`, {});

  // 2. SDK ingest -> worker detection -> incident
  await sdk.send({ event_id: "live-ev-1", type: "resource.bulk_export", outcome: "success", actor: { id: "alice" } });
  const ollama = new OllamaProvider("http://localhost:11434", "qwen2.5:1.5b", "all-minilm");
  while (await processNextJob(t.pool, {
    "event.process": handleEventProcess,
    "investigation.run": (c, job) => runInvestigation(c, job.organisation_id, job.payload.investigation_id, ollama),
  })) {}

  const incId = (await owner.req("GET", `/api/v1/organisations/${orgId}/incidents`)).json.incidents[0].id;
  const inv = await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/investigations`, {});
  while (await processNextJob(t.pool, {
    "event.process": handleEventProcess,
    "investigation.run": (c, job) => runInvestigation(c, job.organisation_id, job.payload.investigation_id, ollama),
  })) {}

  const det = (await owner.req("GET", `/api/v1/organisations/${orgId}/investigations/${inv.json.id}`)).json;
  console.log("LIVE_AI_INVESTIGATION:", det.investigation.status, "provider:", det.investigation.provider, "model:", det.investigation.model, "validation:", det.report?.validation_status, "citations:", det.report?.citations?.length ?? 0);

  const cop = await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/copilot/messages`, { question: "Which actor triggered the bulk export?" });
  console.log("LIVE_AI_COPILOT:", cop.status, "answer:", cop.json.answer?.slice(0, 120), "citations:", cop.json.citations);
} finally {
  await t.close();
}
