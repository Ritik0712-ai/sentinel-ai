import { SentinelClient } from "../packages/sdk/dist/index.js";
import { makeApp, signUpVerified, enrolTotp } from "../apps/api/src/test-helpers.js";
import { processNextJob } from "../apps/worker/src/processor.js";

process.env.NODE_ENV = "development";
process.env.AI_PROVIDER = "ollama";
process.env.OLLAMA_BASE_URL = "http://localhost:11434";
process.env.OLLAMA_MODEL = "qwen2.5:1.5b";
process.env.OLLAMA_EMBED_MODEL = "all-minilm";

const t = makeApp();
try {
  const owner = await signUpVerified(t.app, "ollamaCop");
  const { secret } = await enrolTotp(owner);
  const { totp } = await import("../apps/api/src/test-helpers.js");
  const orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Live Copilot Org", slug: "live-cop-" + Date.now().toString(36) })).json.id;
  const appId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications`, { name: "Vault API", criticality: "critical" })).json.id;
  const envId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications/${appId}/environments`, { name: "prod", type: "production" })).json.id;
  const intId = (await owner.req("POST", `/api/v1/organisations/${orgId}/integrations`, { application_id: appId, environment_id: envId, name: "Vault SDK", source_type: "typescript_sdk" })).json.id;

  await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
  const cred = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations/${intId}/credentials`, {});
  const doc = await owner.req("POST", `/api/v1/organisations/${orgId}/knowledge/documents`, {
    title: "Credential Stuffing Containment", source_type: "playbook",
    content: "When repeated authentication failures are followed by bulk export, propose session.revoke through approval policy.",
  });
  await owner.req("POST", `/api/v1/organisations/${orgId}/knowledge/documents/${doc.json.id}/approve`, {});

  const fetchFn = async (url, init) => {
    const u = new URL(String(url));
    const r = await t.app.inject({ method: init?.method ?? "GET", url: u.pathname + u.search, headers: init?.headers, payload: init?.body });
    return new Response(r.body, { status: r.statusCode, headers: r.headers });
  };
  const sdk = new SentinelClient({ endpoint: "http://localhost:4000", apiKey: cred.json.token, fetchFn });
  await sdk.send({ event_id: "cop-live-1", type: "resource.bulk_export", outcome: "success", actor: { id: "compromised.carol" } });
  while (await processNextJob(t.pool)) {}

  const th = await owner.req("POST", `/api/v1/organisations/${orgId}/copilot/threads`, {});
  const tid = th.json.id;

  // Turn 1: live Ollama SSE stream
  const s1 = await t.app.inject({
    method: "POST",
    url: `/api/v1/organisations/${orgId}/copilot/threads/${tid}/messages`,
    headers: { origin: "http://localhost:3000", cookie: owner.cookie, "content-type": "application/json" },
    payload: JSON.stringify({ question: "What security threats have been detected today?", stream: true }),
  });
  if (!s1.body.includes("event: delta") || !s1.body.includes("event: done")) {
    throw new Error("SSE stream failed: " + s1.body.slice(0, 300));
  }

  // Turn 2: multi-turn follow-up (JSON)
  const s2 = await owner.req("POST", `/api/v1/organisations/${orgId}/copilot/threads/${tid}/messages`, {
    question: "Which user account triggered that bulk export and what containment step applies?",
  });
  if (s2.status !== 201 || s2.json.assistant_message.provider !== "ollama") {
    throw new Error("Turn 2 failed: " + JSON.stringify(s2.json));
  }
  console.log("LIVE_OLLAMA_COPILOT_PASS:", {
    provider: s2.json.assistant_message.provider,
    model: s2.json.assistant_message.model,
    latency_ms: s2.json.assistant_message.latency_ms,
    citations: s2.json.assistant_message.citations.map((c) => c.label),
    preview: s2.json.assistant_message.content.slice(0, 180).replace(/\n/g, " "),
  });

  // Verify offline error handling when Ollama URL is unreachable
  process.env.OLLAMA_BASE_URL = "http://127.0.0.1:19999";
  const offline = await owner.req("POST", `/api/v1/organisations/${orgId}/copilot/threads/${tid}/messages`, {
    question: "Test offline error state",
  });
  if (offline.status !== 503) throw new Error(`Expected 503 offline, got ${offline.status}`);
  console.log("OFFLINE_ERROR_STATE_PASS:", offline.status, offline.json.error.code);
} finally {
  await t.close();
}
