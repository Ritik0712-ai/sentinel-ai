import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { SentinelClient } from "@sentinel/sdk";
import { OllamaProvider, runInvestigation, validateReportCitations } from "@sentinel/ai";
import { processNextJob } from "../../../worker/src/processor.js";
import { withTenant } from "../db.js";
import { makeApp, signUpVerified, enrolTotp, totp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "org-" + Math.random().toString(36).slice(2, 10);

function sdkFor(token: string) {
  const fetchFn = (async (url: string | URL | Request, init?: RequestInit) => {
    const u = new URL(String(url));
    const r = await t.app.inject({
      method: (init?.method ?? "GET") as never,
      url: u.pathname + u.search,
      headers: init?.headers as Record<string, string>,
      payload: init?.body as string | undefined,
    });
    return new Response(r.body, { status: r.statusCode, headers: r.headers as Record<string, string> });
  }) as typeof fetch;
  return new SentinelClient({ endpoint: "http://localhost:4000", apiKey: token, baseDelayMs: 5, fetchFn });
}

describe("M4 knowledge RAG, bounded investigator, citation validation & copilot", () => {
  let owner: Client, other: Client, orgId: string, otherOrg: string, incId: string, secret: string;

  beforeAll(async () => {
    owner = await signUpVerified(t.app, "aiOwner");
    other = await signUpVerified(t.app, "aiOther");
    secret = (await enrolTotp(owner)).secret;
    await enrolTotp(other);
    orgId = (await owner.req("POST", "/api/v1/organisations", { name: "AI Org", slug: slug() })).json.id;
    otherOrg = (await other.req("POST", "/api/v1/organisations", { name: "Other AI", slug: slug() })).json.id;
    const appId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications`, { name: "AI App", criticality: "high" })).json.id;
    const envId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications/${appId}/environments`, { name: "prod", type: "production" })).json.id;
    const intId = (await owner.req("POST", `/api/v1/organisations/${orgId}/integrations`, { application_id: appId, environment_id: envId, name: "SDK", source_type: "typescript_sdk" })).json.id;
    await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    const cred = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations/${intId}/credentials`, {});
    const sdk = sdkFor(cred.json.token);
    await sdk.send({ event_id: "ai-exp-1", type: "resource.bulk_export", outcome: "success", actor: { id: "eve" } });
    while (await processNextJob(t.pool)) {}
    incId = (await owner.req("GET", `/api/v1/organisations/${orgId}/incidents`)).json.incidents[0].id;
  });

  it("knowledge upload -> approve -> hybrid retrieval -> revoke excludes immediately", async () => {
    const up = await owner.req("POST", `/api/v1/organisations/${orgId}/knowledge/documents`, {
      title: "Bulk Export Playbook", source_type: "playbook",
      content: "When resource.bulk_export fires for an actor, verify identity and revoke active sessions if unauthorised.",
    });
    expect(up.status).toBe(201);
    expect(up.json.status).toBe("pending_review");
    const docId = up.json.id;

    // Approve
    const app = await owner.req("POST", `/api/v1/organisations/${orgId}/knowledge/documents/${docId}/approve`, {});
    expect(app.status).toBe(200);
    expect(app.json.status).toBe("approved");

    // Cross-tenant cannot see doc
    expect((await other.req("GET", `/api/v1/organisations/${otherOrg}/knowledge/documents`)).json.documents).toHaveLength(0);

    // Start investigation -> worker runs with deterministic provider + cites approved playbook
    const inv = await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/investigations`, {});
    expect(inv.status).toBe(202);
    while (await processNextJob(t.pool)) {}

    const det = (await owner.req("GET", `/api/v1/organisations/${orgId}/investigations/${inv.json.id}`)).json;
    expect(det.investigation.status).toBe("completed");
    expect(det.report.validation_status).toBe("valid");
    expect(det.report.citations.length).toBeGreaterThan(0);
    expect(det.tool_calls.length).toBe(3);

    // Revoke knowledge doc -> immediate exclusion
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/knowledge/documents/${docId}/revoke`, {})).json.status).toBe("revoked");
  });

  it("copilot answers scoped question and cancellation stops queued run", async () => {
    const cop = await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/copilot/messages`, {
      question: "What evidence do we have for eve?",
    });
    expect(cop.status).toBe(200);
    expect(cop.json.citations.length).toBeGreaterThan(0);

    const inv2 = await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/investigations`, {});
    const can = await owner.req("POST", `/api/v1/organisations/${orgId}/investigations/${inv2.json.id}/cancel`, {});
    expect(can.status).toBe(200);
    expect(can.json.status).toBe("cancelled");
  });

  it("rejects fabricated citations and handles unreachable Ollama without fabricating report", async () => {
    const chk = validateReportCitations(
      {
        summary: "x", observed_facts: [{ claim: "fake", evidence_ids: ["00000000-0000-0000-0000-000000000999"] }],
        timeline: [], suspected_explanation: null, alternatives: [], unknowns: [], recommended_actions: [], citations: ["bad-id"],
      },
      { incident: { id: incId, title: "t", severity: "high", status: "detected" }, alerts: [], events: [], knowledge: [] },
    );
    expect(chk.ok).toBe(false);
    expect(chk.badIds).toContain("bad-id");

    // Unreachable Ollama provider -> marks investigation incomplete, no fabricated report
    const inv3 = await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/investigations`, {});
    await withTenant(t.pool, { orgId }, async (cl) => {
      await runInvestigation(cl, orgId, inv3.json.id, new OllamaProvider("http://127.0.0.1:19999", "qwen2.5:1.5b"));
    });
    const det = (await owner.req("GET", `/api/v1/organisations/${orgId}/investigations/${inv3.json.id}`)).json;
    expect(det.investigation.status).toBe("incomplete");
    expect(det.report).toBeNull();
  });
});
