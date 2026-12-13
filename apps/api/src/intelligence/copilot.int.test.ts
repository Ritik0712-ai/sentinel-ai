import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { SentinelClient } from "@sentinel/sdk";
import { postProcessCopilotAnswer } from "@sentinel/ai";
import { processNextJob } from "../../../worker/src/processor.js";
import { makeApp, signUpVerified, enrolTotp, totp, Client, mailTo, linkIn } from "../test-helpers.js";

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

describe("Dedicated Organisation-Aware AI Copilot (persistence, streaming, RBAC, citations)", () => {
  let owner: Client, dev: Client, viewer: Client, otherTenant: Client;
  let orgId: string, otherOrgId: string, appId: string, envId: string, incId: string, devMemberId: string, secret: string;

  beforeAll(async () => {
    owner = await signUpVerified(t.app, "copOwner");
    dev = await signUpVerified(t.app, "copDev");
    viewer = await signUpVerified(t.app, "copViewer");
    otherTenant = await signUpVerified(t.app, "copOther");

    secret = (await enrolTotp(owner)).secret;
    await enrolTotp(otherTenant);

    orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Copilot Security Org", slug: slug() })).json.id;
    otherOrgId = (await otherTenant.req("POST", "/api/v1/organisations", { name: "Other Tenant Org", slug: slug() })).json.id;

    // Invite developer & viewer
    await owner.req("POST", `/api/v1/organisations/${orgId}/invitations`, { email: dev.email, role: "developer" });
    const devTok = linkIn(await mailTo(dev.email, "invited")).split("/").pop()!;
    await dev.req("POST", "/api/v1/invitations/accept", { token: devTok });

    await owner.req("POST", `/api/v1/organisations/${orgId}/invitations`, { email: viewer.email, role: "viewer" });
    const viewTok = linkIn(await mailTo(viewer.email, "invited")).split("/").pop()!;
    await viewer.req("POST", "/api/v1/invitations/accept", { token: viewTok });

    const members = (await owner.req("GET", `/api/v1/organisations/${orgId}/members`)).json.members;
    devMemberId = members.find((m: { email: string }) => m.email === dev.email.toLowerCase()).id;

    // Seed App, Env, Playbook, SDK events -> Incident
    appId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications`, { name: "Payments Core", criticality: "critical" })).json.id;
    envId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications/${appId}/environments`, { name: "prod", type: "production" })).json.id;
    const intId = (await owner.req("POST", `/api/v1/organisations/${orgId}/integrations`, { application_id: appId, environment_id: envId, name: "Payments SDK", source_type: "typescript_sdk" })).json.id;

    await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    const cred = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations/${intId}/credentials`, {});
    const doc = await owner.req("POST", `/api/v1/organisations/${orgId}/knowledge/documents`, {
      title: "ATO Response Playbook", source_type: "playbook",
      content: "For suspected account takeover after bulk export, validate actor IP against baseline and propose session.revoke.",
    });
    await owner.req("POST", `/api/v1/organisations/${orgId}/knowledge/documents/${doc.json.id}/approve`, {});

    await sdkFor(cred.json.token).send({ event_id: "cop-ev-1", type: "resource.bulk_export", outcome: "success", actor: { id: "mallory" } });
    while (await processNextJob(t.pool)) {}
    incId = (await owner.req("GET", `/api/v1/organisations/${orgId}/incidents`)).json.incidents[0].id;
  });

  it("bootstraps contextual suggestions, persists multi-turn threads, streams SSE, renames, regenerates, inspects evidence & deletes", async () => {
    const boot = await owner.req("GET", `/api/v1/organisations/${orgId}/copilot/bootstrap`);
    expect(boot.status).toBe(200);
    expect(boot.json.suggestion_groups.length).toBe(7);
    expect(JSON.stringify(boot.json.suggestion_groups)).toContain("Payments Core");

    // Create org-wide thread
    const th = await owner.req("POST", `/api/v1/organisations/${orgId}/copilot/threads`, {});
    expect(th.status).toBe(201);
    const tid = th.json.id as string;

    // Turn 1 (JSON mode) -> auto-titles thread and returns readable citations
    const m1 = await owner.req("POST", `/api/v1/organisations/${orgId}/copilot/threads/${tid}/messages`, {
      question: "What security threats have been detected today?",
    });
    expect(m1.status).toBe(201);
    expect(m1.json.assistant_message.citations.length).toBeGreaterThan(0);
    const firstCite = m1.json.assistant_message.citations[0];
    expect(firstCite.label).toBeTruthy();
    expect(firstCite.href).toContain(`/app/${orgId}`);

    // Clickable Evidence Inspector verifies live record
    const inspected = await owner.req("GET", `/api/v1/organisations/${orgId}/copilot/evidence/${firstCite.kind}/${firstCite.id}`);
    expect(inspected.status).toBe(200);
    expect(inspected.json.record.id).toBe(firstCite.id);

    // Turn 2 (SSE streaming mode) -> multi-turn context retained
    const sseRes = await t.app.inject({
      method: "POST",
      url: `/api/v1/organisations/${orgId}/copilot/threads/${tid}/messages`,
      headers: { origin: "http://localhost:3000", cookie: owner.cookie, "content-type": "application/json" },
      payload: JSON.stringify({ question: "What immediate containment actions should I consider?", stream: true }),
    });
    expect(sseRes.statusCode).toBe(200);
    expect(String(sseRes.headers["content-type"])).toContain("text/event-stream");
    expect(sseRes.body).toContain("event: delta");
    expect(sseRes.body).toContain("event: done");
    expect(sseRes.body).toContain("continuing 1 prior turn");

    // Rename & reopen (verifies persistence across reload)
    const ren = await owner.req("PATCH", `/api/v1/organisations/${orgId}/copilot/threads/${tid}`, {
      title: "Morning Threat Triage", scope_kind: "incident", incident_id: incId,
    });
    expect(ren.status).toBe(200);
    expect(ren.json.title).toBe("Morning Threat Triage");
    expect(ren.json.scope_kind).toBe("incident");

    const reopened = await owner.req("GET", `/api/v1/organisations/${orgId}/copilot/threads/${tid}`);
    expect(reopened.status).toBe(200);
    expect(reopened.json.messages).toHaveLength(4); // 2 user + 2 assistant

    // Regenerate last assistant message -> keeps message count at 4
    const regen = await owner.req("POST", `/api/v1/organisations/${orgId}/copilot/threads/${tid}/messages`, {
      regenerate: true,
    });
    expect(regen.status).toBe(201);
    expect((await owner.req("GET", `/api/v1/organisations/${orgId}/copilot/threads/${tid}`)).json.messages).toHaveLength(4);

    // Copilot never bypasses response approval (0 executions created)
    expect((await owner.req("GET", `/api/v1/organisations/${orgId}/responses`)).json.proposals).toHaveLength(0);

    // Cross-tenant & cross-user isolation
    expect((await otherTenant.req("GET", `/api/v1/organisations/${orgId}/copilot/threads/${tid}`)).status).toBe(404);
    expect((await otherTenant.req("GET", `/api/v1/organisations/${otherOrgId}/copilot/threads/${tid}`)).status).toBe(404);
    expect((await dev.req("GET", `/api/v1/organisations/${orgId}/copilot/threads/${tid}`)).status).toBe(404);

    // Delete thread
    expect((await owner.req("DELETE", `/api/v1/organisations/${orgId}/copilot/threads/${tid}`)).status).toBe(204);
    expect((await owner.req("GET", `/api/v1/organisations/${orgId}/copilot/threads/${tid}`)).status).toBe(404);
  });

  it("enforces viewer denial, per-application grants, audit ACL, and revalidates access when reopening threads", async () => {
    // Viewer lacks investigation.read -> 403
    expect((await viewer.req("GET", `/api/v1/organisations/${orgId}/copilot/bootstrap`)).status).toBe(403);

    // Developer without app grant cannot scope thread to Payments Core -> 404
    expect((await dev.req("POST", `/api/v1/organisations/${orgId}/copilot/threads`, {
      scope_kind: "application", application_id: appId,
    })).status).toBe(404);
    expect((await dev.req("GET", `/api/v1/organisations/${orgId}/copilot/evidence/incident/${incId}`)).status).toBe(404);

    // Grant developer access to Payments Core
    await owner.req("PUT", `/api/v1/organisations/${orgId}/applications/${appId}/grants`, { membershipId: devMemberId, grant: true });
    const devThread = await dev.req("POST", `/api/v1/organisations/${orgId}/copilot/threads`, {
      title: "Dev App Scoped", scope_kind: "application", application_id: appId,
    });
    expect(devThread.status).toBe(201);
    const devMsg = await dev.req("POST", `/api/v1/organisations/${orgId}/copilot/threads/${devThread.json.id}/messages`, {
      question: "Assess Payments Core security events.",
    });
    expect(devMsg.status).toBe(201);
    expect(devMsg.json.assistant_message.citations.length).toBeGreaterThan(0);
    // Developer lacks audit.read -> never receives audit citations
    expect(devMsg.json.assistant_message.citations.some((c: { kind: string }) => c.kind === "audit")).toBe(false);

    // Also create an org-wide thread for dev, then revoke app grant -> reopening scoped thread is 404 & org-wide thread strips app citations!
    const devOrgThread = await dev.req("POST", `/api/v1/organisations/${orgId}/copilot/threads`, { title: "Dev Org Wide" });
    expect(devOrgThread.status).toBe(201);
    const devOrgMsg = await dev.req("POST", `/api/v1/organisations/${orgId}/copilot/threads/${devOrgThread.json.id}/messages`, {
      question: "What threats exist?",
    });
    expect(devOrgMsg.status).toBe(201);

    await owner.req("PUT", `/api/v1/organisations/${orgId}/applications/${appId}/grants`, { membershipId: devMemberId, grant: false });
    // Scoped thread denied immediately on reopen
    expect((await dev.req("GET", `/api/v1/organisations/${orgId}/copilot/threads/${devThread.json.id}`)).status).toBe(404);
    // Org-wide thread strips historical citations belonging to revoked appId
    const reval = await dev.req("GET", `/api/v1/organisations/${orgId}/copilot/threads/${devOrgThread.json.id}`);
    expect(reval.status).toBe(200);
    const lastAi = reval.json.messages.find((m: { role: string }) => m.role === "assistant");
    expect(lastAi.citations.some((c: { appId?: string }) => c.appId === appId)).toBe(false);
  });

  it("strips fabricated reference tags, unverified UUIDs, and script injection in post-processing", () => {
    const res = postProcessCopilotAnswer(
      "Observed [INC-99] and fake UUID 11111111-2222-3333-4444-555555555555 <script>alert(1)</script>",
      {
        promptContext: "",
        registryByRef: new Map(),
        registryById: new Map(),
        hasEvidence: false,
      },
      orgId,
    );
    expect(res.citations).toEqual([]);
    expect(res.content).not.toContain("[INC-99]");
    expect(res.content).not.toContain("<script>");
    expect(res.content).toContain("[redacted-unverified-id]");
  });
});
