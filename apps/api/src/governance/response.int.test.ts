import { describe, it, expect, beforeAll, afterAll } from "vitest";
import pg from "pg";
import { SentinelClient } from "@sentinel/sdk";
import { buildDemoApp } from "../../../demo-app/src/index.js";
import { executeResponseJob, reconcileExecution, type DemoAdapter } from "../../../response-worker/src/executor.js";
import { processNextJob } from "../../../worker/src/processor.js";
import { makeApp, signUpVerified, enrolTotp, totp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "org-" + Math.random().toString(36).slice(2, 10);

const DEMO_SECRET = "demo-adapter-secret-test";
const demo = buildDemoApp(DEMO_SECRET);

function demoAdapter(failDispatch = false): DemoAdapter {
  return {
    async revokeSession(targetId, idempotencyKey) {
      if (failDispatch) throw new Error("network_timeout_after_dispatch");
      const r = await demo.app.inject({
        method: "POST", url: `/sentinel/sessions/${targetId}/revoke`,
        headers: { "x-sentinel-adapter-secret": DEMO_SECRET, "idempotency-key": idempotencyKey },
      });
      if (r.statusCode !== 200) throw new Error(`demo_${r.statusCode}`);
      return r.json();
    },
    async verifySessionRevoked(targetId) {
      const r = await demo.app.inject({
        method: "GET", url: `/sentinel/sessions/${targetId}`,
        headers: { "x-sentinel-adapter-secret": DEMO_SECRET },
      });
      return r.statusCode === 200 && r.json().active === false;
    },
  };
}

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

describe("M5 independent policy, step-up approval, freeze, and isolated response execution", () => {
  let owner: Client, analyst: Client, orgId: string, incId: string, secret: string, responsePool: pg.Pool;

  beforeAll(async () => {
    owner = await signUpVerified(t.app, "respOwner");
    analyst = await signUpVerified(t.app, "respAnalyst");
    secret = (await enrolTotp(owner)).secret;
    orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Resp Org", slug: slug() })).json.id;
    // Invite analyst
    await owner.req("POST", `/api/v1/organisations/${orgId}/invitations`, { email: analyst.email, role: "analyst" });
    const appId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications`, { name: "Demo App", criticality: "high" })).json.id;
    const envId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications/${appId}/environments`, { name: "prod", type: "production" })).json.id;
    const intId = (await owner.req("POST", `/api/v1/organisations/${orgId}/integrations`, { application_id: appId, environment_id: envId, name: "SDK", source_type: "typescript_sdk" })).json.id;
    await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    const cred = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations/${intId}/credentials`, {});
    await sdkFor(cred.json.token).send({ event_id: "resp-ev-1", type: "resource.bulk_export", outcome: "success", actor: { id: "compromised-user" } });
    while (await processNextJob(t.pool)) {}
    incId = (await owner.req("GET", `/api/v1/organisations/${orgId}/incidents`)).json.incidents[0].id;

    // Restricted response DB role (derived from RESPONSE_DATABASE_URL or DATABASE_URL host/port)
    const fallbackUrl = new URL(process.env.DATABASE_URL!);
    fallbackUrl.username = "sentinel_response";
    fallbackUrl.password = "sentinel_response_dev_only";
    responsePool = new pg.Pool({ connectionString: process.env.RESPONSE_DATABASE_URL ?? fallbackUrl.toString() });
  });
  afterAll(async () => { await responsePool.end(); await demo.app.close(); });

  it("blocks human self-approval, executes AI proposal via isolated sentinel_response role, and revokes demo session", async () => {
    const login = await demo.app.inject({ method: "POST", url: "/demo/login", payload: { userId: "compromised-user" } });
    const demoSessId = login.json().id as string;
    expect((await demo.app.inject({ method: "GET", url: "/demo/protected", headers: { "x-demo-session": demoSessId } })).statusCode).toBe(200);

    // Human self-approval forbidden
    const humanProp = await owner.req("POST", `/api/v1/organisations/${orgId}/responses`, {
      incident_id: incId, proposer_kind: "human", action: "session.revoke", target_type: "demo_session", target_id: demoSessId,
    });
    await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/responses/${humanProp.json.id}/approve`, {
      digest: humanProp.json.digest, version: humanProp.json.version,
    })).status).toBe(403);

    // AI proposal approved by owner with step-up
    const aiProp = await owner.req("POST", `/api/v1/organisations/${orgId}/responses`, {
      incident_id: incId, proposer_kind: "ai", action: "session.revoke", target_type: "demo_session", target_id: demoSessId,
    });
    expect(aiProp.status).toBe(201);
    const appRes = await owner.req("POST", `/api/v1/organisations/${orgId}/responses/${aiProp.json.id}/approve`, {
      digest: aiProp.json.digest, version: aiProp.json.version,
    });
    expect(appRes.status).toBe(200);
    expect(appRes.json.status).toBe("queued");

    // Isolated response-worker executes & verifies against demo-app
    const outcome = await executeResponseJob(responsePool, orgId, aiProp.json.id, demoAdapter(false));
    expect(outcome).toBe("verified");
    expect((await demo.app.inject({ method: "GET", url: "/demo/protected", headers: { "x-demo-session": demoSessId } })).statusCode).toBe(401);
  });

  it("policy change invalidates prior proposal; freeze blocks approval; timeout yields outcome_unknown and reconciles", async () => {
    const pol = await owner.req("POST", `/api/v1/organisations/${orgId}/policies`, { name: "Default Policy", allowed_actions: ["session.revoke"] });
    const prop = await owner.req("POST", `/api/v1/organisations/${orgId}/responses`, {
      incident_id: incId, proposer_kind: "ai", action: "session.revoke", target_type: "demo_session", target_id: "sess-x",
    });
    // Update policy -> invalidates prior proposal
    await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    await owner.req("PATCH", `/api/v1/organisations/${orgId}/policies/${pol.json.id}`, { approval_ttl_seconds: 300 });
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/responses/${prop.json.id}/approve`, {
      digest: prop.json.digest, version: prop.json.version,
    })).status).toBe(409);

    // Freeze blocks approval
    const login2 = await demo.app.inject({ method: "POST", url: "/demo/login", payload: { userId: "u2" } });
    const sid2 = login2.json().id as string;
    const prop2 = await owner.req("POST", `/api/v1/organisations/${orgId}/responses`, {
      incident_id: incId, proposer_kind: "ai", action: "session.revoke", target_type: "demo_session", target_id: sid2,
    });
    await owner.req("POST", `/api/v1/organisations/${orgId}/automation/freeze`, { reason: "Emergency freeze test" });
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/responses/${prop2.json.id}/approve`, {
      digest: prop2.json.digest, version: prop2.json.version,
    })).status).toBe(409);

    // Unfreeze, approve, simulate timeout after external revoke -> outcome_unknown -> reconcile
    await owner.req("POST", `/api/v1/organisations/${orgId}/automation/unfreeze`, {});
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/responses/${prop2.json.id}/approve`, {
      digest: prop2.json.digest, version: prop2.json.version,
    })).status).toBe(200);
    // Simulate that external revoke actually happened, then response-worker timed out reading reply:
    await demo.app.inject({ method: "POST", url: `/sentinel/sessions/${sid2}/revoke`, headers: { "x-sentinel-adapter-secret": DEMO_SECRET } });
    expect(await executeResponseJob(responsePool, orgId, prop2.json.id, demoAdapter(true))).toBe("outcome_unknown");

    const det = (await owner.req("GET", `/api/v1/organisations/${orgId}/responses/${prop2.json.id}`)).json;
    expect(det.proposal.status).toBe("outcome_unknown");
    expect(await reconcileExecution(responsePool, orgId, det.executions[0].id, demoAdapter(false))).toBe("verified");
  });
});
