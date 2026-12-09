import { describe, it, expect, beforeAll, afterAll } from "vitest";
import pg from "pg";
import { SentinelClient } from "@sentinel/sdk";
import { buildDemoApp } from "../../../demo-app/src/index.js";
import { executeResponseJob, reconcileExecution, type DemoAdapter } from "../../../response-worker/src/executor.js";
import { processNextJob } from "../../../worker/src/processor.js";
import { makeApp, signUpVerified, enrolTotp, totp, Client, mailTo, linkIn } from "../test-helpers.js";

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

describe("M5 independent policy (default-deny), provenance, step-up approval, freeze, and isolated response", () => {
  let owner: Client, analyst: Client, orgId: string, incId: string, secret: string, responsePool: pg.Pool, policyId: string;

  beforeAll(async () => {
    owner = await signUpVerified(t.app, "respOwner");
    analyst = await signUpVerified(t.app, "respAnalyst");
    secret = (await enrolTotp(owner)).secret;
    orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Resp Org", slug: slug() })).json.id;
    await owner.req("POST", `/api/v1/organisations/${orgId}/invitations`, { email: analyst.email, role: "analyst" });
    const invToken = linkIn(await mailTo(analyst.email, "invited")).split("/").pop()!;
    await analyst.req("POST", "/api/v1/invitations/accept", { token: invToken });

    const appId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications`, { name: "Demo App", criticality: "high" })).json.id;
    const membersForGrant = (await owner.req("GET", `/api/v1/organisations/${orgId}/members`)).json.members as Array<{ id: string; email: string }>;
    const memberForGrant = membersForGrant.find((m) => m.email === analyst.email)!;
    expect((await owner.req("PUT", `/api/v1/organisations/${orgId}/applications/${appId}/grants`, { membershipId: memberForGrant.id, grant: true })).status).toBe(200);
    const envId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications/${appId}/environments`, { name: "prod", type: "production" })).json.id;
    const intId = (await owner.req("POST", `/api/v1/organisations/${orgId}/integrations`, { application_id: appId, environment_id: envId, name: "SDK", source_type: "typescript_sdk" })).json.id;
    await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    const cred = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations/${intId}/credentials`, {});
    await sdkFor(cred.json.token).send({ event_id: "resp-ev-1", type: "resource.bulk_export", outcome: "success", actor: { id: "compromised-user" } });
    while (await processNextJob(t.pool)) {}
    incId = (await owner.req("GET", `/api/v1/organisations/${orgId}/incidents`)).json.incidents[0].id;

    const fallbackUrl = new URL(process.env.DATABASE_URL!);
    fallbackUrl.username = "sentinel_response";
    fallbackUrl.password = "sentinel_response_dev_only";
    responsePool = new pg.Pool({ connectionString: process.env.RESPONSE_DATABASE_URL ?? fallbackUrl.toString() });
  });
  afterAll(async () => { await responsePool.end(); await demo.app.close(); });

  it("enforces default-deny without policy, rejects client-supplied proposer_kind, blocks self-approval, and executes via sentinel_response", async () => {
    const login = await demo.app.inject({ method: "POST", url: "/demo/login", payload: { userId: "compromised-user" } });
    const demoSessId = login.json().id as string;
    expect((await demo.app.inject({ method: "GET", url: "/demo/protected", headers: { "x-demo-session": demoSessId } })).statusCode).toBe(200);

    // Default-deny: no active policy yet => 403 policy_denied
    expect((await analyst.req("POST", `/api/v1/organisations/${orgId}/responses`, {
      incident_id: incId, action: "session.revoke", target_type: "demo_session", target_id: demoSessId,
    })).status).toBe(403);

    // Create active policy
    const pol = await owner.req("POST", `/api/v1/organisations/${orgId}/policies`, { name: "Default Policy", allowed_actions: ["session.revoke"] });
    expect(pol.status).toBe(201);
    policyId = pol.json.id;

    // Human-facing endpoint rejects client-supplied proposer_kind='ai'
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/responses`, {
      incident_id: incId, proposer_kind: "ai", action: "session.revoke", target_type: "demo_session", target_id: demoSessId,
    })).status).toBe(400);

    // Owner's own proposal cannot be self-approved
    const ownerProp = await owner.req("POST", `/api/v1/organisations/${orgId}/responses`, {
      incident_id: incId, action: "session.revoke", target_type: "demo_session", target_id: demoSessId,
    });
    expect(ownerProp.json.proposer_kind).toBe("human");
    await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/responses/${ownerProp.json.id}/approve`, {
      digest: ownerProp.json.digest, version: ownerProp.json.version,
    })).status).toBe(403);

    // Analyst proposes -> Owner approves with step-up -> isolated response-worker revokes demo session
    const analystProp = await analyst.req("POST", `/api/v1/organisations/${orgId}/responses`, {
      incident_id: incId, action: "session.revoke", target_type: "demo_session", target_id: demoSessId,
    });
    expect(analystProp.status).toBe(201);
    expect(analystProp.json.proposer_kind).toBe("human");
    const appRes = await owner.req("POST", `/api/v1/organisations/${orgId}/responses/${analystProp.json.id}/approve`, {
      digest: analystProp.json.digest, version: analystProp.json.version,
    });
    expect(appRes.status).toBe(200);
    expect(appRes.json.status).toBe("queued");

    const outcome = await executeResponseJob(responsePool, orgId, analystProp.json.id, demoAdapter(false));
    expect(outcome).toBe("verified");
    expect((await demo.app.inject({ method: "GET", url: "/demo/protected", headers: { "x-demo-session": demoSessId } })).statusCode).toBe(401);
  });

  it("AI-originated proposal from investigator can be approved by owner; policy change & freeze block; timeout reconciles", async () => {
    // Run AI investigation -> creates AI-originated proposal for compromised-user
    const inv = await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/investigations`, {});
    expect(inv.status).toBe(202);
    while (await processNextJob(t.pool)) {}
    const props = (await owner.req("GET", `/api/v1/organisations/${orgId}/responses`)).json.proposals;
    const aiProp = props.find((p: { proposer_kind: string }) => p.proposer_kind === "ai");
    expect(aiProp).toBeDefined();

    // Update policy -> invalidates prior proposal
    await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    await owner.req("PATCH", `/api/v1/organisations/${orgId}/policies/${policyId}`, { approval_ttl_seconds: 300 });
    const fullAi = (await owner.req("GET", `/api/v1/organisations/${orgId}/responses/${aiProp.id}`)).json.proposal;
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/responses/${aiProp.id}/approve`, {
      digest: fullAi.digest, version: fullAi.version,
    })).status).toBe(409);

    // Freeze blocks approval
    const login2 = await demo.app.inject({ method: "POST", url: "/demo/login", payload: { userId: "u2" } });
    const sid2 = login2.json().id as string;
    const prop2 = await analyst.req("POST", `/api/v1/organisations/${orgId}/responses`, {
      incident_id: incId, action: "session.revoke", target_type: "demo_session", target_id: sid2,
    });
    await owner.req("POST", `/api/v1/organisations/${orgId}/automation/freeze`, { reason: "Emergency freeze test" });
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/responses/${prop2.json.id}/approve`, {
      digest: prop2.json.digest, version: prop2.json.version,
    })).status).toBe(409);

    // Unfreeze, approve, simulate timeout -> outcome_unknown -> reconcile
    await owner.req("POST", `/api/v1/organisations/${orgId}/automation/unfreeze`, {});
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/responses/${prop2.json.id}/approve`, {
      digest: prop2.json.digest, version: prop2.json.version,
    })).status).toBe(200);
    await demo.app.inject({ method: "POST", url: `/sentinel/sessions/${sid2}/revoke`, headers: { "x-sentinel-adapter-secret": DEMO_SECRET } });
    expect(await executeResponseJob(responsePool, orgId, prop2.json.id, demoAdapter(true))).toBe("outcome_unknown");

    const det = (await owner.req("GET", `/api/v1/organisations/${orgId}/responses/${prop2.json.id}`)).json;
    expect(det.proposal.status).toBe("outcome_unknown");
    expect(await reconcileExecution(responsePool, orgId, det.executions[0].id, demoAdapter(false))).toBe("verified");
  });
});
