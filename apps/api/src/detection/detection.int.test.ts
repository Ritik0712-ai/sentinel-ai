import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { SentinelClient } from "@sentinel/sdk";
import { processNextJob } from "../../../worker/src/processor.js";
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

describe("M3 deterministic detection, context, suppression & incident lifecycle", () => {
  let owner: Client, otherOwner: Client, orgId: string, otherOrg: string, appId: string, envId: string, secret: string, sdk: SentinelClient;

  beforeAll(async () => {
    owner = await signUpVerified(t.app, "detOwner");
    otherOwner = await signUpVerified(t.app, "detOther");
    secret = (await enrolTotp(owner)).secret;
    await enrolTotp(otherOwner);
    orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Det Org", slug: slug() })).json.id;
    otherOrg = (await otherOwner.req("POST", "/api/v1/organisations", { name: "Other Det", slug: slug() })).json.id;
    appId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications`, { name: "Core App", criticality: "critical" })).json.id;
    envId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications/${appId}/environments`, { name: "prod", type: "production" })).json.id;
    const intId = (await owner.req("POST", `/api/v1/organisations/${orgId}/integrations`, { application_id: appId, environment_id: envId, name: "SDK", source_type: "typescript_sdk" })).json.id;
    await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    const cred = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations/${intId}/credentials`, {});
    sdk = sdkFor(cred.json.token);
  });

  it("RULE-01 boundary (4 vs 5), RULE-02 escalation, RULE-13 correlation, and missing-context safety", async () => {
    const now = Date.now();
    // 4 failures for bob -> below threshold 5, no alert
    for (let i = 0; i < 4; i++) {
      await sdk.send({ event_id: `bob-f-${i}`, occurred_at: new Date(now + i * 1000).toISOString(), type: "authentication.failure", outcome: "failure", actor: { id: "bob" } });
    }
    while (await processNextJob(t.pool)) {}
    expect((await owner.req("GET", `/api/v1/organisations/${orgId}/alerts`)).json.alerts).toHaveLength(0);

    // 5th failure -> RULE-01 triggers + correlates incident
    await sdk.send({ event_id: "bob-f-4", occurred_at: new Date(now + 4000).toISOString(), type: "authentication.failure", outcome: "failure", actor: { id: "bob" } });
    while (await processNextJob(t.pool)) {}
    let alerts = (await owner.req("GET", `/api/v1/organisations/${orgId}/alerts`)).json.alerts;
    expect(alerts.some((a: { rule_id: string }) => a.rule_id === "RULE-01")).toBe(true);

    // Missing context: auth success without context snapshot does NOT fire RULE-03; does fire RULE-02 (success after failures)
    await sdk.send({ event_id: "bob-ok-1", occurred_at: new Date(now + 5000).toISOString(), type: "authentication.success", outcome: "success", actor: { id: "bob" }, attributes: { ip: "203.0.113.9" } });
    while (await processNextJob(t.pool)) {}
    alerts = (await owner.req("GET", `/api/v1/organisations/${orgId}/alerts`)).json.alerts;
    expect(alerts.some((a: { rule_id: string }) => a.rule_id === "RULE-02")).toBe(true);
    expect(alerts.some((a: { rule_id: string }) => a.rule_id === "RULE-03")).toBe(false);

    // Now set context snapshot with approved_ips -> unapproved IP triggers RULE-03; bulk_export triggers RULE-10 + RULE-13 (critical)
    expect((await owner.req("PUT", `/api/v1/organisations/${orgId}/applications/${appId}/context`, {
      environment_id: envId, approved_ips: ["10.0.0.1"], known_actors: ["alice"], sensitive_resources: ["payroll-db"],
    })).status).toBe(200);
    await sdk.send({ event_id: "bob-ok-2", occurred_at: new Date(now + 6000).toISOString(), type: "authentication.success", outcome: "success", actor: { id: "bob" }, attributes: { ip: "203.0.113.9" } });
    await sdk.send({ event_id: "bob-exp-1", occurred_at: new Date(now + 7000).toISOString(), type: "resource.bulk_export", outcome: "success", actor: { id: "bob" } });
    while (await processNextJob(t.pool)) {}

    alerts = (await owner.req("GET", `/api/v1/organisations/${orgId}/alerts`)).json.alerts;
    expect(alerts.some((a: { rule_id: string }) => a.rule_id === "RULE-03")).toBe(true);
    expect(alerts.some((a: { rule_id: string }) => a.rule_id === "RULE-10")).toBe(true);
    expect(alerts.some((a: { rule_id: string }) => a.rule_id === "RULE-13")).toBe(true);

    // All correlated into 1 open incident for actor:bob, upgraded to critical
    const incs = (await owner.req("GET", `/api/v1/organisations/${orgId}/incidents`)).json.incidents;
    expect(incs).toHaveLength(1);
    expect(incs[0].severity).toBe("critical");

    // Cross-tenant isolation: otherOwner sees 404
    expect((await otherOwner.req("GET", `/api/v1/organisations/${orgId}/incidents/${incs[0].id}`)).status).toBe(404);
    expect((await otherOwner.req("GET", `/api/v1/organisations/${otherOrg}/incidents`)).json.incidents).toHaveLength(0);
  });

  it("rule config, suppression (with step-up), and incident lifecycle (assign, comment, resolve, reopen, split, merge)", async () => {
    const cfg = await owner.req("PATCH", `/api/v1/organisations/${orgId}/rule-configurations`, {
      environment_id: envId, rule_id: "RULE-01", threshold: 2,
    });
    expect(cfg.status).toBe(200);
    await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    const sup = await owner.req("POST", `/api/v1/organisations/${orgId}/rule-configurations/${cfg.json.id}/suppress`, {
      actor_id: "sup-user", reason: "Expected QA load test", expires_at: new Date(Date.now() + 3600_000).toISOString(),
    });
    expect(sup.status).toBe(201);

    await sdk.sendBatch([
      { event_id: "sup-1", type: "authentication.failure", outcome: "failure", actor: { id: "sup-user" } },
      { event_id: "sup-2", type: "authentication.failure", outcome: "failure", actor: { id: "sup-user" } },
    ]);
    while (await processNextJob(t.pool)) {}
    const alerts = (await owner.req("GET", `/api/v1/organisations/${orgId}/alerts`)).json.alerts;
    const supAlert = alerts.find((a: { actor_id: string }) => a.actor_id === "sup-user");
    expect(supAlert.status).toBe("suppressed");
    // Suppressed alert did NOT create a new incident (still only 1 incident from bob)
    const incs = (await owner.req("GET", `/api/v1/organisations/${orgId}/incidents`)).json.incidents;
    expect(incs).toHaveLength(1);

    // Incident lifecycle
    const incId = incs[0].id;
    let ver = incs[0].version as number;
    const me = (await owner.req("GET", `/api/v1/organisations/${orgId}/members`)).json.members[0];
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/assign`, { assignee_id: me.user_id, version: ver })).status).toBe(200);
    ver++;
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/comments`, { body: "Investigating bob's activity" })).status).toBe(201);
    // Resolve requires rationale
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/resolve`, { rationale: "x", version: ver })).status).toBe(400);
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/resolve`, { status: "resolved", rationale: "Confirmed and contained", version: ver })).status).toBe(200);
    ver++;
    // Reopen
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/reopen`, { rationale: "New evidence arrived", version: ver })).status).toBe(200);
    ver++;

    // Split + Merge
    const detail = (await owner.req("GET", `/api/v1/organisations/${orgId}/incidents/${incId}`)).json;
    const splitRes = await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/split`, {
      alert_ids: [detail.alerts[0].id], title: "Split sub-incident",
    });
    expect(splitRes.status).toBe(201);
    const mergeRes = await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/merge`, {
      source_incident_id: splitRes.json.id, version: ver,
    });
    expect(mergeRes.status).toBe(200);
  });
});
