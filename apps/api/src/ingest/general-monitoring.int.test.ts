import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { SentinelClient, pseudonymizeActor } from "@sentinel/sdk";
import { makeApp, signUpVerified, enrolTotp, totp, Client } from "../test-helpers.js";
import { processNextJob } from "../../../worker/src/processor.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "gmon-" + Math.random().toString(36).slice(2, 10);

describe("General-Purpose Application Monitoring (Multi-User, Modes, Quotas, PII Scrubbing)", () => {
  let owner: Client, orgId: string, appId: string, envId: string, secret: string;

  beforeAll(async () => {
    owner = await signUpVerified(t.app, "gmonOwner");
    secret = (await enrolTotp(owner)).secret;
    orgId = (await owner.req("POST", "/api/v1/organisations", { name: "General Mon Org", slug: slug() })).json.id;
    appId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications`, { name: "Voxora Multi-User", criticality: "high" })).json.id;
    envId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications/${appId}/environments`, { name: "staging", type: "staging" })).json.id;
  });

  it("ingests telemetry from multiple un-registered synthetic users via keyed pseudonymous IDs, scrubs accidental raw emails, enforces per-app quota, and supports mode updates", async () => {
    // Create STAGING integration with tight per-app daily quota (12 events/day)
    const created = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations`, {
      application_id: appId,
      environment_id: envId,
      name: "voxora-staging-general",
      source_type: "express",
      monitoring_mode: "STAGING",
      daily_event_quota: 12,
      low_risk_sample_rate: 0.5,
      retention_days: 30,
    });
    expect(created.status).toBe(201);
    expect(created.json.monitoring_mode).toBe("STAGING");
    expect(created.json.daily_event_quota).toBe(12);
    const intId = created.json.id;

    // Step-up & mint scoped ingest key
    expect((await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) })).status).toBe(200);
    const cred = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations/${intId}/credentials`, {});
    expect(cred.status).toBe(201);
    const apiKey = cred.json.token as string;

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

    const sdk = new SentinelClient({
      endpoint: "http://localhost:4000",
      apiKey,
      mode: "STAGING",
      appNamespace: "voxora",
      actorHmacSecret: "voxora-local-hmac-key-32-bytes!!",
      fetchFn,
    });

    // Send events from 4 distinct synthetic users (NONE registered in Sentinel AI!)
    const users = ["alice@voxora.test", "bob@voxora.test", "carol@voxora.test", "dave@voxora.test"];
    const res = await sdk.sendBatch([
      { type: "authentication.failure", outcome: "failure", rawActorIdentifier: users[0], resource: { id: "/api/login", type: "http_endpoint" } },
      { type: "authentication.failure", outcome: "failure", rawActorIdentifier: users[0], resource: { id: "/api/login", type: "http_endpoint" } },
      { type: "authorization.denied", outcome: "failure", rawActorIdentifier: users[1], resource: { id: "/api/admin/users", type: "http_endpoint" } },
      { type: "api.rate_limit_exceeded", outcome: "failure", rawActorIdentifier: users[2], resource: { id: "/api/tts", type: "http_endpoint" } },
      { type: "resource.public_shared", outcome: "success", rawActorIdentifier: users[3], resource: { id: "file_99", type: "file" }, attributes: { classification: "restricted" } },
    ]);
    expect(res.accepted).toBe(5);

    // Server-side defense-in-depth: raw email directly injected into POST /api/v1/ingest/events is scrubbed
    const rawEmailIngest = await t.app.inject({
      method: "POST",
      url: "/api/v1/ingest/events",
      headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json" },
      payload: JSON.stringify({
        events: [{
          schema_version: "1.0",
          event_id: `raw-pii-${Date.now()}`,
          occurred_at: new Date().toISOString(),
          type: "authentication.failure",
          outcome: "failure",
          actor: { id: "accidental.raw@pii.test", type: "user" },
          attributes: { detail: "Attempt by accidental.raw@pii.test" },
        }],
      }),
    });
    expect(rawEmailIngest.statusCode).toBe(202);

    // Process jobs and verify stored events have pseudonymous IDs & zero raw emails
    for (let i = 0; i < 6; i++) await processNextJob(t.pool);
    const evList = await owner.req("GET", `/api/v1/organisations/${orgId}/events?limit=20`);
    expect(evList.status).toBe(200);
    const bodyStr = JSON.stringify(evList.json.events);
    expect(bodyStr).not.toContain("@voxora.test");
    expect(bodyStr).not.toContain("accidental.raw@pii.test");
    expect(bodyStr).toContain(pseudonymizeActor(users[0]!, { hmacSecret: "voxora-local-hmac-key-32-bytes!!", appNamespace: "voxora" }));
    expect(bodyStr).toContain("usr_scrubbed_");

    // Per-integration daily quota (12/day): 6 already used -> sending 7 more exceeds 12 -> 429 integration_quota_exceeded
    const overflow = await t.app.inject({
      method: "POST",
      url: "/api/v1/ingest/events",
      headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json" },
      payload: JSON.stringify({
        events: Array.from({ length: 7 }, (_, i) => ({
          schema_version: "1.0",
          event_id: `quota-over-${Date.now()}-${i}`,
          occurred_at: new Date().toISOString(),
          type: "resource.accessed",
          outcome: "success",
        })),
      }),
    });
    expect(overflow.statusCode).toBe(429);
    expect(overflow.json().error.code).toBe("integration_quota_exceeded");

    // PATCH monitoring configuration (e.g. switch STAGING -> TEST & adjust sample rate)
    const upd = await owner.req("PATCH", `/api/v1/organisations/${orgId}/integrations/${intId}/monitoring`, {
      monitoring_mode: "TEST",
      low_risk_sample_rate: 0.25,
      retention_days: 14,
    });
    expect(upd.status).toBe(200);
    expect(upd.json.monitoring_mode).toBe("TEST");
    expect(upd.json.low_risk_sample_rate).toBe(0.25);
    expect(upd.json.retention_days).toBe(14);
  });

  it("blocks PRODUCTION monitoring mode when PRODUCTION_MONITORING_ENABLED=false (hosted_beta guardrail)", async () => {
    const prev = t.env.PRODUCTION_MONITORING_ENABLED;
    t.env.PRODUCTION_MONITORING_ENABLED = false;
    try {
      const blocked = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations`, {
        application_id: appId,
        environment_id: envId,
        name: "voxora-prod-blocked",
        source_type: "express",
        monitoring_mode: "PRODUCTION",
      });
      expect(blocked.status).toBe(403);
      expect(blocked.json.error.code).toBe("production_monitoring_disabled_hosted");
    } finally {
      t.env.PRODUCTION_MONITORING_ENABLED = prev;
    }
  });
});
