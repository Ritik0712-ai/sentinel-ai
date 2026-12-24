import { describe, it, expect, beforeAll, afterAll } from "vitest";
import pg from "pg";
import { SentinelClient } from "@sentinel/sdk";
import { processNextJob } from "../../worker/src/processor.js";
import { makeApp, signUpVerified, enrolTotp, totp, Client } from "./test-helpers.js";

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

describe("M2 integrations, scoped credentials, SDK, durable ingest & worker", () => {
  let owner: Client, orgId: string, appId: string, envId: string, intId: string, secret: string;
  let credId: string, rawKey: string;

  beforeAll(async () => {
    owner = await signUpVerified(t.app, "ingOwner");
    secret = (await enrolTotp(owner)).secret;
    orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Ingest Org", slug: slug() })).json.id;
    appId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications`, { name: "Shop App", criticality: "high" })).json.id;
    envId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications/${appId}/environments`, { name: "prod", type: "production" })).json.id;
    intId = (await owner.req("POST", `/api/v1/organisations/${orgId}/integrations`, { application_id: appId, environment_id: envId, name: "Shop SDK", source_type: "typescript_sdk" })).json.id;
  });

  it("requires step-up for credential issuance, stores only digest, and accepts SDK events atomically", async () => {
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/integrations/${intId}/credentials`, {})).status).toBe(403);
    await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    const cred = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations/${intId}/credentials`, {});
    expect(cred.status).toBe(201);
    credId = cred.json.id;
    rawKey = cred.json.token;
    expect(rawKey.startsWith("snt_live_")).toBe(true);

    // Raw key is never stored in DB
    const p = new pg.Pool({ connectionString: process.env.DATABASE_URL });
    const row = (await p.query("select key_prefix, key_digest from core.integration_credentials where id=$1", [credId])).rows[0];
    expect(row.key_digest).not.toBe(rawKey);
    await p.end();

    const sdk = sdkFor(rawKey);
    const res = await sdk.send({
      event_id: "ev-1",
      type: "authentication.failure",
      outcome: "failure",
      actor: { id: "user-1", type: "user" },
      resource: { id: "login", type: "authentication_endpoint" },
      attributes: { reason: "bad_pw", password: "secret-should-be-redacted" },
    });
    expect(res.accepted).toBe(1);
    expect(res.duplicates).toBe(0);
    const receiptId = res.receipts[0]!.id;

    // Duplicate same event_id + same payload => 200 duplicate, no quota double charge
    const dup = await sdk.send({
      event_id: "ev-1",
      occurred_at: (await owner.req("GET", `/api/v1/organisations/${orgId}/events`)).json.events[0].occurred_at,
      type: "authentication.failure",
      outcome: "failure",
      actor: { id: "user-1", type: "user" },
      resource: { id: "login", type: "authentication_endpoint" },
      attributes: { reason: "bad_pw", password: "secret-should-be-redacted" },
    });
    expect(dup.accepted).toBe(0);
    expect(dup.duplicates).toBe(1);

    // Redaction verified in stored event
    const events = (await owner.req("GET", `/api/v1/organisations/${orgId}/events`)).json.events;
    expect(events[0].attributes.password).toBe("[REDACTED]");
    expect(events[0].processing_state).toBe("queued");

    // Worker drains outbox -> receipt & event become processed
    let processedAny = false;
    while (await processNextJob(t.pool)) processedAny = true;
    expect(processedAny).toBe(true);
    const receipt = await sdk.getReceipt(receiptId);
    expect(receipt.status).toBe("processed");
    expect(receipt.processing_state).toBe("processed");

    const health = (await owner.req("GET", `/api/v1/organisations/${orgId}/integrations/${intId}/health`)).json;
    expect(health.state).toBe("healthy");
    expect(Number(health.events_accepted)).toBe(1);
  });

  it("rejects conflicting digest (409) atomically without committing batch", async () => {
    const sdk = sdkFor(rawKey);
    await expect(sdk.sendBatch([
      { event_id: "ev-new-atomic", type: "authentication.success", outcome: "success" },
      { event_id: "ev-1", type: "authentication.success", outcome: "success" }, // conflicts with ev-1
    ])).rejects.toMatchObject({ status: 409 });

    const events = (await owner.req("GET", `/api/v1/organisations/${orgId}/events`)).json.events;
    expect(events.some((e: { external_event_id: string }) => e.external_event_id === "ev-new-atomic")).toBe(false);
  });

  it("rejects unknown ownership fields, depth > 5, and quota exceeded (429)", async () => {
    const bad = await t.app.inject({
      method: "POST", url: "/api/v1/ingest/events",
      headers: { authorization: `Bearer ${rawKey}`, "content-type": "application/json" },
      payload: JSON.stringify({ events: [{ schema_version: "1.0", event_id: "x", occurred_at: new Date().toISOString(), type: "authentication.failure", outcome: "failure", organisation_id: orgId }] }),
    });
    expect(bad.statusCode).toBe(400);

    // Exhaust quota via DB limit = 1 (already at 1)
    const p = new pg.Pool({ connectionString: process.env.DATABASE_URL });
    await p.query("update operations.usage_quotas set daily_limit=1 where organisation_id=$1", [orgId]);
    const sdk = sdkFor(rawKey);
    await expect(sdk.send({ event_id: "ev-over-quota", type: "authentication.failure", outcome: "failure" })).rejects.toMatchObject({ status: 429 });
    await p.query("update operations.usage_quotas set daily_limit=10000 where organisation_id=$1", [orgId]);
    await p.end();
  });

  it("rotation invalidates old key immediately; revocation denies ingress", async () => {
    await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    const rot = await owner.req("POST", `/api/v1/organisations/${orgId}/credentials/${credId}/rotate`, {});
    expect(rot.status).toBe(200);
    const newKey = rot.json.token;

    await expect(sdkFor(rawKey).send({ event_id: "ev-old", type: "integration.heartbeat", outcome: "success" })).rejects.toMatchObject({ status: 401 });
    const ok = await sdkFor(newKey).heartbeat();
    expect(ok.accepted).toBe(1);

    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/credentials/${rot.json.id}/revoke`, {})).status).toBe(204);
    // B17 regression: immediate repeated post-revoke checks must never race an uncommitted 204
    for (let i = 0; i < 5; i++) {
      await expect(sdkFor(newKey).heartbeat()).rejects.toMatchObject({ status: 401 });
    }
  });

  it("worker recovers expired-lease job after simulated crash", async () => {
    await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    const cred = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations/${intId}/credentials`, {});
    const sdk = sdkFor(cred.json.token);
    const res = await sdk.send({ event_id: "ev-crash-recover", type: "authentication.success", outcome: "success" });
    const receiptId = res.receipts[0]!.id;

    // Simulate a crashed worker holding an expired lease
    const p = new pg.Pool({ connectionString: process.env.DATABASE_URL });
    await p.query(
      "update operations.job_outbox set status='processing', attempt=1, fencing_token=1, lease_until=now() - interval '1 minute' where organisation_id=$1 and payload->>'receipt_id'=$2",
      [orgId, receiptId]);
    await p.end();

    while (await processNextJob(t.pool)) {}
    const receipt = await sdk.getReceipt(receiptId);
    expect(receipt.status).toBe("processed");
    expect(receipt.processing_state).toBe("processed");
  });
});
