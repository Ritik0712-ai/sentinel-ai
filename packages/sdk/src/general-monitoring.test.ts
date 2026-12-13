import { describe, it, expect } from "vitest";
import { SentinelClient, pseudonymizeActor, scrubAttributes, expressSecurityMiddleware } from "./index.js";

describe("@sentinel/sdk General-Purpose Application Monitoring", () => {
  it("produces stable, app-scoped keyed HMAC pseudonymous actor IDs without leaking raw emails", () => {
    const id1 = pseudonymizeActor("Alice@Example.com ", { hmacSecret: "key-a", appNamespace: "voxora" });
    const id2 = pseudonymizeActor("alice@example.com", { hmacSecret: "key-a", appNamespace: "voxora" });
    const otherApp = pseudonymizeActor("alice@example.com", { hmacSecret: "key-a", appNamespace: "storeit" });
    expect(id1).toBe(id2);
    expect(id1).toMatch(/^usr_[0-9a-f]{24}$/);
    expect(id1).not.toBe(otherApp);
    expect(id1).not.toContain("alice");
  });

  it("scrubs sensitive keys and raw email addresses from attributes", () => {
    const clean = scrubAttributes({
      password: "secret",
      authorization: "Bearer xyz",
      file_content: "private bytes",
      note: "failed login for bob@example.com",
      method: "POST",
    });
    expect(clean?.password).toBe("[REDACTED]");
    expect(clean?.authorization).toBe("[REDACTED]");
    expect(clean?.file_content).toBe("[REDACTED]");
    expect(clean?.note).toBe("failed login for [REDACTED_EMAIL]");
    expect(clean?.method).toBe("POST");
  });

  it("monitors multiple users in STAGING mode without allowlist, while honouring optional allowlist ONLY in TEST mode", async () => {
    const sent: any[] = [];
    const mockFetch = (async (_url: any, init: any) => {
      sent.push(...JSON.parse(init.body).events);
      return new Response(JSON.stringify({ request_id: "r1", accepted: 1, duplicates: 0, receipts: [] }), { status: 202 });
    }) as typeof fetch;

    // TEST mode with optional allowlist filters out non-allowlisted users
    const testClient = new SentinelClient({
      endpoint: "http://localhost:4000",
      apiKey: "snt_live_test",
      mode: "TEST",
      appNamespace: "voxora",
      actorHmacSecret: "test-hmac-secret-32-bytes",
      testAllowlist: ["synth1@test.local"],
      fetchFn: mockFetch,
    });
    expect(testClient.track({ type: "authentication.failure", outcome: "failure", rawActorIdentifier: "other@test.local" })).toBe(false);
    expect(testClient.track({ type: "authentication.failure", outcome: "failure", rawActorIdentifier: "synth1@test.local" })).toBe(true);

    // STAGING mode monitors ALL users automatically (even if testAllowlist was left set)
    const stagingClient = new SentinelClient({
      endpoint: "http://localhost:4000",
      apiKey: "snt_live_test",
      mode: "STAGING",
      appNamespace: "voxora",
      actorHmacSecret: "test-hmac-secret-32-bytes",
      testAllowlist: ["synth1@test.local"],
      fetchFn: mockFetch,
    });
    expect(stagingClient.track({ type: "authentication.failure", outcome: "failure", rawActorIdentifier: "user-a@example.com" })).toBe(true);
    expect(stagingClient.track({ type: "authorization.denied", outcome: "failure", rawActorIdentifier: "user-b@example.com" })).toBe(true);

    await new Promise((r) => setTimeout(r, 40));
    expect(sent.length).toBe(3);
    for (const ev of sent) {
      expect(ev.actor.id).toMatch(/^usr_[0-9a-f]{24}$/);
      expect(JSON.stringify(ev)).not.toContain("@example.com");
      expect(JSON.stringify(ev)).not.toContain("@test.local");
    }
  });

  it("captures 401/403/429/5xx and admin-route denials via expressSecurityMiddleware without blocking", async () => {
    const sent: any[] = [];
    const mockFetch = (async (_url: any, init: any) => {
      sent.push(...JSON.parse(init.body).events);
      return new Response(JSON.stringify({ request_id: "r1", accepted: 1, duplicates: 0, receipts: [] }), { status: 202 });
    }) as typeof fetch;

    const client = new SentinelClient({
      endpoint: "http://localhost:4000",
      apiKey: "snt_live_test",
      mode: "STAGING",
      appNamespace: "voxora",
      actorHmacSecret: "test-hmac-secret-32-bytes",
      fetchFn: mockFetch,
    });
    const mw = expressSecurityMiddleware(client);
    let nextCalled = false;
    let finishCb: (() => void) | undefined;
    mw(
      { method: "GET", path: "/api/admin/users", user: { email: "mallory@example.com" } },
      { statusCode: 403, on: (_e, fn) => { finishCb = fn; } },
      () => { nextCalled = true; },
    );
    expect(nextCalled).toBe(true);
    finishCb?.();
    await new Promise((r) => setTimeout(r, 30));
    expect(sent[0]?.type).toBe("authorization.denied");
    expect(sent[0]?.attributes?.admin_route).toBe(true);
    expect(sent[0]?.actor?.id).toMatch(/^usr_[0-9a-f]{24}$/);
  });
});
