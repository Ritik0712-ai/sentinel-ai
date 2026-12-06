import { describe, it, expect } from "vitest";
import { SentinelClient, SentinelIngestError, expressSecurityMiddleware, withSentinelNext } from "./index.js";

describe("@sentinel/sdk", () => {
  it("retries transient 503 and preserves stable event_id", async () => {
    const ids: string[] = [];
    let calls = 0;
    const fetchFn = (async (_url: string | URL | Request, init?: RequestInit) => {
      calls++;
      const body = JSON.parse(String(init?.body)) as { events: { event_id: string }[] };
      ids.push(body.events[0]!.event_id);
      if (calls < 2) return new Response("unavailable", { status: 503 });
      return new Response(JSON.stringify({ request_id: "r1", accepted: 1, duplicates: 0, receipts: [{ id: "rc1", event_id: ids[0], status: "accepted", duplicate: false }] }), { status: 202 });
    }) as typeof fetch;

    const client = new SentinelClient({ endpoint: "http://localhost:4000", apiKey: "snt_live_test", baseDelayMs: 5, fetchFn });
    const res = await client.send({ type: "authentication.failure", outcome: "failure" });
    expect(calls).toBe(2);
    expect(ids[0]).toBe(ids[1]);
    expect(res.accepted).toBe(1);
  });

  it("does not retry permanent 4xx errors", async () => {
    let calls = 0;
    const fetchFn = (async () => { calls++; return new Response("bad", { status: 401 }); }) as typeof fetch;
    const client = new SentinelClient({ endpoint: "http://localhost:4000", apiKey: "bad", baseDelayMs: 5, fetchFn });
    await expect(client.send({ type: "authentication.failure", outcome: "failure" })).rejects.toBeInstanceOf(SentinelIngestError);
    expect(calls).toBe(1);
  });

  it("enforces bounded buffer", () => {
    const client = new SentinelClient({ endpoint: "http://localhost:4000", apiKey: "k", maxBuffer: 2 });
    client.enqueue({ type: "integration.heartbeat", outcome: "success" });
    client.enqueue({ type: "integration.heartbeat", outcome: "success" });
    expect(() => client.enqueue({ type: "integration.heartbeat", outcome: "success" })).toThrow(/buffer full/);
  });

  it("express middleware and Next wrapper emit on 403/429", async () => {
    const sent: string[] = [];
    const fetchFn = (async (_u: string | URL | Request, init?: RequestInit) => {
      const b = JSON.parse(String(init?.body)) as { events: { type: string }[] };
      sent.push(b.events[0]!.type);
      return new Response(JSON.stringify({ request_id: "r", accepted: 1, duplicates: 0, receipts: [] }), { status: 202 });
    }) as typeof fetch;
    const client = new SentinelClient({ endpoint: "http://localhost:4000", apiKey: "k", fetchFn });

    const mw = expressSecurityMiddleware(client);
    let finishCb: (() => void) | undefined;
    mw({ method: "GET", path: "/admin", user: { id: "u1" } }, { statusCode: 403, on: (_e, cb) => { finishCb = cb; } }, () => {});
    finishCb?.();

    const wrapped = withSentinelNext(client, async () => new Response("rate", { status: 429 }));
    await wrapped(new Request("http://localhost:3000/api/login", { method: "POST" }));
    await new Promise((r) => setTimeout(r, 10));
    expect(sent).toEqual(["authorization.denied", "api.rate_limit_exceeded"]);
  });
});
