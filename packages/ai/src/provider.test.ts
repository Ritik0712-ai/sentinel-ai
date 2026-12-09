import { describe, it, expect, vi, afterEach } from "vitest";
import { CloudflareWorkersAiProvider, AiUnavailableError, parseModelJson, selectProvider } from "./provider.js";
import {
  sanitizeStoredCopilotMessage,
  filterAuthorisedChatHistory,
  RESTRICTED_HISTORICAL_CONTENT,
} from "./copilot.js";

describe("CloudflareWorkersAiProvider & Copilot historical scope security", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
  });

  it("uses deterministic inference for the application test profile without Vitest's NODE_ENV", () => {
    vi.stubEnv("AI_PROVIDER", undefined);
    vi.stubEnv("NODE_ENV", undefined);
    vi.stubEnv("APP_ENV", "test");
    expect(selectProvider().name).toBe("test-deterministic");
    vi.stubEnv("APP_ENV", "hosted_beta");
    expect(selectProvider().name).toBe("cloudflare");
  });

  it("parses raw and markdown-fenced JSON model outputs safely (including pre-parsed Cloudflare JSON objects)", async () => {
    expect(parseModelJson('{"a":1}')).toEqual({ a: 1 });
    expect(parseModelJson('Here is JSON:\n```json\n{"a":2}\n```')).toEqual({ a: 2 });

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          success: true,
          result: {
            response: {
              summary: "Parsed directly as object by Cloudflare gateway",
              observed_facts: [{ claim: "Auth failure burst", evidence_ids: ["e1"] }],
              timeline: [],
              suspected_explanation: null,
              alternatives: ["Retry loop"],
              unknowns: [],
              recommended_actions: [],
              citations: ["e1"],
            },
          },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    );
    const cf = new CloudflareWorkersAiProvider("acct_1", "tok_1");
    const rep = await cf.generateReport(
      {
        incident: { id: "i1", title: "Burst", severity: "high", status: "open" },
        alerts: [],
        events: [{ id: "e1", event_type: "auth.login", outcome: "failure", occurred_at: "2026-01-01T00:00:00Z", actor_id: "u1" }],
        knowledge: [],
      },
      "Test",
    );
    expect(rep.citations).toEqual(["e1"]);
  });

  it("fails closed with ai_not_configured when CF_ACCOUNT_ID / CF_AI_API_TOKEN are missing", async () => {
    const cf = new CloudflareWorkersAiProvider(undefined, undefined);
    expect(cf.isConfigured()).toBe(false);
    await expect(cf.embed("test")).rejects.toMatchObject({ code: "ai_not_configured" });
  });

  it("streams Workers AI SSE tokens, generates 384d embeddings, and classifies 429 quota exhaustion without paid fallback", async () => {
    const encoder = new TextEncoder();
    const sseBody = new ReadableStream({
      start(controller) {
        controller.enqueue(encoder.encode('data: {"response":"### Observed "}\n\n'));
        controller.enqueue(encoder.encode('data: {"response":"Facts\\n- [INC-1]"}\n\n'));
        controller.enqueue(encoder.encode("data: [DONE]\n\n"));
        controller.close();
      },
    });

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(sseBody, {
          status: 200,
          headers: { "content-type": "text/event-stream" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            success: true,
            result: { shape: [1, 384], data: [Array.from({ length: 384 }, (_, i) => i / 384)] },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ success: false, errors: [{ code: 3036, message: "Daily free neuron quota reached" }] }),
          { status: 429, headers: { "content-type": "application/json" } },
        ),
      );

    const cf = new CloudflareWorkersAiProvider("acct_123", "tok_secret");
    const deltas: string[] = [];
    const text = await cf.streamChat([{ role: "user", content: "Summarise threats" }], {
      onDelta: (d) => deltas.push(d),
    });
    expect(text).toBe("### Observed Facts\n- [INC-1]");
    expect(deltas).toEqual(["### Observed ", "Facts\n- [INC-1]"]);

    const emb = await cf.embed("Account takeover playbook");
    expect(emb).toHaveLength(384);

    await expect(cf.embed("Over quota")).rejects.toBeInstanceOf(AiUnavailableError);
    await expect(
      new CloudflareWorkersAiProvider("acct_123", "tok_secret").embed("Over quota").catch((e) => {
        throw e;
      }),
    ).rejects.toThrow();
    expect(fetchSpy).toHaveBeenCalledTimes(4);
  });

  it("withholds historical Copilot assistant narrative and strips prompt history after app grant revocation", () => {
    const storedAssistant = {
      id: "m-2",
      role: "assistant" as const,
      content: "Application Payments-Prod suffered bulk export by alice.chen.",
      citations: [{ ref: "APP-1", id: "app-b", kind: "application" as const, label: "Payments-Prod", href: "/app", snippet: "", appId: "app-b" }],
      follow_ups: ["Inspect Payments-Prod"],
      recommended_actions: [{ kind: "open_incident" as const, label: "Open", href: "/inc" }],
      access_scope: { source_app_ids: ["app-a", "app-b"], used_audit: false, used_reports: false, enforced: true },
    };

    // Before revocation (granted app-a and app-b) -> full message visible
    const okView = sanitizeStoredCopilotMessage(storedAssistant, {
      orgId: "org-1",
      userId: "u-1",
      allowedAppIds: ["app-a", "app-b"],
      canReadAudit: false,
      canReadReports: false,
    });
    expect(okView.restricted).toBeUndefined();
    expect(okView.content).toContain("Payments-Prod");

    // After revoking app-b -> ENTIRE narrative is withheld (not just citation links!) and stripped from next-turn LLM history
    const revokedAccess = {
      orgId: "org-1",
      userId: "u-1",
      allowedAppIds: ["app-a"],
      canReadAudit: false,
      canReadReports: false,
    };
    const redactedView = sanitizeStoredCopilotMessage(storedAssistant, revokedAccess);
    expect(redactedView.restricted).toBe(true);
    expect(redactedView.content).toBe(RESTRICTED_HISTORICAL_CONTENT);
    expect(redactedView.content).not.toContain("Payments-Prod");
    expect(redactedView.citations).toEqual([]);

    const filteredHistory = filterAuthorisedChatHistory(
      [{ role: "user", content: "What happened?" }, storedAssistant],
      revokedAccess,
    );
    expect(filteredHistory).toEqual([{ role: "user", content: "What happened?" }]);
  });
});
