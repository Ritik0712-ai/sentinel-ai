import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { makeApp, signUpVerified, enrolTotp, Client } from "../test-helpers.js";
import { translateEventQueryToFilters } from "../intelligence/copilot-tools.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "r3-" + Math.random().toString(36).slice(2, 10);

describe("Sentinel AI 3.0 Platform Suite (Rule Studio, Attack Graph, Webhooks, NL Search, Actor Profile, Compliance)", () => {
  it("translates natural-language event questions into strictly typed read-only filters", () => {
    const f = translateEventQueryToFilters("Show failed logins and 403s on /admin in the last 48 hours for usr_abcdef123456");
    expect(f.event_types).toContain("authentication.failure");
    expect(f.event_types).toContain("authorization.denied");
    expect(f.outcome).toBe("failure");
    expect(f.hours).toBe(48);
    expect(f.resource_contains).toBe("/admin");
    expect(f.actor_id).toBe("usr_abcdef123456");
  });

  let ownerA: Client, userB: Client, orgA: string, appA: string, envA: string;

  beforeAll(async () => {
    ownerA = await signUpVerified(t.app, "r3A");
    await enrolTotp(ownerA);
    userB = await signUpVerified(t.app, "r3B");
    orgA = (await ownerA.req("POST", "/api/v1/organisations", { name: "R3 Org A", slug: slug() })).json.id;
    appA = (await ownerA.req("POST", `/api/v1/organisations/${orgA}/applications`, { name: "Voxora R3", criticality: "high" })).json.id;
    envA = (await ownerA.req("POST", `/api/v1/organisations/${orgA}/applications/${appA}/environments`, { name: "staging", type: "staging" })).json.id;
  });

  it("verifies custom rules + dry-run, suppressions, attack graph + checklist + FP, SSRF-guarded webhooks, NL query, actor profile, global search, CI workflow & compliance with tenant isolation", async () => {
    // 1. Custom Rule Studio + Dry-run
    const cr = await ownerA.req("POST", `/api/v1/organisations/${orgA}/custom-rules`, {
      application_id: appA,
      name: "Admin 403 Burst",
      event_type: "authorization.denied",
      threshold_count: 3,
      window_minutes: 10,
      severity: "high",
    });
    expect(cr.status).toBe(201);
    const dr = await ownerA.req("POST", `/api/v1/organisations/${orgA}/custom-rules/${cr.json.id}/dry-run`, {});
    expect(dr.status).toBe(200);
    expect(dr.json.lookback_days).toBe(7);

    // 2. Time-boxed suppression window
    const sup = await ownerA.req("POST", `/api/v1/organisations/${orgA}/suppressions`, {
      rule_id: "RULE-16", reason: "Planned synthetic load test", duration_hours: 12,
    });
    expect(sup.status).toBe(201);

    // 3. Incident Attack Graph, Triage Checklist, False Positive & AI Draft
    const inc = await ownerA.req("POST", `/api/v1/organisations/${orgA}/incidents`, {
      application_id: appA, environment_id: envA, title: "Repeated auth failures on staging", severity: "high",
    });
    expect(inc.status).toBe(201);
    const incId = inc.json.id;
    const ag = await ownerA.req("GET", `/api/v1/organisations/${orgA}/incidents/${incId}/attack-graph`);
    expect(ag.status).toBe(200);
    expect(ag.json.nodes.length).toBeGreaterThan(0);
    expect(ag.json.triage_checklist.length).toBeGreaterThan(0);

    const chk = await ownerA.req("PATCH", `/api/v1/organisations/${orgA}/incidents/${incId}/triage-checklist`, {
      items: [{ id: "chk-1", step: "Verified actor", done: true }],
    });
    expect(chk.status).toBe(200);

    const draft = await ownerA.req("POST", `/api/v1/organisations/${orgA}/ai/draft-remediation`, {
      kind: "custom_rule", incident_id: incId, framework: "express",
    });
    expect(draft.status).toBe(200);
    expect(draft.json.draft_rule.event_type).toBe("authentication.failure");

    const fp = await ownerA.req("POST", `/api/v1/organisations/${orgA}/incidents/${incId}/false-positive`, {
      false_positive: true, reason: "Verified synthetic probe",
    });
    expect(fp.status).toBe(200);
    expect(fp.json.false_positive).toBe(true);

    // 4. Outbound Webhook Channels (blocks SSRF private/http URLs, accepts public HTTPS)
    const ssrfWh = await ownerA.req("POST", `/api/v1/organisations/${orgA}/webhook-channels`, {
      name: "Bad Local", channel_type: "generic", webhook_url: "http://127.0.0.1:4000/hook", min_severity: "high",
    });
    expect(ssrfWh.status).toBe(400);

    const okWh = await ownerA.req("POST", `/api/v1/organisations/${orgA}/webhook-channels`, {
      name: "Discord Sec", channel_type: "discord", webhook_url: "https://example.com/webhook", min_severity: "high",
    });
    expect(okWh.status).toBe(201);
    expect(okWh.json.signing_secret).toMatch(/^snt_wh_/);

    // 5. NL Event Query, Actor Profile, Global Search, API Discovery, CI Workflow, Weekly Digest, Compliance
    const nl = await ownerA.req("POST", `/api/v1/organisations/${orgA}/ai/translate-event-query`, {
      query: "Show failed logins in the last 24 hours",
    });
    expect(nl.status).toBe(200);
    expect(nl.json.filters.event_types).toContain("authentication.failure");

    const actor = await ownerA.req("GET", `/api/v1/organisations/${orgA}/actors/usr_0123456789abcdef01234567`);
    expect(actor.status).toBe(200);
    expect(actor.json.risk_level).toBe("low");

    const search = await ownerA.req("GET", `/api/v1/organisations/${orgA}/search?q=Repeated`);
    expect(search.status).toBe(200);
    expect(search.json.results.some((r: { kind: string }) => r.kind === "incident")).toBe(true);

    const disc = await ownerA.req("GET", `/api/v1/organisations/${orgA}/api-discovery`);
    expect(disc.status).toBe(200);

    const ci = await ownerA.req("GET", `/api/v1/organisations/${orgA}/vulnerabilities/ci-workflow`);
    expect(ci.status).toBe(200);
    expect(ci.json.yaml).toContain("osv-scanner");

    const comp = await ownerA.req("GET", `/api/v1/organisations/${orgA}/compliance/readiness`);
    expect(comp.status).toBe(200);
    expect(comp.json.controls.length).toBeGreaterThanOrEqual(6);

    const dig = await ownerA.req("POST", `/api/v1/organisations/${orgA}/reports/weekly-digest`, {});
    expect(dig.status).toBe(200);
    expect(dig.json.markdown).toContain("Weekly Security Posture Digest");

    // 6. Cross-tenant isolation across new endpoints
    expect((await userB.req("GET", `/api/v1/organisations/${orgA}/custom-rules`)).status).toBe(404);
    expect((await userB.req("GET", `/api/v1/organisations/${orgA}/webhook-channels`)).status).toBe(404);
    expect((await userB.req("GET", `/api/v1/organisations/${orgA}/compliance/readiness`)).status).toBe(404);
    expect((await userB.req("GET", `/api/v1/organisations/${orgA}/search?q=Repeated`)).status).toBe(404);
  });
});
