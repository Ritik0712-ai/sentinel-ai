import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { makeApp, signUpVerified, enrolTotp, totp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "org-" + Math.random().toString(36).slice(2, 10);

describe("M6/M7 dashboard, usage, reports, retention, notifications & SSE", () => {
  let owner: Client, other: Client, orgId: string, incId: string, secret: string;

  beforeAll(async () => {
    owner = await signUpVerified(t.app, "opsOwner");
    other = await signUpVerified(t.app, "opsOther");
    secret = (await enrolTotp(owner)).secret;
    await enrolTotp(other);
    orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Ops Org", slug: slug() })).json.id;
    const appId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications`, { name: "Ops App", criticality: "medium" })).json.id;
    const envId = (await owner.req("POST", `/api/v1/organisations/${orgId}/applications/${appId}/environments`, { name: "prod", type: "production" })).json.id;
    incId = (await owner.req("POST", `/api/v1/organisations/${orgId}/incidents`, { application_id: appId, environment_id: envId, title: "Manual test incident", severity: "medium" })).json.id;
  });

  it("dashboard, usage, reports, retention, data export, notifications & SSE", async () => {
    const dash = await owner.req("GET", `/api/v1/organisations/${orgId}/dashboard`);
    expect(dash.status).toBe(200);
    expect(dash.json.open_incidents).toBe(1);

    const usage = await owner.req("GET", `/api/v1/organisations/${orgId}/usage`);
    expect(usage.status).toBe(200);
    expect(usage.json.investigations_total).toBe(0);

    const rep = await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/reports`, {});
    expect(rep.status).toBe(201);
    const dl = await owner.req("GET", `/api/v1/organisations/${orgId}/reports/${rep.json.id}/download`);
    expect(dl.status).toBe(200);
    expect(dl.json.payload.incident.id).toBe(incId);
    // Cross-tenant 404
    expect((await other.req("GET", `/api/v1/organisations/${orgId}/reports/${rep.json.id}/download`)).status).toBe(404);

    // Retention & data export (step-up)
    const ret = await owner.req("PUT", `/api/v1/organisations/${orgId}/retention`, { telemetry_days: 14, report_days: 60 });
    expect(ret.status).toBe(200);
    expect(ret.json.telemetry_days).toBe(14);
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/data-export`, {})).status).toBe(403);
    await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/data-export`, {})).status).toBe(201);

    // Notification preferences & SSE stream
    const np = await owner.req("PUT", "/api/v1/account/notification-preferences", { email_enabled: false, in_app_enabled: true });
    expect(np.status).toBe(200);
    expect(np.json.email_enabled).toBe(false);

    const sse = await owner.req("GET", `/api/v1/organisations/${orgId}/stream`);
    expect(sse.status).toBe(200);
    expect(String(sse.headers["content-type"])).toContain("text/event-stream");

    // Deletion request with step-up
    const del = await owner.req("DELETE", `/api/v1/organisations/${orgId}`);
    expect(del.status).toBe(200);
    expect(del.json.status).toBe("deletion_requested");
  });
});
