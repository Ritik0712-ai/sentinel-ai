import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { makeApp, signUpVerified, enrolTotp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "dlp-" + Math.random().toString(36).slice(2, 10);

describe("R2.5 Application-Level DLP", () => {
  let ownerA: Client, userB: Client, orgA: string, appA: string;

  beforeAll(async () => {
    ownerA = await signUpVerified(t.app, "dlpA");
    await enrolTotp(ownerA);
    userB = await signUpVerified(t.app, "dlpB");
    orgA = (await ownerA.req("POST", "/api/v1/organisations", { name: "DLP Org A", slug: slug() })).json.id;
    appA = (await ownerA.req("POST", `/api/v1/organisations/${orgA}/applications`, { name: "StoreIt Vault", criticality: "high" })).json.id;
  });

  it("manages per-application metadata-only DLP policies, classifications, and enforces tenant isolation", async () => {
    const pol = await ownerA.req("PUT", `/api/v1/organisations/${orgA}/dlp/policies`, {
      application_id: appA,
      name: "StoreIt Strict DLP",
      bulk_download_threshold: 8,
      public_share_threshold: 2,
      destructive_delete_threshold: 4,
      window_minutes: 15,
    });
    expect(pol.status).toBe(200);
    expect(pol.json.bulk_download_threshold).toBe(8);

    const cls = await ownerA.req("POST", `/api/v1/organisations/${orgA}/dlp/classifications`, {
      application_id: appA,
      resource_pattern: "/vault/finance/*",
      sensitivity: "restricted",
      description: "Financial records metadata tag",
    });
    expect(cls.status).toBe(201);
    expect(cls.json.sensitivity).toBe("restricted");

    const sum = await ownerA.req("GET", `/api/v1/organisations/${orgA}/dlp/summary`);
    expect(sum.status).toBe(200);
    expect(sum.json.policies).toHaveLength(1);
    expect(sum.json.classifications).toHaveLength(1);
    expect(sum.json.storeit_example).toContain("file.share_public");

    // Cross-tenant isolation
    const cross = await userB.req("GET", `/api/v1/organisations/${orgA}/dlp/summary`);
    expect(cross.status).toBe(404);
  });
});
