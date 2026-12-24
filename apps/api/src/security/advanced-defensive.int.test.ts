import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { makeApp, signUpVerified, enrolTotp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "def-" + Math.random().toString(36).slice(2, 10);

describe("Milestone 4.2 — Advanced Defensive Telemetry, Signature Freshness & Cross-Source Correlation", () => {
  let owner: Client, other: Client, orgId: string;

  beforeAll(async () => {
    owner = await signUpVerified(t.app, "defA");
    await enrolTotp(owner);
    other = await signUpVerified(t.app, "defB");
    orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Defensive Org", slug: slug() })).json.id;
  });

  it("ingests normalized metadata across sources, checks signature freshness, correlates timelines with MITRE, supports FP suppression, and isolates tenants", async () => {
    const staleDate = new Date(Date.now() - 14 * 24 * 60 * 60 * 1000).toISOString();
    const r1 = await owner.req("POST", `/api/v1/organisations/${orgId}/defensive/ingest`, {
      source: "clamav",
      signature_updated_at: staleDate,
      events: [{ host_label: "mac-m2", event_code: "CLAM-01", title: "Suspicious archive hash match", severity: "high", confidence: "high", metadata: { file_content: "SHOULD_DROP", hash: "abc" } }],
    });
    expect(r1.status).toBe(202);
    expect(r1.json.signature_freshness).toBe("stale");

    const r2 = await owner.req("POST", `/api/v1/organisations/${orgId}/defensive/ingest`, {
      source: "suricata",
      signature_updated_at: new Date().toISOString(),
      events: [{ host_label: "mac-m2", event_code: "SUR-100", title: "Outbound C2 beacon pattern", severity: "critical", confidence: "medium", metadata: { raw_packet: "DROP_ME" } }],
    });
    expect(r2.status).toBe(202);
    expect(r2.json.signature_freshness).toBe("fresh");

    const corr = await owner.req("POST", `/api/v1/organisations/${orgId}/defensive/correlate`, {});
    expect(corr.status).toBe(201);
    expect(corr.json.created_count).toBe(1);
    expect(corr.json.correlations[0].sources.sort()).toEqual(["clamav", "suricata"]);
    expect(corr.json.correlations[0].mitre_refs.length).toBeGreaterThanOrEqual(2);

    const sup = await owner.req("PATCH", `/api/v1/organisations/${orgId}/defensive/correlations/${corr.json.correlations[0].id}/suppress`, {
      suppressed: true, suppression_reason: "Authorized red-team simulation",
    });
    expect(sup.status).toBe(200);
    expect(sup.json.suppressed).toBe(true);

    const ov = await owner.req("GET", `/api/v1/organisations/${orgId}/defensive/overview`);
    expect(JSON.stringify(ov.json)).not.toContain("SHOULD_DROP");
    expect(JSON.stringify(ov.json)).not.toContain("DROP_ME");

    const cross = await other.req("GET", `/api/v1/organisations/${orgId}/defensive/overview`);
    expect(cross.status).toBe(404);
  });
});
