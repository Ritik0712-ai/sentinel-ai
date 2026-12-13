import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { makeApp, signUpVerified, enrolTotp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "pos-" + Math.random().toString(36).slice(2, 10);

describe("R2.9 Explainable Security Posture & Reporting", () => {
  let ownerA: Client, userB: Client, orgA: string, appA: string;

  beforeAll(async () => {
    ownerA = await signUpVerified(t.app, "posA");
    await enrolTotp(ownerA);
    userB = await signUpVerified(t.app, "posB");
    orgA = (await ownerA.req("POST", "/api/v1/organisations", { name: "Posture Org A", slug: slug() })).json.id;
    appA = (await ownerA.req("POST", `/api/v1/organisations/${orgA}/applications`, { name: "Voxora Core", criticality: "high" })).json.id;
  });

  it("computes explainable posture score with deductions, persists snapshots, generates executive report, and enforces tenant isolation", async () => {
    // Baseline posture (1 app, 0 integrations -> 15pt telemetry coverage deduction -> 85/100 B)
    const p1 = await ownerA.req("GET", `/api/v1/organisations/${orgA}/posture`);
    expect(p1.status).toBe(200);
    expect(p1.json.score).toBe(85);
    expect(p1.json.grade).toBe("B");
    expect(p1.json.disclaimer).toContain("Not a guarantee");
    expect(p1.json.recommendations.some((r: { category: string }) => r.category === "telemetry")).toBe(true);

    // Add a repository with a critical vulnerability -> score decreases deterministically
    const reg = await ownerA.req("POST", `/api/v1/organisations/${orgA}/repositories`, {
      application_id: appA, name: "voxora-repo", repo_url: `https://github.com/example/voxora-${slug()}`, ownership_attested: true,
    });
    expect(reg.status).toBe(201);
    await ownerA.req("POST", `/api/v1/organisations/${orgA}/repositories/${reg.json.id}/ingest-findings`, {
      scan_source: "osv",
      findings: [{ advisory_id: "CVE-2024-9999", title: "Critical test vuln", severity: "critical", source: "osv" }],
    });

    const p2 = await ownerA.req("GET", `/api/v1/organisations/${orgA}/posture`);
    expect(p2.status).toBe(200);
    expect(p2.json.score).toBe(77); // 85 - 8 (critical vuln)
    expect(p2.json.metrics.vulnerabilities.critical).toBe(1);

    // Snapshot & Executive Markdown report
    const snap = await ownerA.req("POST", `/api/v1/organisations/${orgA}/posture/snapshot`, {});
    expect(snap.status).toBe(201);
    expect(snap.json.score).toBe(77);

    const rep = await ownerA.req("GET", `/api/v1/organisations/${orgA}/posture/report`);
    expect(rep.status).toBe(200);
    expect(rep.json.markdown).toContain("Overall Operational Posture: 77/100");

    // Cross-tenant isolation
    const cross = await userB.req("GET", `/api/v1/organisations/${orgA}/posture`);
    expect(cross.status).toBe(404);
  });
});
