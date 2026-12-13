import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { sanitizeFindingText } from "./vulnerabilities.js";
import { makeApp, signUpVerified, enrolTotp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "vuln-" + Math.random().toString(36).slice(2, 10);

describe("R2.3 Vulnerabilities & Repository Security", () => {
  it("redacts raw secret patterns before persistence", () => {
    const raw = "Found token ghp_1234567890abcdefghijklmno and AWS AKIAIOSFODNN7EXAMPLE and postgres://user:secretpass@host:5432/db";
    const cleaned = sanitizeFindingText(raw)!;
    expect(cleaned).not.toContain("ghp_1234567890abcdefghijklmno");
    expect(cleaned).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(cleaned).not.toContain("secretpass");
    expect(cleaned).toContain("[REDACTED_SECRET]");
  });

  let ownerA: Client, userB: Client, orgA: string, appA: string;

  beforeAll(async () => {
    ownerA = await signUpVerified(t.app, "vulnA");
    await enrolTotp(ownerA);
    userB = await signUpVerified(t.app, "vulnB");
    orgA = (await ownerA.req("POST", "/api/v1/organisations", { name: "Vuln Org A", slug: slug() })).json.id;
    appA = (await ownerA.req("POST", `/api/v1/organisations/${orgA}/applications`, { name: "Voxora Test App", criticality: "high" })).json.id;
  });

  it("registers repo with ownership attestation, ingests secret-redacted findings with dedup & rescan reconciliation, and enforces tenant isolation", async () => {
    // Reject without ownership_attested=true
    const bad = await ownerA.req("POST", `/api/v1/organisations/${orgA}/repositories`, {
      application_id: appA, name: "unattested", repo_url: "https://github.com/example/unattested", ownership_attested: false,
    });
    expect(bad.status).toBe(400);

    // Register authorised repo
    const reg = await ownerA.req("POST", `/api/v1/organisations/${orgA}/repositories`, {
      application_id: appA, name: "voxora-api", repo_url: `https://github.com/Ritik0712-ai/Voxora-${slug()}`, ownership_attested: true,
    });
    expect(reg.status).toBe(201);
    const repoId = reg.json.id;

    // Ingest SBOM + secret-containing finding + CVE finding
    const ing1 = await ownerA.req("POST", `/api/v1/organisations/${orgA}/repositories/${repoId}/ingest-findings`, {
      scan_source: "gitleaks",
      sbom_components: [{ name: "lodash", version: "4.17.20", ecosystem: "npm" }],
      findings: [
        {
          advisory_id: "CVE-2021-23337",
          title: "Command injection in lodash",
          severity: "high",
          source: "osv",
          component_name: "lodash",
          installed_version: "4.17.20",
          fixed_version: "4.17.21",
          evidence: "Matched in package.json; leaked ghp_1234567890abcdefghijklmnop",
        },
      ],
    });
    expect(ing1.status).toBe(201);
    expect(ing1.json.sbom_upserted).toBe(1);
    expect(ing1.json.findings_upserted).toBe(1);

    // Verify secret was redacted in DB & returned cleanly
    const list1 = await ownerA.req("GET", `/api/v1/organisations/${orgA}/vulnerabilities`);
    expect(list1.status).toBe(200);
    expect(list1.json.findings).toHaveLength(1);
    expect(list1.json.findings[0].evidence).toContain("[REDACTED_SECRET]");
    expect(list1.json.findings[0].evidence).not.toContain("ghp_1234567890");

    // Rescan with mark_missing_resolved=true and empty osv findings -> marks previous finding resolved
    const ing2 = await ownerA.req("POST", `/api/v1/organisations/${orgA}/repositories/${repoId}/ingest-findings`, {
      scan_source: "osv", mark_missing_resolved: true, findings: [],
    });
    expect(ing2.status).toBe(201);
    const list2 = await ownerA.req("GET", `/api/v1/organisations/${orgA}/vulnerabilities`);
    expect(list2.json.findings[0].status).toBe("resolved");

    // Cross-tenant isolation: User B cannot read Org A's vulnerabilities
    const cross = await userB.req("GET", `/api/v1/organisations/${orgA}/vulnerabilities`);
    expect(cross.status).toBe(404);
  });
});
