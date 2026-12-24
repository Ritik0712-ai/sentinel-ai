import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { makeApp, signUpVerified, enrolTotp, stepUpTotp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "sc-" + Math.random().toString(36).slice(2, 10);

describe("Milestone 3.5 — Supply Chain & GitHub Security (Lockfile SBOM, Scan Diffs, SHA-Pinned CI, Reviewed Remediation PRs)", () => {
  let owner: Client, other: Client, secret: string, orgId: string, repoId: string;

  beforeAll(async () => {
    owner = await signUpVerified(t.app, "scA");
    secret = (await enrolTotp(owner)).secret;
    other = await signUpVerified(t.app, "scB");
    orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Supply Chain Org", slug: slug() })).json.id;
    const app = await owner.req("POST", `/api/v1/organisations/${orgId}/applications`, { name: "WebApp", criticality: "high" });
    const repo = await owner.req("POST", `/api/v1/organisations/${orgId}/repositories`, {
      application_id: app.json.id,
      name: "webapp-repo",
      provider: "github",
      repo_url: "https://github.com/example/webapp-repo",
      ownership_attested: true,
    });
    expect(repo.status).toBe(201);
    repoId = repo.json.id;
  });

  it("extracts lockfile SBOM, computes scan diffs, serves SHA-pinned least-privilege CI YAML, and enforces approval-gated PRs", async () => {
    const lockContent = JSON.stringify({
      name: "webapp",
      lockfileVersion: 3,
      packages: {
        "": { name: "webapp", version: "1.0.0" },
        "node_modules/lodash": { version: "4.17.20" },
        "node_modules/express/node_modules/qs": { version: "6.11.0" },
      },
    });

    // Scan 1: 2 findings (including raw secret pattern to verify redaction)
    const s1 = await owner.req("POST", `/api/v1/organisations/${orgId}/repositories/${repoId}/scan-lockfile`, {
      lockfile_name: "package-lock.json",
      content: lockContent,
      commit_sha: "abc1234",
      findings: [
        { advisory_id: "GHSA-1111", title: "Prototype Pollution in lodash", severity: "high", component_name: "lodash", installed_version: "4.17.20", fixed_version: "4.17.21", evidence: "token ghp_1234567890123456789012345" },
        { advisory_id: "GHSA-2222", title: "DoS in qs", severity: "medium", component_name: "qs", installed_version: "6.11.0", fixed_version: "6.11.2" },
      ],
    });
    expect(s1.status).toBe(201);
    expect(s1.json.components_extracted).toBe(2);
    expect(s1.json.diff.new_findings).toBe(2);

    // Scan 2: lodash fixed, qs remains
    const s2 = await owner.req("POST", `/api/v1/organisations/${orgId}/repositories/${repoId}/scan-lockfile`, {
      lockfile_name: "package-lock.json",
      content: lockContent,
      findings: [{ advisory_id: "GHSA-2222", title: "DoS in qs", severity: "medium", component_name: "qs", installed_version: "6.11.0", fixed_version: "6.11.2" }],
    });
    expect(s2.status).toBe(201);
    expect(s2.json.diff).toEqual({ new_findings: 0, existing_findings: 1, resolved_findings: 1 });

    // Confirm raw secret redacted in stored vulnerability evidence
    const vf = await owner.req("GET", `/api/v1/organisations/${orgId}/vulnerabilities`);
    const lodashF = vf.json.findings.find((f: { advisory_id: string }) => f.advisory_id === "GHSA-1111");
    expect(String(lodashF.evidence)).not.toContain("ghp_");
    expect(String(lodashF.evidence)).toContain("[REDACTED_SECRET]");

    // SHA-pinned least-privilege CI workflow
    const wf = await owner.req("GET", `/api/v1/organisations/${orgId}/vulnerabilities/ci-workflow`);
    expect(wf.status).toBe(200);
    expect(wf.json.yaml).toContain("permissions:\n  contents: read");
    expect(wf.json.yaml).toContain("actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11");
    expect(wf.json.yaml).not.toContain("pull_request_target");

    // Reviewed remediation PR proposal + approval (no auto-merge)
    const prop = await owner.req("POST", `/api/v1/organisations/${orgId}/remediation-prs`, {
      repository_id: repoId,
      package_name: "lodash",
      from_version: "4.17.20",
      to_version: "4.17.21",
      authorization_attested: true,
    });
    expect(prop.status).toBe(201);
    expect(prop.json.auto_merge_allowed).toBe(false);
    expect(prop.json.status).toBe("pending_approval");

    await stepUpTotp(owner, secret);
    const appRes = await owner.req("POST", `/api/v1/organisations/${orgId}/remediation-prs/${prop.json.id}/approve`, {});
    expect(appRes.status).toBe(200);
    expect(appRes.json.status).toBe("approved_ready");

    // Cross-tenant denied
    const cross = await other.req("GET", `/api/v1/organisations/${orgId}/remediation-prs`);
    expect(cross.status).toBe(404);
  });
});
