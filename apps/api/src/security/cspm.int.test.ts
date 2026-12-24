import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { makeApp, signUpVerified, enrolTotp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "cspm-" + Math.random().toString(36).slice(2, 10);

describe("Milestone 4.0 — Cloud Security Posture Management (AWS & Azure Read-Only)", () => {
  let owner: Client, other: Client, orgId: string;

  beforeAll(async () => {
    owner = await signUpVerified(t.app, "cspmA");
    await enrolTotp(owner);
    other = await signUpVerified(t.app, "cspmB");
    orgId = (await owner.req("POST", "/api/v1/organisations", { name: "CSPM Org", slug: slug() })).json.id;
  });

  it("evaluates AWS and Azure read-only snapshots, detects configuration drift, requires attestations, and isolates tenants", async () => {
    // Reject without read_only attestation
    const bad = await owner.req("POST", `/api/v1/organisations/${orgId}/cloud/accounts`, {
      provider: "aws", account_identifier: "111122223333", display_name: "Test AWS", ownership_attested: true, read_only_attested: false,
    });
    expect(bad.status).toBe(400);

    const awsAcct = await owner.req("POST", `/api/v1/organisations/${orgId}/cloud/accounts`, {
      provider: "aws", account_identifier: "111122223333", display_name: "Sandbox AWS", ownership_attested: true, read_only_attested: true,
    });
    expect(awsAcct.status).toBe(201);

    // Assessment 1: S3 public + SG 22 open + root MFA false
    const a1 = await owner.req("POST", `/api/v1/organisations/${orgId}/cloud/accounts/${awsAcct.json.id}/assessments`, {
      s3_buckets: [{ name: "demo-bucket", public_access_blocked: false, encrypted: false }],
      security_groups: [{ id: "sg-1234", open_world_ports: [22] }],
      iam: { root_mfa_enabled: false, stale_access_keys: 1, wildcard_admin_policies: 0 },
      cloudtrail_enabled: false,
      notes: "leak AKIAIOSFODNN7EXAMPLE",
    });
    expect(a1.status).toBe(201);
    expect(a1.json.failed_checks).toBeGreaterThanOrEqual(5);
    expect(a1.json.recommendation_only).toBe(true);

    // Assessment 2: fixed S3, new drift volume
    const a2 = await owner.req("POST", `/api/v1/organisations/${orgId}/cloud/accounts/${awsAcct.json.id}/assessments`, {
      s3_buckets: [{ name: "demo-bucket", public_access_blocked: true, encrypted: true }],
      security_groups: [{ id: "sg-1234", open_world_ports: [22] }],
      iam: { root_mfa_enabled: true, stale_access_keys: 0, wildcard_admin_policies: 0 },
      unencrypted_volumes: ["vol-9999"],
      cloudtrail_enabled: true,
    });
    expect(a2.status).toBe(201);
    expect(a2.json.drift.added).toBe(1);
    expect(a2.json.drift.resolved).toBe(5);

    // Azure assessment
    const azAcct = await owner.req("POST", `/api/v1/organisations/${orgId}/cloud/accounts`, {
      provider: "azure", account_identifier: "sub-0000-1111", display_name: "Sandbox Azure", ownership_attested: true, read_only_attested: true,
    });
    expect(azAcct.status).toBe(201);
    const azA = await owner.req("POST", `/api/v1/organisations/${orgId}/cloud/accounts/${azAcct.json.id}/assessments`, {
      storage_accounts: [{ name: "acct1", allow_blob_public_access: true }],
      nsg_rules: [{ id: "nsg-web", open_inbound_ports: [3389] }],
      rbac_owner_count: 5,
      key_vaults: [{ name: "kv-prod", soft_delete_enabled: true, purge_protection_enabled: false }],
      activity_log_exported: false,
    });
    expect(azA.status).toBe(201);
    expect(azA.json.failed_checks).toBe(5);

    // Cross-tenant denied
    const cross = await other.req("GET", `/api/v1/organisations/${orgId}/cloud/overview`);
    expect(cross.status).toBe(404);
  });
});
