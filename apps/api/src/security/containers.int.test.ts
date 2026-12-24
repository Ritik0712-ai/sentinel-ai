import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { makeApp, signUpVerified, enrolTotp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "cnt-" + Math.random().toString(36).slice(2, 10);

describe("Milestone 4.1 — Container Security (Config Risk, Trivy Ingestion, Env Stripping, RLS)", () => {
  let owner: Client, other: Client, orgId: string;

  beforeAll(async () => {
    owner = await signUpVerified(t.app, "cntA");
    await enrolTotp(owner);
    other = await signUpVerified(t.app, "cntB");
    orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Container Org", slug: slug() })).json.id;
  });

  it("flags privileged/docker.sock/root/Trivy risks, strips raw env values, and enforces RLS", async () => {
    const res = await owner.req("POST", `/api/v1/organisations/${orgId}/containers/scans`, {
      image_ref: "app:1.0",
      container_name: "api-ctr",
      trivy_available: true,
      authorization_attested: true,
      config: {
        privileged: true,
        user: "root",
        host_network: true,
        host_pid: false,
        mounts: ["/var/run/docker.sock"],
        exposed_ports: [5432, 8080],
        env_keys: ["API_SECRET_KEY=supersecretvalue123", "NODE_ENV=production"],
      },
      trivy_vulnerabilities: [
        { vulnerability_id: "CVE-2024-9999", pkg_name: "openssl", installed_version: "3.0.1", fixed_version: "3.0.14", severity: "high" },
      ],
      sbom_count: 42,
    });
    expect(res.status).toBe(201);
    expect(res.json.env_keys_stored).toEqual(["API_SECRET_KEY", "NODE_ENV"]);
    expect(JSON.stringify(res.json)).not.toContain("supersecretvalue123");
    expect(res.json.findings_count).toBeGreaterThanOrEqual(6);

    const ov = await owner.req("GET", `/api/v1/organisations/${orgId}/containers/overview`);
    expect(ov.status).toBe(200);
    expect(JSON.stringify(ov.json)).not.toContain("supersecretvalue123");
    expect(ov.json.summary.privileged_containers).toBe(1);
    expect(ov.json.summary.docker_sock_exposed).toBe(1);

    const cross = await other.req("GET", `/api/v1/organisations/${orgId}/containers/overview`);
    expect(cross.status).toBe(404);
  });
});
