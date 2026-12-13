import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { isPrivateOrReservedIp, assertSafePublicUrl, evaluateSecurityHeaders } from "./web-security.js";
import { makeApp, signUpVerified, enrolTotp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "web-" + Math.random().toString(36).slice(2, 10);

describe("R2.4 Web Security Auditing & Asset Inventory", () => {
  it("blocks private, loopback, link-local, metadata, and non-http SSRF targets", async () => {
    expect(isPrivateOrReservedIp("127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("10.0.0.5")).toBe(true);
    expect(isPrivateOrReservedIp("172.16.5.1")).toBe(true);
    expect(isPrivateOrReservedIp("192.168.1.1")).toBe(true);
    expect(isPrivateOrReservedIp("169.254.169.254")).toBe(true);
    expect(isPrivateOrReservedIp("::1")).toBe(true);
    expect(isPrivateOrReservedIp("::ffff:127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("93.184.216.34")).toBe(false);

    for (const bad of [
      "http://127.0.0.1:4000",
      "http://169.254.169.254/latest/meta-data/",
      "http://localhost:3000",
      "http://internal.local",
      "file:///etc/passwd",
    ]) {
      await expect(assertSafePublicUrl(bad)).rejects.toThrow();
    }
  });

  it("evaluates missing security headers, insecure CORS, and weak cookies", () => {
    const h = new Headers({
      "access-control-allow-origin": "*",
      "access-control-allow-credentials": "true",
      "set-cookie": "sid=abc123; Path=/",
      "x-powered-by": "Express",
    });
    const findings = evaluateSecurityHeaders(h, "https://example.com", { valid: true, daysRemaining: 10 });
    const codes = findings.map((f) => f.check_code);
    expect(codes).toContain("TLS_EXPIRING_SOON");
    expect(codes).toContain("HSTS_MISSING");
    expect(codes).toContain("CSP_MISSING");
    expect(codes).toContain("CLICKJACKING_UNPROTECTED");
    expect(codes).toContain("CORS_WILDCARD_CREDENTIALS");
    expect(codes).toContain("COOKIE_FLAGS_WEAK");
    expect(codes).toContain("SERVER_BANNER_EXPOSED");
  });

  let ownerA: Client, userB: Client, orgA: string, appA: string;

  beforeAll(async () => {
    ownerA = await signUpVerified(t.app, "webA");
    await enrolTotp(ownerA);
    userB = await signUpVerified(t.app, "webB");
    orgA = (await ownerA.req("POST", "/api/v1/organisations", { name: "Web Org A", slug: slug() })).json.id;
    appA = (await ownerA.req("POST", `/api/v1/organisations/${orgA}/applications`, { name: "StoreIt Web", criticality: "high" })).json.id;
  });

  it("enforces SSRF protection on registration, blocks unverified audits, serves asset inventory, and enforces tenant isolation", async () => {
    // SSRF blocked at registration
    const ssrf = await ownerA.req("POST", `/api/v1/organisations/${orgA}/web-assets`, {
      application_id: appA, base_url: "http://169.254.169.254", verification_method: "http_well_known",
    });
    expect(ssrf.status).toBe(400);

    // Register public IP-based or example.com asset
    const reg = await ownerA.req("POST", `/api/v1/organisations/${orgA}/web-assets`, {
      application_id: appA, base_url: "https://example.com", verification_method: "http_well_known",
    });
    expect(reg.status).toBe(201);
    const assetId = reg.json.id;
    expect(reg.json.verification_token).toMatch(/^sentinel-verify=/);

    // Audit denied before ownership verification
    const unverified = await ownerA.req("POST", `/api/v1/organisations/${orgA}/web-assets/${assetId}/audit`, {});
    expect(unverified.status).toBe(403);

    // Asset inventory includes the app & domain
    const inv = await ownerA.req("GET", `/api/v1/organisations/${orgA}/assets`);
    expect(inv.status).toBe(200);
    expect(inv.json.summary.total_applications).toBe(1);
    expect(inv.json.summary.with_web_assets).toBe(1);

    // Cross-tenant isolation
    const cross = await userB.req("GET", `/api/v1/organisations/${orgA}/web-assets`);
    expect(cross.status).toBe(404);
  });
});
