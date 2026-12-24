import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { makeApp, signUpVerified, enrolTotp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "doc-" + Math.random().toString(36).slice(2, 10);

describe("Milestone 3.3 — Sentinel Security Doctor (Deterministic Scored Checks, Guided Remediation, Recurrence, RLS)", () => {
  let ownerA: Client, userB: Client, orgA: string, deviceId: string, deviceKey: string;

  beforeAll(async () => {
    ownerA = await signUpVerified(t.app, "docA");
    await enrolTotp(ownerA);
    userB = await signUpVerified(t.app, "docB");
    orgA = (await ownerA.req("POST", "/api/v1/organisations", { name: "Doctor Org A", slug: slug() })).json.id;

    const dev = await ownerA.req("POST", `/api/v1/organisations/${orgA}/endpoint/devices`, {
      hostname: "doc-mac.local",
      display_name: "Doctor MacBook M2",
      os_family: "macos",
      os_version: "27.0.1",
      architecture: "arm64",
      ownership_attested: true,
    });
    expect(dev.status).toBe(201);
    deviceId = dev.json.id;

    const cred = await ownerA.req("POST", `/api/v1/organisations/${orgA}/endpoint/devices/${deviceId}/credentials`, {
      expires_in_days: 30,
    });
    expect(cred.status).toBe(201);
    deviceKey = cred.json.raw_key;
  });

  it("scores verified checks honestly, distinguishes inaccessible/unknown, requires justification for dismissal, tracks recurrence, and enforces RLS", async () => {
    // 1. Ingest real-shape snapshot with firewall inaccessible and FileVault enabled
    const now = new Date().toISOString();
    const ing = await t.app.inject({
      method: "POST",
      url: "/api/v1/endpoint/ingest",
      headers: { authorization: `Bearer ${deviceKey}` },
      payload: {
        device_id: deviceId,
        events: [
          {
            external_event_id: "doc-hb-1",
            occurred_at: now,
            event_type: "device.heartbeat",
            severity: "info",
            summary: "Heartbeat",
            payload: { os_version: "27.0.1", blind_spots: ["Could not read macOS firewall globalstate without elevation."] },
          },
          {
            external_event_id: "doc-ports-1",
            occurred_at: now,
            event_type: "network.ports_snapshot",
            severity: "medium",
            summary: "Observed unapproved wildcard listener",
            payload: {
              ports: [{ protocol: "tcp", port: 9876, bind_ip: "0.0.0.0", bind_scope: "all_interfaces", process_name: "python3" }],
            },
          },
          {
            external_event_id: "doc-cfg-1",
            occurred_at: now,
            event_type: "config.security_snapshot",
            severity: "info",
            summary: "OS security snapshot",
            payload: {
              checks: [
                { name: "macOS Firewall", status: "inaccessible" },
                { name: "FileVault Disk Encryption", status: "enabled" },
              ],
            },
          },
          {
            external_event_id: "doc-proc-1",
            occurred_at: now,
            event_type: "process.snapshot",
            severity: "info",
            summary: "Process snapshot",
            payload: { processes: [{ name: "node", pid: 1234 }] },
          },
        ],
      },
    });
    expect(ing.statusCode).toBe(202);

    // 2. Run first Security Doctor check
    const run1 = await ownerA.req("POST", `/api/v1/organisations/${orgA}/doctor/run`, { device_id: deviceId });
    expect(run1.status).toBe(201);
    expect(run1.json.counts.fail).toBeGreaterThanOrEqual(1);
    expect(run1.json.counts.pass).toBeGreaterThanOrEqual(2);
    expect(run1.json.counts.inaccessible).toBeGreaterThanOrEqual(1);
    expect(run1.json.coverage_pct).toBeGreaterThan(0);
    expect(run1.json.coverage_pct).toBeLessThan(75);
    expect(run1.json.assessment_status).toBe("partial");
    expect(run1.json.grade).toBeNull();
    expect(String(run1.json.coverage_warning)).toContain("Partial assessment");

    const portCheck = run1.json.checks.find((c: { check_code: string }) => c.check_code === "DOC-PORTS-01");
    expect(portCheck).toBeTruthy();
    expect(portCheck.status).toBe("fail");

    const fwCheck = run1.json.checks.find((c: { check_code: string }) => c.check_code === "DOC-FIREWALL-01");
    expect(fwCheck.status).toBe("inaccessible");

    const encCheck = run1.json.checks.find((c: { check_code: string }) => c.check_code === "DOC-ENCRYPT-01");
    expect(encCheck.status).toBe("pass");

    // 3. Dismissal without justification is rejected
    const badDismiss = await ownerA.req("PATCH", `/api/v1/organisations/${orgA}/doctor/checks/${portCheck.id}`, {
      resolution_state: "dismissed",
      dismissal_reason: "no",
    });
    expect(badDismiss.status).toBe(400);

    const goodDismiss = await ownerA.req("PATCH", `/api/v1/organisations/${orgA}/doctor/checks/${portCheck.id}`, {
      resolution_state: "dismissed",
      dismissal_reason: "Temporary authorized dev test listener during audit",
    });
    expect(goodDismiss.status).toBe(200);
    expect(goodDismiss.json.resolution_state).toBe("dismissed");

    // 4. Explain run produces deterministic advisory summary
    const exp = await ownerA.req("POST", `/api/v1/organisations/${orgA}/doctor/runs/${run1.json.run_id}/explain`, {});
    expect(exp.status).toBe(200);
    expect(exp.json.advisory_only).toBe(true);
    expect(String(exp.json.explanation)).toContain("advisory only");

    // 5. Rescan preserves justified dismissal
    const run2 = await ownerA.req("POST", `/api/v1/organisations/${orgA}/doctor/run`, { device_id: deviceId });
    expect(run2.status).toBe(201);
    const portCheck2 = run2.json.checks.find((c: { check_code: string }) => c.check_code === "DOC-PORTS-01");
    expect(portCheck2.resolution_state).toBe("dismissed");

    // 6. Cross-tenant user is denied
    const cross = await userB.req("GET", `/api/v1/organisations/${orgA}/doctor/overview`);
    expect(cross.status).toBe(404);
  });
});
