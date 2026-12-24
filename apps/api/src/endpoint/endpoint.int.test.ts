import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { makeApp, signUpVerified, enrolTotp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "ep-" + Math.random().toString(36).slice(2, 10);

describe("Sentinel AI 3.0 Endpoint Security (Enrollment, Device Credentials, Deterministic Detection, FIM, Safe Responses, RLS)", () => {
  let ownerA: Client, userB: Client, orgA: string;

  beforeAll(async () => {
    ownerA = await signUpVerified(t.app, "epA");
    await enrolTotp(ownerA);
    userB = await signUpVerified(t.app, "epB");
    orgA = (await ownerA.req("POST", "/api/v1/organisations", { name: "Endpoint Org A", slug: slug() })).json.id;
  });

  it("enforces ownership attestation, device-scoped credentials, deterministic offline detection, port baselines, safe response guardrails, and tenant isolation", async () => {
    // 1. Enrollment without ownership attestation is rejected
    const deniedEnroll = await ownerA.req("POST", `/api/v1/organisations/${orgA}/endpoint/devices`, {
      hostname: "unauthorized-host.local",
      display_name: "Unauthorized",
      os_family: "macos",
      ownership_attested: false,
    });
    expect(deniedEnroll.status).toBe(400);

    // 2. Enroll authorized device & mint scoped snt_dev_* credential
    const devRes = await ownerA.req("POST", `/api/v1/organisations/${orgA}/endpoint/devices`, {
      hostname: "m2-air-test.local",
      display_name: "MacBook Air M2 Test",
      os_family: "macos",
      os_version: "27.0.1",
      architecture: "arm64",
      ownership_attested: true,
    });
    expect(devRes.status).toBe(201);
    const deviceId = devRes.json.id as string;

    const credRes = await ownerA.req("POST", `/api/v1/organisations/${orgA}/endpoint/devices/${deviceId}/credentials`, {
      expires_in_days: 30,
    });
    expect(credRes.status).toBe(201);
    const rawKey = credRes.json.raw_key as string;
    expect(rawKey.startsWith("snt_dev_")).toBe(true);

    // 3. Reject cross-device spoofing with device_id mismatch
    const spoofRes = await t.app.inject({
      method: "POST",
      url: "/api/v1/endpoint/ingest",
      headers: { authorization: `Bearer ${rawKey}`, "content-type": "application/json" },
      payload: {
        device_id: "00000000-0000-4000-8000-000000000099",
        events: [{
          external_event_id: "spoof-1",
          schema_version: "1.0",
          occurred_at: new Date().toISOString(),
          event_type: "device.heartbeat",
          severity: "info",
          summary: "Spoof attempt",
          payload: {},
        }],
      },
    });
    expect(spoofRes.statusCode, spoofRes.body).toBe(403);

    // 4. Ingest heartbeat, unapproved port, FIM modification, and disabled firewall (works 100% offline without Ollama)
    const nowIso = new Date().toISOString();
    const ingestRes = await t.app.inject({
      method: "POST",
      url: "/api/v1/endpoint/ingest",
      headers: { authorization: `Bearer ${rawKey}`, "content-type": "application/json" },
      payload: {
        device_id: deviceId,
        agent_version: "3.0.0",
        events: [
          {
            external_event_id: "hb-0001",
            schema_version: "1.0",
            occurred_at: nowIso,
            event_type: "device.heartbeat",
            severity: "info",
            summary: "Heartbeat OK",
            payload: { os_version: "27.0.1", blind_spots: ["Periodic polling only"] },
          },
          {
            external_event_id: "ports-0001",
            schema_version: "1.0",
            occurred_at: nowIso,
            event_type: "network.ports_snapshot",
            severity: "info",
            summary: "1 listening port",
            payload: {
              ports: [{ protocol: "tcp", port: 54399, bind_address: "127.0.0.1", bind_scope: "loopback", process_name: "python3", pid: 1234 }],
            },
          },
          {
            external_event_id: "fim-0001",
            schema_version: "1.0",
            occurred_at: nowIso,
            event_type: "fim.modified",
            severity: "high",
            summary: "Authorized test config modified",
            payload: { file_path: "/tmp/sentinel-lab/config.yaml", previous_sha256: "aaa", current_sha256: "bbb" },
          },
          {
            external_event_id: "cfg-0001",
            schema_version: "1.0",
            occurred_at: nowIso,
            event_type: "config.security_snapshot",
            severity: "medium",
            summary: "OS security config snapshot",
            payload: { firewall_enabled: false, disk_encryption_enabled: true, gatekeeper_enabled: true },
          },
        ],
      },
    });
    expect(ingestRes.statusCode).toBe(202);
    const ingestJson = ingestRes.json();
    expect(ingestJson.accepted).toBe(4);
    expect(ingestJson.findings_triggered).toBeGreaterThanOrEqual(3);
    expect(Array.isArray(ingestJson.triggered_alerts)).toBe(true);
    expect((ingestJson.triggered_alerts as Array<{ category: string }>).some((a) => a.category === "port")).toBe(true);
    expect((ingestJson.triggered_alerts as Array<{ category: string }>).some((a) => a.category === "fim")).toBe(true);

    // 4b. Rotate device credential -> old key denied (401), new key accepted (202)
    const rotRes = await ownerA.req("POST", `/api/v1/organisations/${orgA}/endpoint/devices/${deviceId}/credentials/rotate`, {
      expires_in_days: 90,
    });
    expect(rotRes.status).toBe(201);
    const rotatedKey = rotRes.json.raw_key as string;
    expect(rotatedKey.startsWith("snt_dev_")).toBe(true);
    expect(rotRes.json.revoked_count).toBeGreaterThanOrEqual(1);

    const oldKeyAfterRot = await t.app.inject({
      method: "POST",
      url: "/api/v1/endpoint/ingest",
      headers: { authorization: `Bearer ${rawKey}`, "content-type": "application/json" },
      payload: {
        device_id: deviceId,
        events: [{
          external_event_id: "hb-old-key",
          schema_version: "1.0",
          occurred_at: nowIso,
          event_type: "device.heartbeat",
          severity: "info",
          summary: "Old key heartbeat",
          payload: {},
        }],
      },
    });
    expect(oldKeyAfterRot.statusCode).toBe(401);

    const newKeyAfterRot = await t.app.inject({
      method: "POST",
      url: "/api/v1/endpoint/ingest",
      headers: { authorization: `Bearer ${rotatedKey}`, "content-type": "application/json" },
      payload: {
        device_id: deviceId,
        agent_version: "3.2.0",
        events: [{
          external_event_id: "hb-rotated-key",
          schema_version: "1.0",
          occurred_at: nowIso,
          event_type: "device.heartbeat",
          severity: "info",
          summary: "Rotated key heartbeat",
          payload: {},
        }],
      },
    });
    expect(newKeyAfterRot.statusCode).toBe(202);

    // 5. Verify overview shows the 3 deterministic findings (port, fim, config)
    const ov = await ownerA.req("GET", `/api/v1/organisations/${orgA}/endpoint/overview`);
    expect(ov.status).toBe(200);
    const codes = (ov.json.findings as Array<{ check_code: string; status: string }>).map((f) => `${f.check_code}:${f.status}`);
    expect(codes).toContain("unapproved_port_tcp_54399:open");
    expect(codes).toContain("os_firewall_disabled:open");
    expect(codes.some((c) => c.startsWith("fim_modified_") && c.endsWith(":open"))).toBe(true);

    // 6. Approve port 54399 to baseline -> automatically resolves the port finding
    const baseRes = await ownerA.req("POST", `/api/v1/organisations/${orgA}/endpoint/devices/${deviceId}/port-baselines`, {
      protocol: "tcp",
      port: 54399,
      process_name: "python3",
      bind_scope: "loopback",
      notes: "Local test listener",
    });
    expect(baseRes.status).toBe(201);

    const ovAfter = await ownerA.req("GET", `/api/v1/organisations/${orgA}/endpoint/overview`);
    const portFinding = (ovAfter.json.findings as Array<{ check_code: string; status: string }>).find((f) => f.check_code === "unapproved_port_tcp_54399");
    expect(portFinding?.status).toBe("resolved");

    // 7. Safe response guardrails: refuse lab action targeting a non-lab target
    const unsafeProp = await ownerA.req("POST", `/api/v1/organisations/${orgA}/endpoint/responses`, {
      device_id: deviceId,
      action: "lab_stop_test_process",
      target_ref: "pid:1",
      execution_mode: "synthetic_lab",
    });
    expect(unsafeProp.status).toBe(403);

    // 8. Single-operator workspace stays in recommendation_only to preserve separation of duties
    const safeProp = await ownerA.req("POST", `/api/v1/organisations/${orgA}/endpoint/responses`, {
      device_id: deviceId,
      action: "lab_stop_test_process",
      target_ref: "lab:synthetic-proc-1",
      execution_mode: "synthetic_lab",
    });
    expect(safeProp.status).toBe(201);
    expect(safeProp.json.status).toBe("recommendation_only");
    expect(safeProp.json.dry_run_preview).toContain("SYNTHETIC LAB ONLY");

    // 9. Cross-tenant isolation: userB gets 404
    const crossTenant = await userB.req("GET", `/api/v1/organisations/${orgA}/endpoint/overview`);
    expect(crossTenant.status).toBe(404);

    // 10. Revoke device -> subsequent ingestion with the old credential is rejected with 401
    const revRes = await ownerA.req("POST", `/api/v1/organisations/${orgA}/endpoint/devices/${deviceId}/revoke`, {});
    expect(revRes.status).toBe(200);
    const postRevoke = await t.app.inject({
      method: "POST",
      url: "/api/v1/endpoint/ingest",
      headers: { authorization: `Bearer ${rawKey}`, "content-type": "application/json" },
      payload: {
        device_id: deviceId,
        events: [{
          external_event_id: "post-revoke-1",
          schema_version: "1.0",
          occurred_at: new Date().toISOString(),
          event_type: "device.heartbeat",
          severity: "info",
          summary: "Should be rejected",
          payload: {},
        }],
      },
    });
    expect(postRevoke.statusCode).toBe(401);
  });
});
