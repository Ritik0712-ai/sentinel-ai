import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { makeApp, signUpVerified, enrolTotp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "flt-" + Math.random().toString(36).slice(2, 10);

describe("Milestone 4.3 — Fleet Management & Unified 6-Domain Security Overview", () => {
  let owner: Client, other: Client, orgId: string, devId: string;

  beforeAll(async () => {
    owner = await signUpVerified(t.app, "fltA");
    await enrolTotp(owner);
    other = await signUpVerified(t.app, "fltB");
    orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Fleet Org", slug: slug() })).json.id;
    const d = await owner.req("POST", `/api/v1/organisations/${orgId}/endpoint/devices`, {
      hostname: "fleet-mac.local", display_name: "Fleet MacBook", os_family: "macos", ownership_attested: true,
    });
    expect(d.status).toBe(201);
    devId = d.json.id;
  });

  it("manages device groups, policies, memberships, scoped grants, and returns unified 6-domain overview with RLS", async () => {
    const grp = await owner.req("POST", `/api/v1/organisations/${orgId}/fleet/groups`, {
      name: "Core Engineers", monitoring_interval_sec: 120, offline_threshold_minutes: 20, notify_min_severity: "high",
    });
    expect(grp.status).toBe(201);

    const assign = await owner.req("POST", `/api/v1/organisations/${orgId}/fleet/groups/${grp.json.id}/devices`, { device_id: devId });
    expect(assign.status).toBe(201);

    const grant = await owner.req("POST", `/api/v1/organisations/${orgId}/fleet/access-grants`, {
      device_id: devId, user_id: "analyst-1", permission: "read",
    });
    expect(grant.status).toBe(201);

    const fleet = await owner.req("GET", `/api/v1/organisations/${orgId}/fleet/overview?os_family=macos&group_id=${grp.json.id}`);
    expect(fleet.status).toBe(200);
    expect(fleet.json.remote_exec_disabled).toBe(true);
    expect(fleet.json.summary.total_devices).toBe(1);
    expect(fleet.json.groups[0].device_count).toBe(1);
    expect(fleet.json.access_grants.length).toBe(1);

    const unified = await owner.req("GET", `/api/v1/organisations/${orgId}/unified-overview`);
    expect(unified.status).toBe(200);
    expect(unified.json.domains.endpoints.devices).toBe(1);
    for (const k of ["endpoints", "applications", "websites", "repositories", "containers", "cloud", "defensive_telemetry"]) {
      expect(unified.json.domains[k]).toBeTruthy();
    }

    // Cross-tenant denied
    expect((await other.req("GET", `/api/v1/organisations/${orgId}/fleet/overview`)).status).toBe(404);
    expect((await other.req("GET", `/api/v1/organisations/${orgId}/unified-overview`)).status).toBe(404);
  });
});
