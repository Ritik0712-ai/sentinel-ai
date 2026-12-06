import { describe, it, expect } from "vitest";
import { CAPABILITIES, ROLES, can, assignableRoles, canModifyMember, type Capability } from "./permissions.js";

describe("capability matrix (table-driven from constants)", () => {
  for (const cap of Object.keys(CAPABILITIES) as Capability[]) {
    for (const role of ROLES) {
      it(`${role} x ${cap}`, () => {
        const allowed = (CAPABILITIES[cap] as readonly string[]).includes(role);
        const d = can({ userId: "u", orgId: "o", role, mfaEnabled: true }, cap);
        expect(d.ok).toBe(allowed);
      });
    }
  }
  it("MFA required for owner/admin/security_manager except organisation.read", () => {
    for (const role of ["owner", "admin", "security_manager"] as const) {
      expect(can({ userId: "u", orgId: "o", role, mfaEnabled: false }, "audit.read")).toMatchObject({ ok: false });
      expect(can({ userId: "u", orgId: "o", role, mfaEnabled: false }, "organisation.read")).toEqual({ ok: true });
    }
  });
  it("delegation never elevates to owner; admin cannot touch admin/owner", () => {
    expect(assignableRoles("owner")).not.toContain("owner");
    expect(assignableRoles("admin")).not.toContain("admin");
    expect(assignableRoles("analyst")).toEqual([]);
    expect(canModifyMember("admin", "owner")).toBe(false);
    expect(canModifyMember("admin", "admin")).toBe(false);
    expect(canModifyMember("admin", "viewer")).toBe(true);
  });
});
