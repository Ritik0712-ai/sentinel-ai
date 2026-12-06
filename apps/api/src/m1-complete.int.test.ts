import { describe, it, expect, afterAll } from "vitest";
import { makeApp, signUpVerified, enrolTotp, totp, Client, GOOD_PW, mailTo, linkIn } from "./test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "org-" + Math.random().toString(36).slice(2, 10);

describe("M1 remaining security controls", () => {
  it("step-up, owner transfer, and workspace settings with version check", async () => {
    const owner = await signUpVerified(t.app, "trOwner");
    const target = await signUpVerified(t.app, "trTarget");
    const { secret } = await enrolTotp(owner);
    const orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Transfer Org", slug: slug() })).json.id;

    // Invite & accept target as analyst
    await owner.req("POST", `/api/v1/organisations/${orgId}/invitations`, { email: target.email, role: "analyst" });
    const token = linkIn(await mailTo(target.email, "invited")).split("/").pop()!;
    await target.req("POST", "/api/v1/invitations/accept", { token });
    const members = (await owner.req("GET", `/api/v1/organisations/${orgId}/members`)).json.members;
    const targetMember = members.find((m: { email: string }) => m.email === target.email.toLowerCase());

    // Settings update + stale version 409
    const s1 = await owner.req("PATCH", `/api/v1/organisations/${orgId}/settings`, { name: "Renamed Org", version: 1 });
    expect(s1.status).toBe(200);
    expect(s1.json.version).toBe(2);
    expect((await owner.req("PATCH", `/api/v1/organisations/${orgId}/settings`, { name: "Stale", version: 1 })).status).toBe(409);

    // Transfer without step-up => 403 step_up_required
    const noSu = await owner.req("POST", `/api/v1/organisations/${orgId}/transfer-owner`, { memberId: targetMember.id, version: 2 });
    expect(noSu.status).toBe(403);
    expect(noSu.json.error.code).toBe("step_up_required");

    // Step-up with password when 2FA enabled => 403 totp_required
    expect((await owner.req("POST", "/api/v1/account/step-up", { method: "password", password: GOOD_PW })).status).toBe(403);
    // Step-up with valid TOTP
    const su = await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
    expect(su.status).toBe(200);

    // Transfer with stale version => 409
    expect((await owner.req("POST", `/api/v1/organisations/${orgId}/transfer-owner`, { memberId: targetMember.id, version: 1 })).status).toBe(409);
    // Valid transfer
    const tr = await owner.req("POST", `/api/v1/organisations/${orgId}/transfer-owner`, { memberId: targetMember.id, version: 2 });
    expect(tr.status).toBe(200);

    // Verify new roles: target is owner, old owner is admin
    const orgAfter = await owner.req("GET", `/api/v1/organisations/${orgId}`);
    expect(orgAfter.json.role).toBe("admin");
    const targetOrg = await target.req("GET", `/api/v1/organisations/${orgId}`);
    expect(targetOrg.json.role).toBe("owner");
  });

  it("session listing, single revocation, and revoke-others", async () => {
    const u1 = await signUpVerified(t.app, "sess");
    const u2 = new Client(t.app, u1.email);
    await u2.req("POST", "/api/auth/sign-in/email", { email: u1.email, password: GOOD_PW });
    const u3 = new Client(t.app, u1.email);
    await u3.req("POST", "/api/auth/sign-in/email", { email: u1.email, password: GOOD_PW });

    const list = await u1.req("GET", "/api/v1/account/sessions");
    expect(list.status).toBe(200);
    expect(list.json.sessions.length).toBe(3);
    expect(list.json.sessions.filter((s: { current: boolean }) => s.current)).toHaveLength(1);

    // Revoke one specific non-current session
    const other = list.json.sessions.find((s: { current: boolean }) => !s.current);
    expect((await u1.req("DELETE", `/api/v1/account/sessions/${other.id}`)).status).toBe(204);
    expect((await u1.req("GET", "/api/v1/account/sessions")).json.sessions.length).toBe(2);

    // Revoke all others
    const rev = await u1.req("POST", "/api/v1/account/sessions/revoke-others", {});
    expect(rev.status).toBe(200);
    expect(rev.json.revoked).toBe(1);
    expect((await u2.req("GET", "/api/v1/organisations")).status).toBe(401);
    expect((await u3.req("GET", "/api/v1/organisations")).status).toBe(401);
    expect((await u1.req("GET", "/api/v1/organisations")).status).toBe(200);
  });

  it("recovery-code sign-in works once and cannot be replayed", async () => {
    const u = await signUpVerified(t.app, "recov");
    const { backupCodes } = await enrolTotp(u);
    expect(backupCodes.length).toBeGreaterThan(0);

    const fresh = new Client(t.app, u.email);
    const si = await fresh.req("POST", "/api/auth/sign-in/email", { email: u.email, password: GOOD_PW });
    expect(si.status).toBe(200);
    expect(si.json.twoFactorRedirect).toBe(true);

    const code = backupCodes[0]!;
    const vc = await fresh.req("POST", "/api/auth/two-factor/verify-backup-code", { code });
    expect(vc.status).toBe(200);
    expect((await fresh.req("GET", "/api/v1/organisations")).status).toBe(200);

    // Replay same backup code on another login attempt fails
    const fresh2 = new Client(t.app, u.email);
    await fresh2.req("POST", "/api/auth/sign-in/email", { email: u.email, password: GOOD_PW });
    const replay = await fresh2.req("POST", "/api/auth/two-factor/verify-backup-code", { code });
    expect(replay.status).not.toBe(200);
  });

  it("per-application access grants scope developer access immediately", async () => {
    const owner = await signUpVerified(t.app, "appOwner");
    const dev = await signUpVerified(t.app, "appDev");
    await enrolTotp(owner);
    const orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Apps Org", slug: slug() })).json.id;
    await owner.req("POST", `/api/v1/organisations/${orgId}/invitations`, { email: dev.email, role: "developer" });
    const token = linkIn(await mailTo(dev.email, "invited")).split("/").pop()!;
    await dev.req("POST", "/api/v1/invitations/accept", { token });
    const devMember = (await owner.req("GET", `/api/v1/organisations/${orgId}/members`)).json.members.find((m: { email: string }) => m.email === dev.email.toLowerCase());

    const appRes = await owner.req("POST", `/api/v1/organisations/${orgId}/applications`, { name: "Billing API", criticality: "high" });
    expect(appRes.status).toBe(201);
    const appId = appRes.json.id;

    // Developer without grant sees no apps and gets 404 on app envs
    expect((await dev.req("GET", `/api/v1/organisations/${orgId}/applications`)).json.applications).toEqual([]);
    expect((await dev.req("GET", `/api/v1/organisations/${orgId}/applications/${appId}/environments`)).status).toBe(404);

    // Grant access
    expect((await owner.req("PUT", `/api/v1/organisations/${orgId}/applications/${appId}/grants`, { membershipId: devMember.id, grant: true })).status).toBe(200);
    expect((await dev.req("GET", `/api/v1/organisations/${orgId}/applications`)).json.applications).toHaveLength(1);
    expect((await dev.req("POST", `/api/v1/organisations/${orgId}/applications/${appId}/environments`, { name: "prod", type: "production" })).status).toBe(201);

    // Revoke grant => immediately 404
    expect((await owner.req("PUT", `/api/v1/organisations/${orgId}/applications/${appId}/grants`, { membershipId: devMember.id, grant: false })).status).toBe(200);
    expect((await dev.req("GET", `/api/v1/organisations/${orgId}/applications/${appId}/environments`)).status).toBe(404);
  });
});

describe("privileged session idle timeout", () => {
  const shortPol = makeApp({ privilegedIdleMs: 120, privilegedMaxMs: 60_000, stepUpMs: 60_000 });
  afterAll(() => shortPol.close());

  it("revokes privileged session after idle timeout", async () => {
    const owner = await signUpVerified(shortPol.app, "idleOwner");
    const orgId = (await owner.req("POST", "/api/v1/organisations", { name: "Idle Org", slug: slug() })).json.id;
    expect((await owner.req("GET", `/api/v1/organisations/${orgId}`)).status).toBe(200);
    await new Promise((r) => setTimeout(r, 180));
    const expired = await owner.req("GET", `/api/v1/organisations/${orgId}`);
    expect(expired.status).toBe(401);
    expect(expired.json.error.code).toBe("session_expired");
    // Session is now deleted server-side
    expect((await owner.req("GET", "/api/v1/organisations")).status).toBe(401);
  });
});
