import { describe, it, expect } from "vitest";
import { makeApp, signUpVerified, totp, Client, GOOD_PW } from "../test-helpers.js";

describe("MFA lifecycle (status, pending cancel, step-up guarded regenerate/disable/reconfigure & sign-in)", () => {
  it("tracks status accurately, blocks password-only MFA downgrade, supports TOTP & backup-code step-up, reconfigures, and signs in", async () => {
    const t = makeApp();
    try {
      const u = await signUpVerified(t.app, "MfaFlow");

      // 1. Initial status: disabled, not pending
      const s0 = await u.req("GET", "/api/v1/account/mfa/status");
      expect(s0.status).toBe(200);
      expect(s0.json.enabled).toBe(false);
      expect(s0.json.pending_enrolment).toBe(false);
      expect(s0.json.remaining_recovery_codes).toBeNull();
      expect(typeof s0.json.server_unix_ms).toBe("number");

      // 2. Start enrolment -> pending_enrolment becomes true; cancel pending clears it
      const enPending = await u.req("POST", "/api/auth/two-factor/enable", { password: GOOD_PW });
      expect(enPending.status).toBe(200);
      expect(String(enPending.headers["cache-control"] ?? "")).toContain("no-store");

      const s1 = await u.req("GET", "/api/v1/account/mfa/status");
      expect(s1.json.enabled).toBe(false);
      expect(s1.json.pending_enrolment).toBe(true);

      expect((await u.req("DELETE", "/api/v1/account/mfa/pending")).status).toBe(200);
      expect((await u.req("GET", "/api/v1/account/mfa/status")).json.pending_enrolment).toBe(false);

      // 3. Complete enrolment with real TOTP verification
      const en1 = await u.req("POST", "/api/auth/two-factor/enable", { password: GOOD_PW });
      expect(en1.status).toBe(200);
      const secret1 = new URL(en1.json.totpURI).searchParams.get("secret")!;
      const codes1 = en1.json.backupCodes as string[];
      expect(codes1.length).toBeGreaterThanOrEqual(8);

      // Invalid code fails cleanly with 401
      const badVerify = await u.req("POST", "/api/auth/two-factor/verify-totp", { code: "000000" });
      expect(badVerify.status).toBe(401);

      const okVerify = await u.req("POST", "/api/auth/two-factor/verify-totp", { code: totp(secret1) });
      expect(okVerify.status).toBe(200);

      // Status reflects enabled=true and remaining_recovery_codes count without leaking secret or codes
      const s2 = await u.req("GET", "/api/v1/account/mfa/status");
      expect(s2.status).toBe(200);
      expect(s2.json.enabled).toBe(true);
      expect(s2.json.pending_enrolment).toBe(false);
      expect(s2.json.remaining_recovery_codes).toBe(codes1.length);
      expect(JSON.stringify(s2.json)).not.toContain(secret1);
      expect(JSON.stringify(s2.json)).not.toContain(codes1[0]);

      // Pending cancel refuses when MFA is already active
      expect((await u.req("DELETE", "/api/v1/account/mfa/pending")).status).toBe(409);

      // 4. Password-only disable or recovery-code regeneration WITHOUT 2nd-factor step-up MUST fail closed (403)
      expect((await u.req("POST", "/api/auth/two-factor/disable", { password: GOOD_PW })).status).toBe(403);
      expect((await u.req("POST", "/api/auth/two-factor/generate-backup-codes", { password: GOOD_PW })).status).toBe(403);

      // 5. Regenerate recovery codes after TOTP step-up -> invalidates old recovery codes
      expect((await u.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret1) })).status).toBe(200);
      const regen = await u.req("POST", "/api/auth/two-factor/generate-backup-codes", { password: GOOD_PW });
      expect(regen.status).toBe(200);
      const codes2 = regen.json.backupCodes as string[];
      expect(codes2).toHaveLength(codes1.length);
      expect(codes2[0]).not.toBe(codes1[0]);

      // Old recovery code is rejected
      expect((await u.req("POST", "/api/v1/account/step-up", { method: "backup_code", code: codes1[0]! })).status).toBe(403);

      // 6. New recovery code succeeds as step-up (single-use: decrements remaining count by 1) and permits reconfigure (disable + enable)
      const buStep = await u.req("POST", "/api/v1/account/step-up", { method: "backup_code", code: codes2[0]! });
      expect(buStep.status).toBe(200);
      const sAfterBackup = await u.req("GET", "/api/v1/account/mfa/status");
      expect(sAfterBackup.json.remaining_recovery_codes).toBe(codes2.length - 1);

      const dis = await u.req("POST", "/api/auth/two-factor/disable", { password: GOOD_PW });
      expect(dis.status).toBe(200);
      expect((await u.req("GET", "/api/v1/account/mfa/status")).json.enabled).toBe(false);

      // Re-enrol with a brand-new TOTP secret (reconfigure)
      const en2 = await u.req("POST", "/api/auth/two-factor/enable", { password: GOOD_PW });
      expect(en2.status).toBe(200);
      const secret2 = new URL(en2.json.totpURI).searchParams.get("secret")!;
      expect(secret2).not.toBe(secret1);
      expect((await u.req("POST", "/api/auth/two-factor/verify-totp", { code: totp(secret2) })).status).toBe(200);

      // 7. Subsequent sign-in from a fresh client challenges with twoFactorRedirect and verifies with the new secret
      const fresh = new Client(t.app, u.email);
      const si = await fresh.req("POST", "/api/auth/sign-in/email", { email: u.email, password: GOOD_PW });
      expect(si.status).toBe(200);
      expect(si.json.twoFactorRedirect).toBe(true);
      // Old secret fails if codes differ; new secret succeeds
      const vLogin = await fresh.req("POST", "/api/auth/two-factor/verify-totp", { code: totp(secret2) });
      expect(vLogin.status).toBe(200);
      expect((await fresh.req("GET", "/api/v1/account/mfa/status")).json.enabled).toBe(true);
    } finally {
      await t.close();
    }
  });
});
