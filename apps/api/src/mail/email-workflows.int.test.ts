import { randomBytes, randomUUID } from "node:crypto";
import { describe, it, expect } from "vitest";
import { loadEnv, runtimeDatabaseUrl } from "@sentinel/config";
import { createPool } from "@sentinel/database";
import { processNextJob } from "../../../worker/src/processor.js";
import { buildApp } from "../app.js";
import { authPool, createAuth } from "../auth/auth.js";
import { smtpMailer } from "../auth/mailer.js";
import {
  makeApp,
  signUpVerified,
  enrolTotp,
  totp,
  Client,
  ORIGIN,
  GOOD_PW,
  mailMessageTo,
  linkIn,
} from "../test-helpers.js";

describe("email delivery workflows (8 branded templates, resend, preferences, deduplication & fail-closed SMTP)", () => {
  it("delivers account verification, resend verification for existing unverified accounts, and password reset with HTML + text", async () => {
    const t = makeApp();
    try {
      const email = `resend-${randomBytes(4).toString("hex")}@example.test`;
      const c = new Client(t.app, email);

      // 1. Account verification on sign-up (remains unverified until clicked)
      const su = await c.req("POST", "/api/auth/sign-up/email", {
        name: "Existing Unverified User",
        email,
        password: GOOD_PW,
        callbackURL: "/signin?verified=1",
      });
      expect(su.status).toBe(200);
      const m1 = await mailMessageTo(email, "Verify your Sentinel AI email");
      expect(m1.HTML).toContain("Verify Email Address");
      expect(m1.Text).toContain("Verify link:");

      // Cannot sign in before verifying
      expect((await c.req("POST", "/api/auth/sign-in/email", { email, password: GOOD_PW })).status).toBe(403);

      // 2. Resend verification email for existing unverified account
      const rs = await c.req("POST", "/api/auth/send-verification-email", {
        email,
        callbackURL: "/signin?verified=1",
      });
      expect(rs.status).toBe(200);

      // Enumeration protection: non-existent address also returns uniform 200
      const fake = await c.req("POST", "/api/auth/send-verification-email", {
        email: `missing-${randomBytes(4).toString("hex")}@example.test`,
        callbackURL: "/signin?verified=1",
      });
      expect(fake.status).toBe(200);

      const m2 = await mailMessageTo(email, "Verify your Sentinel AI email");
      const verifyUrl = new URL(linkIn(m2.Text));
      const vr = await c.req("GET", verifyUrl.pathname + verifyUrl.search);
      expect([200, 302]).toContain(vr.status);

      // Sign-in succeeds after verification
      expect((await c.req("POST", "/api/auth/sign-in/email", { email, password: GOOD_PW })).status).toBe(200);

      // 3. Password reset email with HTML + text
      const rp = await c.req("POST", "/api/auth/request-password-reset", {
        email,
        redirectTo: `${ORIGIN}/reset`,
      });
      expect(rp.status).toBe(200);
      const m3 = await mailMessageTo(email, "Reset your Sentinel AI password");
      expect(m3.HTML).toContain("Choose New Password");
      expect(m3.Text).toContain("Reset link (expires in 30 minutes):");
    } finally {
      await t.close();
    }
  });

  it("delivers workspace invitations, critical incident alerts, response approval requests, security notices & integration health alerts", async () => {
    const t = makeApp();
    try {
      const owner = await signUpVerified(t.app, "MailOwner");
      const ownerMfa = await enrolTotp(owner);
      const analyst = await signUpVerified(t.app, "MailAnalyst");

      const slug = `mail-sec-${randomBytes(3).toString("hex")}`;
      const orgRes = await owner.req("POST", "/api/v1/organisations", { name: "Acme Defense", slug });
      expect(orgRes.status).toBe(201);
      const orgId = orgRes.json.id as string;

      // 4. Workspace invitation (branded HTML + text with workspace name and role)
      const invRes = await owner.req("POST", `/api/v1/organisations/${orgId}/invitations`, {
        email: analyst.email,
        role: "analyst",
      });
      expect(invRes.status).toBe(201);
      const invMail = await mailMessageTo(analyst.email, "Acme Defense");
      expect(invMail.HTML).toContain("Review &amp; Accept Invitation");
      expect(invMail.HTML).toContain("analyst");
      const invToken = linkIn(invMail.Text).split("/").pop()!;
      expect((await analyst.req("POST", "/api/v1/invitations/accept", { token: invToken })).status).toBe(200);

      // Create application, environment, integration, and ingest key
      const appRes = await owner.req("POST", `/api/v1/organisations/${orgId}/applications`, {
        name: "Payments API",
        criticality: "critical",
      });
      const appId = appRes.json.id as string;
      const membersForGrant = (await owner.req("GET", `/api/v1/organisations/${orgId}/members`)).json.members as Array<{ id: string; email: string }>;
      const memberForGrant = membersForGrant.find((m) => m.email === analyst.email)!;
      expect((await owner.req("PUT", `/api/v1/organisations/${orgId}/applications/${appId}/grants`, { membershipId: memberForGrant.id, grant: true })).status).toBe(200);
      const envRes = await owner.req("POST", `/api/v1/organisations/${orgId}/applications/${appId}/environments`, {
        name: "prod",
        type: "production",
      });
      const envId = envRes.json.id as string;
      const intRes = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations`, {
        application_id: appId,
        environment_id: envId,
        name: "payments-sdk",
        source_type: "typescript_sdk",
      });
      const intId = intRes.json.id as string;

      await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(ownerMfa.secret) });
      const credRes = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations/${intId}/credentials`, {});
      const ingestToken = credRes.json.token as string;

      // Elevate RULE-10 (bulk_export) to critical severity so deterministic detection creates a CRITICAL incident
      const rcRes = await owner.req("PATCH", `/api/v1/organisations/${orgId}/rule-configurations`, {
        environment_id: envId,
        rule_id: "RULE-10",
        enabled: true,
        severity: "critical",
        threshold: 1,
        window_minutes: 15,
      });
      expect(rcRes.status).toBe(200);

      // 6. Critical incident alert (ingested -> worker correlates critical incident -> flushQueued delivers HTML + text)
      const ing = await owner.req(
        "POST",
        "/api/v1/ingest/events",
        {
          events: [
            {
              schema_version: "1.0",
              event_id: randomUUID(),
              occurred_at: new Date().toISOString(),
              type: "resource.bulk_export",
              outcome: "success",
              actor: { id: "suspect.user", type: "user" },
              resource: { type: "dataset", id: "customer-ledger" },
              attributes: { rows: 50000 },
            },
          ],
        },
        { authorization: `Bearer ${ingestToken}` },
      );
      expect(ing.status).toBe(202);
      while (await processNextJob(t.pool)) {}
      const flushed1 = await t.mailer.flushQueued();
      expect(flushed1).toBeGreaterThanOrEqual(2); // owner + analyst

      const critOwnerMail = await mailMessageTo(owner.email, "[CRITICAL] Sentinel AI Incident:");
      expect(critOwnerMail.HTML).toContain("Investigate Incident");
      expect(critOwnerMail.HTML).toContain("RULE-10");
      const critAnalystMail = await mailMessageTo(analyst.email, "[CRITICAL] Sentinel AI Incident:");
      expect(critAnalystMail.Text).toContain("CRITICAL INCIDENT DETECTED");

      // Re-flushing produces 0 duplicate sends
      expect(await t.mailer.flushQueued()).toBe(0);

      // 7. Response approval request (analyst proposes -> owner notified; analyst excluded by separation of duties)
      await owner.req("POST", `/api/v1/organisations/${orgId}/policies`, {
        name: "Contain Sessions",
        allowed_actions: ["session.revoke"],
      });
      const incs = await analyst.req("GET", `/api/v1/organisations/${orgId}/incidents`);
      const incId = incs.json.incidents[0].id as string;

      const propRes = await analyst.req("POST", `/api/v1/organisations/${orgId}/responses`, {
        incident_id: incId,
        action: "session.revoke",
        target_type: "demo_session",
        target_id: "demo-sess-mail-1",
      });
      expect(propRes.status).toBe(201);
      const approvalMail = await mailMessageTo(owner.email, "Response Approval Needed");
      expect(approvalMail.HTML).toContain("Review &amp; Approve Proposal");
      expect(approvalMail.Text).toContain("demo-sess-mail-1");

      // 5. Security notification (owner activates automation freeze -> branded security notice delivered)
      await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(ownerMfa.secret) });
      const frz = await owner.req("POST", `/api/v1/organisations/${orgId}/automation/freeze`, {
        reason: "Change window security freeze",
      });
      expect(frz.status).toBe(201);
      const secMail = await mailMessageTo(owner.email, "Workspace Automation Freeze Activated");
      expect(secMail.HTML).toContain("Change window security freeze");

      // 8. Integration health alert (stale receipt detected by health-check -> branded STALE alert delivered)
      const ownerDb = createPool(process.env.DATABASE_URL!);
      try {
        await ownerDb.query(
          "update core.integration_health set last_receipt_at = now() - interval '2 hours', last_heartbeat_at = null where organisation_id=$1 and integration_id=$2",
          [orgId, intId],
        );
      } finally {
        await ownerDb.end();
      }
      const hc = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations/${intId}/health-check`, {
        stale_after_minutes: 30,
      });
      expect(hc.status).toBe(200);
      expect(hc.json.state).toBe("stale");
      const hlthMail = await mailMessageTo(owner.email, "[Integration Alert] payments-sdk is STALE");
      expect(hlthMail.HTML).toContain("Inspect Integration Health");
    } finally {
      await t.close();
    }
  });

  it("fails closed without falling back to Mailpit or leaking enumeration when MAIL_PROVIDER=smtp lacks credentials", async () => {
    const env = loadEnv({
      PUBLIC_BASE_URL: ORIGIN,
      DATABASE_URL: process.env.DATABASE_URL,
      APP_DATABASE_URL: process.env.APP_DATABASE_URL ?? process.env.DATABASE_URL,
      AUTH_SECRET: "x".repeat(32),
      MAIL_PROVIDER: "smtp",
    });
    const url = runtimeDatabaseUrl(env);
    const pool = createPool(url);
    const aPool = authPool(url);
    const mailer = smtpMailer(env, { pool });
    const auth = createAuth(env, aPool, mailer);
    const app = buildApp({ dbPing: async () => true, identity: { pool, auth, mailer, baseUrl: ORIGIN } });
    try {
      const c = new Client(app, "real.person@gmail.com");
      const r1 = await c.req("POST", "/api/auth/send-verification-email", {
        email: "real.person@gmail.com",
        callbackURL: "/signin?verified=1",
      });
      const r2 = await c.req("POST", "/api/auth/send-verification-email", {
        email: "nonexistent.person@gmail.com",
        callbackURL: "/signin?verified=1",
      });
      expect(r1.status).toBe(503);
      expect(r2.status).toBe(503);
      expect(r1.json?.message).toBe(r2.json?.message);
    } finally {
      await app.close();
      await pool.end();
      await aPool.end();
    }
  });
});
