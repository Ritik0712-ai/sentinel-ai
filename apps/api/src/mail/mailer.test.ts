import { describe, it, expect, vi } from "vitest";
import { loadEnv } from "@sentinel/config";
import {
  smtpMailer,
  MailDeliveryError,
  isNonRoutableAddress,
  classifyMailError,
  buildGmailRawMessage,
} from "../auth/mailer.js";
import { renderEmailTemplate } from "./templates.js";

const baseEnv = {
  DATABASE_URL: "postgres://u:p@localhost:5432/sentinel",
  AUTH_SECRET: "a".repeat(32),
  PUBLIC_BASE_URL: "http://localhost:3000",
};

describe("Sentinel AI mailer & branded templates", () => {
  it("renders all 8 workflows with branded HTML, escaped dynamic content, and plain-text alternatives", () => {
    const cases = [
      renderEmailTemplate({
        category: "account_verification",
        userName: 'Alice <script>alert("x")</script>',
        url: "http://localhost:3000/api/auth/verify-email?token=abc",
      }),
      renderEmailTemplate({
        category: "verification_resend",
        userName: "Alice",
        url: "http://localhost:3000/api/auth/verify-email?token=def",
      }),
      renderEmailTemplate({
        category: "password_reset",
        url: "http://localhost:3000/api/auth/reset-password/tok123",
      }),
      renderEmailTemplate({
        category: "workspace_invitation",
        orgName: "Acme Security",
        role: "analyst",
        inviterEmail: "owner@acme.com",
        expiresIso: "2026-12-15T00:00:00.000Z",
        url: "http://localhost:3000/invite/tok456",
      }),
      renderEmailTemplate({
        category: "security_notification",
        orgName: "Acme Security",
        eventTitle: "Automation Freeze Activated",
        summary: "Response execution was frozen by workspace owner.",
        url: "http://localhost:3000/app/org-1/responses",
      }),
      renderEmailTemplate({
        category: "critical_incident",
        orgName: "Acme Security",
        incidentId: "inc-1",
        incidentTitle: "Account Takeover + Bulk Export",
        severity: "critical",
        ruleId: "RULE-13",
        url: "http://localhost:3000/app/org-1/incidents/inc-1",
      }),
      renderEmailTemplate({
        category: "response_approval",
        orgName: "Acme Security",
        proposalId: "prop-1",
        incidentId: "inc-1",
        action: "session.revoke",
        targetType: "demo_session",
        targetId: "sess-99",
        expiresIso: "2026-12-08T12:00:00.000Z",
        url: "http://localhost:3000/app/org-1/responses",
      }),
      renderEmailTemplate({
        category: "integration_health",
        orgName: "Acme Security",
        integrationName: "payments-prod-sdk",
        healthState: "degraded",
        detail: "Event processing entered dead_letter state.",
        url: "http://localhost:3000/app/org-1",
      }),
    ];

    expect(cases).toHaveLength(8);
    for (const c of cases) {
      expect(c.subject.length).toBeGreaterThan(5);
      expect(c.html).toContain("Sentinel AI");
      expect(c.html).toContain("<!DOCTYPE html>");
      expect(c.html).not.toContain("<script>");
      expect(c.text).toMatch(/https?:\/\/localhost:3000\//);
    }
  });

  it("never falls back to Mailpit when MAIL_PROVIDER=smtp lacks credentials", async () => {
    const env = loadEnv({ ...baseEnv }); // default MAIL_PROVIDER=smtp, no SMTP_USER/PASS
    const mailer = smtpMailer(env);
    expect(mailer.provider).toBe("smtp");
    expect(mailer.isConfigured()).toBe(false);
    await expect(
      mailer.sendTemplate("person@gmail.com", {
        category: "account_verification",
        url: "http://localhost:3000/api/auth/verify-email?token=xyz",
      }),
    ).rejects.toMatchObject({ code: "smtp_not_configured" });
  });

  it("blocks synthetic/non-routable domains from real external SMTP while skipping background noise", async () => {
    expect(isNonRoutableAddress("owner@demo.sentinel.local")).toBe(true);
    expect(isNonRoutableAddress("user@example.test")).toBe(true);
    expect(isNonRoutableAddress("engineer@gmail.com")).toBe(false);

    const sendMail = vi.fn().mockResolvedValue({});
    const env = loadEnv({ ...baseEnv, SMTP_USER: "sender@gmail.com", SMTP_PASS: "abcd efgh ijkl mnop" });
    const mailer = smtpMailer(env, { transportOverride: { sendMail } });

    // Background alert to synthetic demo account is cleanly skipped without calling external Gmail SMTP
    const bg = await mailer.sendTemplate("owner@demo.sentinel.local", {
      category: "critical_incident",
      orgName: "Demo",
      incidentId: "1",
      incidentTitle: "Synthetic",
      severity: "critical",
      url: "http://localhost:3000/app",
    });
    expect(bg.skipped).toBe(true);
    expect(sendMail).not.toHaveBeenCalled();

    // Interactive verification to synthetic domain is rejected without hitting Gmail SMTP
    await expect(
      mailer.sendTemplate("test@example.test", {
        category: "account_verification",
        url: "http://localhost:3000/verify",
      }),
    ).rejects.toMatchObject({ code: "email_rejected" });
    expect(sendMail).not.toHaveBeenCalled();
  });

  it("enforces duplicate prevention, per-recipient hourly rate limits, bounded transient retries, and secret redaction", async () => {
    let calls = 0;
    const sendMail = vi.fn().mockImplementation(async () => {
      calls++;
      if (calls === 1) {
        const transient = Object.assign(new Error("socket timeout"), { code: "ETIMEDOUT" });
        throw transient;
      }
      return {};
    });

    const env = loadEnv({
      ...baseEnv,
      SMTP_USER: "sender@gmail.com",
      SMTP_PASS: "supersecretapppass",
      EMAIL_RECIPIENT_HOURLY_LIMIT: "2",
      EMAIL_DAILY_QUOTA: "5",
    });
    const mailer = smtpMailer(env, { transportOverride: { sendMail } });

    // 1st delivery succeeds on retry #2
    const r1 = await mailer.sendTemplate(
      "recipient@gmail.com",
      {
        category: "critical_incident",
        orgName: "Acme",
        incidentId: "inc-1",
        incidentTitle: "Suspicious Export",
        severity: "critical",
        url: "http://localhost:3000/app/1/incidents/inc-1",
      },
      { dedupeKey: "inc:inc-1:recipient@gmail.com" },
    );
    expect(r1.duplicate).toBeUndefined();
    expect(sendMail).toHaveBeenCalledTimes(2);

    // Duplicate dedupeKey is suppressed without calling SMTP
    const dup = await mailer.sendTemplate(
      "recipient@gmail.com",
      {
        category: "critical_incident",
        orgName: "Acme",
        incidentId: "inc-1",
        incidentTitle: "Suspicious Export",
        severity: "critical",
        url: "http://localhost:3000/app/1/incidents/inc-1",
      },
      { dedupeKey: "inc:inc-1:recipient@gmail.com" },
    );
    expect(dup.duplicate).toBe(true);
    expect(sendMail).toHaveBeenCalledTimes(2);

    // 2nd distinct delivery succeeds
    await mailer.sendTemplate("recipient@gmail.com", {
      category: "verification_resend",
      url: "http://localhost:3000/verify2",
    });
    expect(sendMail).toHaveBeenCalledTimes(3);

    // 3rd distinct delivery to same recipient within 1h hits EMAIL_RECIPIENT_HOURLY_LIMIT=2
    await expect(
      mailer.sendTemplate("recipient@gmail.com", {
        category: "verification_resend",
        url: "http://localhost:3000/verify3",
      }),
    ).rejects.toMatchObject({ code: "email_rate_limited" });

    // Error classification never exposes raw SMTP secret strings
    const classified = classifyMailError(
      Object.assign(new Error("535-5.7.8 Username and Password not accepted supersecretapppass"), {
        code: "EAUTH",
        responseCode: 535,
      }),
    );
    expect(classified).toBeInstanceOf(MailDeliveryError);
    expect(classified.code).toBe("smtp_auth_failed");
    expect(classified.safeMessage).not.toContain("supersecretapppass");
  });

  it("delivers hosted emails via Gmail REST API over HTTPS, caches OAuth tokens, and handles invalid_grant safely", async () => {
    const raw = buildGmailRawMessage({
      from: "Sentinel AI <sentinelai.notification@gmail.com>",
      to: "engineer@gmail.com",
      subject: "Verify your Sentinel AI email",
      text: "Verify link: https://sentinel-ai-beta.vercel.app/api/auth/verify-email?token=abc",
      html: "<p>Verify</p>",
    });
    const decodedMime = Buffer.from(raw, "base64url").toString("utf8");
    expect(decodedMime).toContain("multipart/alternative");
    expect(decodedMime).toContain("From: Sentinel AI <sentinelai.notification@gmail.com>");

    const mockFetch = vi
      .fn()
      // 1. OAuth token exchange
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ access_token: "ya29.access_tok_1", expires_in: 3600 }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      )
      // 2. Gmail API send #1
      .mockResolvedValueOnce(new Response(JSON.stringify({ id: "msg_1" }), { status: 200 }))
      // 3. Gmail API send #2 (reuses cached access_token without extra OAuth call!)
      .mockResolvedValueOnce(new Response(JSON.stringify({ id: "msg_2" }), { status: 200 }));

    const env = loadEnv({
      APP_ENV: "hosted_beta",
      DATABASE_URL: "postgres://neondb_owner:p@ep-1.aws.neon.tech/neondb?sslmode=require",
      APP_DATABASE_URL: "postgres://sentinel_app:p@ep-1-pooler.aws.neon.tech/neondb?sslmode=require",
      AUTH_SECRET: "z".repeat(32),
      PUBLIC_BASE_URL: "https://sentinel-ai-beta.vercel.app",
      GMAIL_OAUTH_CLIENT_ID: "cid.apps.googleusercontent.com",
      GMAIL_OAUTH_CLIENT_SECRET: "csecret",
      GMAIL_OAUTH_REFRESH_TOKEN: "1//refresh_tok",
      GMAIL_SENDER_EMAIL: "sentinelai.notification@gmail.com",
    });

    const mailer = smtpMailer(env, { fetchImpl: mockFetch as unknown as typeof fetch });
    expect(mailer.provider).toBe("gmail_api");
    expect(mailer.isConfigured()).toBe(true);

    await mailer.sendTemplate("engineer@gmail.com", {
      category: "account_verification",
      url: "https://sentinel-ai-beta.vercel.app/api/auth/verify-email?token=1",
    });
    await mailer.sendTemplate("engineer2@gmail.com", {
      category: "password_reset",
      url: "https://sentinel-ai-beta.vercel.app/api/auth/reset-password/2",
    });
    expect(mockFetch).toHaveBeenCalledTimes(3); // 1 token refresh + 2 sends

    // Revoked refresh token -> oauth_token_expired without leaking secret
    const expiredFetch = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify({ error: "invalid_grant", error_description: "Token has been expired or revoked 1//refresh_tok" }), {
        status: 400,
        headers: { "content-type": "application/json" },
      }),
    );
    const mailerExpired = smtpMailer(env, { fetchImpl: expiredFetch as unknown as typeof fetch });
    await expect(
      mailerExpired.sendTemplate("engineer@gmail.com", {
        category: "account_verification",
        url: "https://sentinel-ai-beta.vercel.app/api/auth/verify-email?token=3",
      }),
    ).rejects.toSatisfy((err: MailDeliveryError) => {
      return err.code === "oauth_token_expired" && !err.safeMessage.includes("1//refresh_tok");
    });
  });
});
