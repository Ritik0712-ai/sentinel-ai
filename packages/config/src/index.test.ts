import { describe, it, expect } from "vitest";
import { loadEnv, assertSmtpCredentials, assertGmailApiCredentials, runtimeDatabaseUrl } from "./index.js";

const base = { DATABASE_URL: "postgres://u:p@h/db", AUTH_SECRET: "x".repeat(32) };

describe("loadEnv", () => {
  it("rejects missing DATABASE_URL without leaking values", () => {
    expect(() => loadEnv({ AUTH_SECRET: "x".repeat(32) })).toThrow(/DATABASE_URL/);
  });

  it("defaults local development to authenticated Gmail SMTP over TLS 465 and Ollama", () => {
    const e = loadEnv({ ...base, SMTP_USER: "sentinel.alerts@gmail.com", SMTP_PASS: "abcd efgh ijkl mnop" });
    expect(e.APP_ENV).toBe("development");
    expect(e.API_PORT).toBe(4000);
    expect(e.API_HOST).toBe("127.0.0.1");
    expect(e.AI_PROVIDER).toBe("ollama");
    expect(e.MAIL_PROVIDER).toBe("smtp");
    expect(e.SMTP_HOST).toBe("smtp.gmail.com");
    expect(e.SMTP_PORT).toBe(465);
    expect(e.SMTP_SECURE).toBe(true);
    expect(e.RESPONSE_EXECUTION_ENABLED).toBe(true);
    expect(e.EMBEDDED_WORKER_ENABLED).toBe(false);
    expect(assertSmtpCredentials(e)).toEqual({ user: "sentinel.alerts@gmail.com", pass: "abcdefghijklmnop" });
  });

  it("forbids unencrypted SMTP_SECURE=false when MAIL_PROVIDER=smtp or credentials are present", () => {
    expect(() => loadEnv({ ...base, MAIL_PROVIDER: "smtp", SMTP_SECURE: "false" })).toThrow(/SMTP_SECURE/);
    expect(() =>
      loadEnv({ ...base, MAIL_PROVIDER: "mailpit", SMTP_USER: "u@gmail.com", SMTP_PASS: "secret", SMTP_SECURE: "false" }),
    ).toThrow(/SMTP_SECURE/);
  });

  it("forbids partial SMTP or Gmail API credentials without leaking secret values", () => {
    expect(() => loadEnv({ ...base, SMTP_USER: "u@gmail.com" })).toThrow(/SMTP_PASS/);
    expect(() => loadEnv({ ...base, SMTP_PASS: "super-secret-app-password" })).not.toThrow(/super-secret-app-password/);
    expect(() =>
      loadEnv({ ...base, MAIL_PROVIDER: "gmail_api", GMAIL_OAUTH_CLIENT_ID: "cid", GMAIL_OAUTH_REFRESH_TOKEN: "rtok-secret" }),
    ).not.toThrow(/rtok-secret/);
    expect(() =>
      loadEnv({ ...base, MAIL_PROVIDER: "gmail_api", GMAIL_OAUTH_CLIENT_ID: "cid" }),
    ).toThrow(/GMAIL_OAUTH_CLIENT_SECRET/);
  });

  it("enforces hosted_beta security gates (HTTPS, distinct TLS APP_DATABASE_URL, Cloudflare AI, Gmail API 50/day, response disabled)", () => {
    const hosted = loadEnv({
      APP_ENV: "hosted_beta",
      PORT: "10000",
      APP_DATABASE_URL: "postgres://sentinel_app:apppass@ep-cool-pooler.ap-southeast-1.aws.neon.tech/neondb?sslmode=require",
      AUTH_SECRET: "y".repeat(32),
      PUBLIC_BASE_URL: "https://sentinel-ai-beta.vercel.app",
      TRUSTED_PROXY: "true",
      GMAIL_OAUTH_CLIENT_ID: "cid",
      GMAIL_OAUTH_CLIENT_SECRET: "csec",
      GMAIL_OAUTH_REFRESH_TOKEN: "rtok",
      GMAIL_SENDER_EMAIL: "sentinelai.notification@gmail.com",
    });

    expect(hosted.API_PORT).toBe(10000);
    expect(hosted.API_HOST).toBe("0.0.0.0");
    expect(hosted.DB_POOL_MAX).toBe(5);
    expect(hosted.AI_PROVIDER).toBe("cloudflare");
    expect(hosted.MAIL_PROVIDER).toBe("gmail_api");
    expect(hosted.EMAIL_DAILY_QUOTA).toBe(50);
    expect(hosted.REGISTRATION_MODE).toBe("invite_only");
    expect(hosted.RESPONSE_EXECUTION_ENABLED).toBe(false);
    expect(hosted.EMBEDDED_WORKER_ENABLED).toBe(true);
    expect(assertGmailApiCredentials(hosted).senderEmail).toBe("sentinelai.notification@gmail.com");

    // Runtime never needs the migration-owner credential: resolves to the restricted URL only
    expect(hosted.DATABASE_URL).toBeUndefined();
    expect(runtimeDatabaseUrl(hosted)).toContain("sentinel_app:");

    // Rejects owner role used as APP_DATABASE_URL in hosted_beta
    expect(() =>
      loadEnv({
        APP_ENV: "hosted_beta",
        APP_DATABASE_URL: "postgres://neondb_owner:ownerpass@ep-cool-pooler.aws.neon.tech/neondb?sslmode=require",
        AUTH_SECRET: "y".repeat(32),
        PUBLIC_BASE_URL: "https://sentinel-ai-beta.vercel.app",
      }),
    ).toThrow(/APP_DATABASE_URL/);

    // Rejects a migration-owner DATABASE_URL being supplied to the hosted runtime at all
    expect(() =>
      loadEnv({
        APP_ENV: "hosted_beta",
        DATABASE_URL: "postgres://neondb_owner:ownerpass@ep-cool.aws.neon.tech/neondb?sslmode=require",
        APP_DATABASE_URL: "postgres://sentinel_app:apppass@ep-cool-pooler.aws.neon.tech/neondb?sslmode=require",
        AUTH_SECRET: "y".repeat(32),
        PUBLIC_BASE_URL: "https://sentinel-ai-beta.vercel.app",
      }),
    ).toThrow(/DATABASE_URL/);

    // Local development still requires the owner URL
    expect(() => loadEnv({ AUTH_SECRET: "y".repeat(32) })).toThrow(/DATABASE_URL/);

    // Rejects unencrypted sslmode or non-HTTPS PUBLIC_BASE_URL or mailpit/deterministic in hosted_beta
    expect(() =>
      loadEnv({
        APP_ENV: "hosted_beta",
        APP_DATABASE_URL: "postgres://sentinel_app:apppass@ep-cool.aws.neon.tech/neondb",
        AUTH_SECRET: "y".repeat(32),
        PUBLIC_BASE_URL: "http://sentinel-ai-beta.vercel.app",
        MAIL_PROVIDER: "mailpit",
        AI_PROVIDER: "deterministic",
      }),
    ).toThrow(/PUBLIC_BASE_URL/);
  });

  it("supports explicit MAIL_PROVIDER=mailpit for isolated local test/CI runs", () => {
    const e = loadEnv({ ...base, MAIL_PROVIDER: "mailpit", TRUSTED_PROXY: "false" });
    expect(e.MAIL_PROVIDER).toBe("mailpit");
    expect(e.SMTP_HOST).toBe("127.0.0.1");
    expect(e.SMTP_PORT).toBe(1025);
    expect(e.SMTP_SECURE).toBe(false);
    expect(e.TRUSTED_PROXY).toBe(false);
  });
});
