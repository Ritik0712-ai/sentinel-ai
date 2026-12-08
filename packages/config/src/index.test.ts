import { describe, it, expect } from "vitest";
import { loadEnv, assertSmtpCredentials } from "./index.js";

const base = { DATABASE_URL: "postgres://u:p@h/db", AUTH_SECRET: "x".repeat(32) };

describe("loadEnv", () => {
  it("rejects missing DATABASE_URL without leaking values", () => {
    expect(() => loadEnv({})).toThrow(/DATABASE_URL/);
  });

  it("defaults to authenticated Gmail SMTP over TLS 465", () => {
    const e = loadEnv({ ...base, SMTP_USER: "sentinel.alerts@gmail.com", SMTP_PASS: "abcd efgh ijkl mnop" });
    expect(e.API_PORT).toBe(4000);
    expect(e.MAIL_PROVIDER).toBe("smtp");
    expect(e.SMTP_HOST).toBe("smtp.gmail.com");
    expect(e.SMTP_PORT).toBe(465);
    expect(e.SMTP_SECURE).toBe(true);
    expect(e.MAIL_FROM).toBe("Sentinel AI <sentinel.alerts@gmail.com>");
    expect(assertSmtpCredentials(e)).toEqual({ user: "sentinel.alerts@gmail.com", pass: "abcdefghijklmnop" });
  });

  it("forbids unencrypted SMTP_SECURE=false when MAIL_PROVIDER=smtp or credentials are present", () => {
    expect(() => loadEnv({ ...base, MAIL_PROVIDER: "smtp", SMTP_SECURE: "false" })).toThrow(/SMTP_SECURE/);
    expect(() =>
      loadEnv({ ...base, MAIL_PROVIDER: "mailpit", SMTP_USER: "u@gmail.com", SMTP_PASS: "secret", SMTP_SECURE: "false" }),
    ).toThrow(/SMTP_SECURE/);
  });

  it("forbids partial SMTP credentials without leaking values", () => {
    expect(() => loadEnv({ ...base, SMTP_USER: "u@gmail.com" })).toThrow(/SMTP_PASS/);
    expect(() => loadEnv({ ...base, SMTP_PASS: "super-secret-app-password" })).not.toThrow(/super-secret-app-password/);
    expect(() => loadEnv({ ...base, SMTP_PASS: "super-secret-app-password" })).toThrow(/SMTP_USER/);
  });

  it("supports explicit MAIL_PROVIDER=mailpit for isolated test/CI runs", () => {
    const e = loadEnv({ ...base, MAIL_PROVIDER: "mailpit", TRUSTED_PROXY: "false" });
    expect(e.MAIL_PROVIDER).toBe("mailpit");
    expect(e.SMTP_HOST).toBe("127.0.0.1");
    expect(e.SMTP_PORT).toBe(1025);
    expect(e.SMTP_SECURE).toBe(false);
    expect(e.TRUSTED_PROXY).toBe(false);
  });
});
