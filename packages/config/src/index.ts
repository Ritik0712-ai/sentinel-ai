import { z } from "zod";

const strictBool = z.preprocess((v) => {
  if (typeof v === "boolean") return v;
  if (typeof v === "string") {
    const norm = v.trim().toLowerCase();
    if (norm === "true" || norm === "1") return true;
    if (norm === "false" || norm === "0") return false;
  }
  return v;
}, z.boolean());

const optNonEmpty = z.preprocess(
  (v) => (typeof v === "string" && v.trim() === "" ? undefined : v),
  z.string().trim().min(1).optional(),
);

const optSecret = z.preprocess(
  (v) => (typeof v === "string" && v === "" ? undefined : v),
  z.string().min(1).optional(),
);

const rawSchema = z.object({
  DATABASE_URL: z.string().url(),
  API_PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  API_HOST: z.string().default("127.0.0.1"),
  AUTH_SECRET: z.string().min(32),
  PUBLIC_BASE_URL: z.string().url().default("http://localhost:3000"),
  /** Default local provider is authenticated SMTP (Gmail TLS 465). Mailpit is opt-in for tests/CI only. */
  MAIL_PROVIDER: z.enum(["smtp", "mailpit"]).default("smtp"),
  SMTP_HOST: optNonEmpty,
  SMTP_PORT: z.preprocess(
    (v) => (v === "" || v === undefined ? undefined : v),
    z.coerce.number().int().min(1).max(65535).optional(),
  ),
  SMTP_SECURE: z.preprocess((v) => (v === "" ? undefined : v), strictBool.optional()),
  SMTP_USER: optNonEmpty,
  SMTP_PASS: optSecret,
  MAIL_FROM: optNonEmpty,
  /** Conservative email delivery safety bounds (protects free Gmail quota and inbox health). */
  EMAIL_DAILY_QUOTA: z.coerce.number().int().min(1).max(500).default(100),
  EMAIL_RECIPIENT_HOURLY_LIMIT: z.coerce.number().int().min(1).max(60).default(8),
  /** Runtime (non-owner, RLS-subject) DB URL. Falls back to DATABASE_URL only in tests. */
  APP_DATABASE_URL: z.string().url().optional(),
  /** Restricted response-worker DB URL (sentinel_response role). */
  RESPONSE_DATABASE_URL: z.string().url().optional(),
  /** Only trust X-Forwarded-For when running behind a verified reverse proxy. */
  TRUSTED_PROXY: strictBool.default(false),
});

const schema = rawSchema
  .transform((raw) => {
    const isSmtp = raw.MAIL_PROVIDER === "smtp";
    const smtpHost = raw.SMTP_HOST ?? (isSmtp ? "smtp.gmail.com" : "127.0.0.1");
    const smtpPort = raw.SMTP_PORT ?? (isSmtp ? 465 : 1025);
    const smtpSecure = raw.SMTP_SECURE ?? isSmtp;
    const mailFrom =
      raw.MAIL_FROM ??
      (isSmtp && raw.SMTP_USER ? `Sentinel AI <${raw.SMTP_USER}>` : "Sentinel AI <no-reply@sentinel.local>");
    return {
      ...raw,
      SMTP_HOST: smtpHost,
      SMTP_PORT: smtpPort,
      SMTP_SECURE: smtpSecure,
      MAIL_FROM: mailFrom,
    };
  })
  .superRefine((val, ctx) => {
    if (val.MAIL_PROVIDER === "smtp" && !val.SMTP_SECURE) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["SMTP_SECURE"], message: "SMTP_SECURE must be true for smtp" });
    }
    if ((val.SMTP_USER || val.SMTP_PASS) && !val.SMTP_SECURE) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["SMTP_SECURE"], message: "Credentials require SMTP_SECURE=true" });
    }
    if (val.MAIL_PROVIDER === "smtp") {
      if (val.SMTP_USER && !val.SMTP_PASS) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["SMTP_PASS"], message: "SMTP_PASS required when SMTP_USER is set" });
      }
      if (val.SMTP_PASS && !val.SMTP_USER) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["SMTP_USER"], message: "SMTP_USER required when SMTP_PASS is set" });
      }
    }
  });

export type Env = z.infer<typeof schema>;

/** Fail-closed env validation: throws with key names only (never values). */
export function loadEnv(source: Record<string, string | undefined> = process.env): Env {
  const r = schema.safeParse(source);
  if (!r.success) {
    const keys = [...new Set(r.error.issues.map((i) => i.path.join(".")))];
    throw new Error("Invalid environment: " + keys.join(", "));
  }
  return r.data;
}

/** Ensures real SMTP credentials & TLS are present before opening an outbound SMTP session. */
export function assertSmtpCredentials(env: Env): { user: string; pass: string } {
  if (env.MAIL_PROVIDER !== "smtp") {
    throw new Error("assertSmtpCredentials called for non-smtp provider");
  }
  if (!env.SMTP_SECURE) {
    throw new Error("Refusing to transmit SMTP credentials over an unencrypted connection");
  }
  if (!env.SMTP_USER || !env.SMTP_PASS) {
    throw new Error("SMTP credentials not configured (set SMTP_USER and SMTP_PASS in .env)");
  }
  // Google displays 16-char App Passwords grouped as "xxxx xxxx xxxx xxxx"; strip grouping spaces for smtp.gmail.com only.
  const normalizedPass =
    env.SMTP_HOST.toLowerCase() === "smtp.gmail.com" && /^[a-z0-9]{4}(\s+[a-z0-9]{4}){3}$/i.test(env.SMTP_PASS.trim())
      ? env.SMTP_PASS.replace(/\s+/g, "")
      : env.SMTP_PASS;
  return { user: env.SMTP_USER, pass: normalizedPass };
}
