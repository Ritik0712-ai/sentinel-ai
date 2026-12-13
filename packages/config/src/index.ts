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

const optInt = (min: number, max: number) =>
  z.preprocess(
    (v) => (v === "" || v === undefined ? undefined : v),
    z.coerce.number().int().min(min).max(max).optional(),
  );

const rawSchema = z.object({
  APP_ENV: z.enum(["development", "test", "hosted_beta"]).default("development"),
  /** Migration-owner DB URL. Required for development/test; FORBIDDEN at runtime in hosted_beta (migrations run out-of-band). */
  DATABASE_URL: z.string().url().optional(),
  /** Runtime (non-owner, RLS-subject) DB URL. Mandatory in hosted_beta. */
  APP_DATABASE_URL: z.string().url().optional(),
  /** Restricted response-worker DB URL (sentinel_response role). */
  RESPONSE_DATABASE_URL: z.string().url().optional(),
  DB_POOL_MAX: optInt(1, 25),
  DB_STORAGE_WARN_MB: z.coerce.number().int().min(50).max(10000).default(250),
  DB_STORAGE_HARD_LIMIT_MB: z.coerce.number().int().min(100).max(10000).default(450),

  PORT: optInt(1, 65535),
  API_PORT: optInt(1, 65535),
  API_HOST: optNonEmpty,
  AUTH_SECRET: z.string().min(32),
  PUBLIC_BASE_URL: z.string().url().default("http://localhost:3000"),
  EXTRA_TRUSTED_ORIGINS: optNonEmpty,
  /** Only trust X-Forwarded-For when running behind a verified reverse proxy (e.g. Render TLS proxy). */
  TRUSTED_PROXY: z.preprocess((v) => (v === "" ? undefined : v), strictBool.optional()),

  /** Hosted beta signup & capacity controls. */
  REGISTRATION_MODE: z.enum(["open", "allowlist", "invite_only", "closed"]).optional(),
  REGISTRATION_ALLOWED_EMAILS: optNonEmpty,
  HOSTED_MAX_ACCOUNTS: z.coerce.number().int().min(1).max(500).default(10),

  /** Consequential response execution gate (disabled by default in hosted_beta). */
  RESPONSE_EXECUTION_ENABLED: z.preprocess((v) => (v === "" ? undefined : v), strictBool.optional()),
  /** Production application monitoring gate (disabled by default in hosted_beta until authorised & security-reviewed). */
  PRODUCTION_MONITORING_ENABLED: z.preprocess((v) => (v === "" ? undefined : v), strictBool.optional()),

  /** Embedded bounded outbox worker (enabled by default in hosted_beta for single-service Render Free). */
  EMBEDDED_WORKER_ENABLED: z.preprocess((v) => (v === "" ? undefined : v), strictBool.optional()),
  WORKER_CONCURRENCY: z.coerce.number().int().min(1).max(4).default(1),
  WORKER_IDLE_MAX_BACKOFF_MS: z.coerce.number().int().min(1000).max(600000).default(120000),

  /** AI provider profiles: ollama (local), cloudflare (hosted Workers AI), deterministic (CI/tests). */
  AI_PROVIDER: z.enum(["ollama", "cloudflare", "deterministic"]).optional(),
  OLLAMA_BASE_URL: z.string().url().default("http://127.0.0.1:11434"),
  OLLAMA_MODEL: z.string().trim().min(1).default("qwen2.5:1.5b"),
  OLLAMA_EMBED_MODEL: z.string().trim().min(1).default("all-minilm"),
  CF_ACCOUNT_ID: optNonEmpty,
  CF_AI_API_TOKEN: optSecret,
  CF_AI_MODEL: z.string().trim().min(1).default("@cf/meta/llama-3.1-8b-instruct-fast"),
  CF_AI_EMBED_MODEL: z.string().trim().min(1).default("@cf/baai/bge-small-en-v1.5"),
  AI_DAILY_REQUEST_LIMIT: optInt(1, 5000),
  AI_USER_HOURLY_LIMIT: z.coerce.number().int().min(1).max(200).default(25),
  AI_MAX_CONCURRENCY: optInt(1, 5),

  /** Email profiles: smtp (local Gmail TLS 465), gmail_api (hosted HTTPS REST), mailpit (isolated test/CI). */
  MAIL_PROVIDER: z.enum(["smtp", "gmail_api", "mailpit"]).optional(),
  SMTP_HOST: optNonEmpty,
  SMTP_PORT: optInt(1, 65535),
  SMTP_SECURE: z.preprocess((v) => (v === "" ? undefined : v), strictBool.optional()),
  SMTP_USER: optNonEmpty,
  SMTP_PASS: optSecret,
  GMAIL_OAUTH_CLIENT_ID: optNonEmpty,
  GMAIL_OAUTH_CLIENT_SECRET: optSecret,
  GMAIL_OAUTH_REFRESH_TOKEN: optSecret,
  GMAIL_SENDER_EMAIL: optNonEmpty,
  MAIL_FROM: optNonEmpty,
  EMAIL_DAILY_QUOTA: optInt(1, 500),
  EMAIL_RECIPIENT_HOURLY_LIMIT: z.coerce.number().int().min(1).max(60).default(8),
});

const schema = rawSchema
  .transform((raw) => {
    const isHosted = raw.APP_ENV === "hosted_beta";
    const mailProvider = raw.MAIL_PROVIDER ?? (isHosted ? "gmail_api" : "smtp");
    const isSmtp = mailProvider === "smtp";
    const isGmailApi = mailProvider === "gmail_api";

    const apiPort = raw.API_PORT ?? raw.PORT ?? 4000;
    const apiHost = raw.API_HOST ?? (isHosted || raw.PORT !== undefined ? "0.0.0.0" : "127.0.0.1");
    const smtpHost = raw.SMTP_HOST ?? (isSmtp ? "smtp.gmail.com" : "127.0.0.1");
    const smtpPort = raw.SMTP_PORT ?? (isSmtp ? 465 : 1025);
    const smtpSecure = raw.SMTP_SECURE ?? isSmtp;

    const senderEmail = isGmailApi ? raw.GMAIL_SENDER_EMAIL : isSmtp ? raw.SMTP_USER : undefined;
    const mailFrom =
      raw.MAIL_FROM ??
      (senderEmail ? `Sentinel AI <${senderEmail}>` : "Sentinel AI <no-reply@sentinel.local>");

    return {
      ...raw,
      API_PORT: apiPort,
      API_HOST: apiHost,
      TRUSTED_PROXY: raw.TRUSTED_PROXY ?? false,
      DB_POOL_MAX: raw.DB_POOL_MAX ?? (isHosted ? 5 : 10),
      REGISTRATION_MODE: raw.REGISTRATION_MODE ?? (isHosted ? "invite_only" : "open"),
      RESPONSE_EXECUTION_ENABLED: raw.RESPONSE_EXECUTION_ENABLED ?? !isHosted,
      PRODUCTION_MONITORING_ENABLED: raw.PRODUCTION_MONITORING_ENABLED ?? !isHosted,
      EMBEDDED_WORKER_ENABLED: raw.EMBEDDED_WORKER_ENABLED ?? isHosted,
      AI_PROVIDER: raw.AI_PROVIDER ?? (raw.APP_ENV === "test" ? "deterministic" : isHosted ? "cloudflare" : "ollama"),
      AI_DAILY_REQUEST_LIMIT: raw.AI_DAILY_REQUEST_LIMIT ?? (isHosted ? 120 : 1000),
      AI_MAX_CONCURRENCY: raw.AI_MAX_CONCURRENCY ?? (isHosted ? 1 : 2),
      MAIL_PROVIDER: mailProvider,
      SMTP_HOST: smtpHost,
      SMTP_PORT: smtpPort,
      SMTP_SECURE: smtpSecure,
      MAIL_FROM: mailFrom,
      EMAIL_DAILY_QUOTA: raw.EMAIL_DAILY_QUOTA ?? (isGmailApi || isHosted ? 50 : 100),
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
    if (val.MAIL_PROVIDER === "gmail_api") {
      const provided = [
        val.GMAIL_OAUTH_CLIENT_ID,
        val.GMAIL_OAUTH_CLIENT_SECRET,
        val.GMAIL_OAUTH_REFRESH_TOKEN,
        val.GMAIL_SENDER_EMAIL,
      ];
      const anySet = provided.some(Boolean);
      const allSet = provided.every(Boolean);
      if (anySet && !allSet) {
        if (!val.GMAIL_OAUTH_CLIENT_ID) ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["GMAIL_OAUTH_CLIENT_ID"], message: "Missing OAuth client ID" });
        if (!val.GMAIL_OAUTH_CLIENT_SECRET) ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["GMAIL_OAUTH_CLIENT_SECRET"], message: "Missing OAuth client secret" });
        if (!val.GMAIL_OAUTH_REFRESH_TOKEN) ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["GMAIL_OAUTH_REFRESH_TOKEN"], message: "Missing OAuth refresh token" });
        if (!val.GMAIL_SENDER_EMAIL) ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["GMAIL_SENDER_EMAIL"], message: "Missing Gmail sender email" });
      }
    }
    if (val.APP_ENV !== "hosted_beta" && !val.DATABASE_URL) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["DATABASE_URL"], message: "DATABASE_URL is required outside hosted_beta" });
    }
    if (val.APP_ENV === "hosted_beta") {
      if (val.DATABASE_URL) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["DATABASE_URL"],
          message: "hosted_beta runtime must not receive migration-owner DATABASE_URL",
        });
      }
      if (!val.PUBLIC_BASE_URL.startsWith("https://")) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["PUBLIC_BASE_URL"], message: "hosted_beta requires HTTPS PUBLIC_BASE_URL" });
      }
      if (!val.APP_DATABASE_URL) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["APP_DATABASE_URL"], message: "hosted_beta requires restricted APP_DATABASE_URL" });
      } else {
        try {
          const appUrl = new URL(val.APP_DATABASE_URL);
          if (appUrl.username !== "sentinel_app") {
            ctx.addIssue({
              code: z.ZodIssueCode.custom,
              path: ["APP_DATABASE_URL"],
              message: "hosted_beta APP_DATABASE_URL must authenticate as the restricted sentinel_app role",
            });
          }
          const sslMode = appUrl.searchParams.get("sslmode");
          if (sslMode !== "require" && sslMode !== "verify-full") {
            ctx.addIssue({
              code: z.ZodIssueCode.custom,
              path: ["APP_DATABASE_URL"],
              message: "hosted_beta APP_DATABASE_URL requires sslmode=require or sslmode=verify-full",
            });
          }
        } catch {
          ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["APP_DATABASE_URL"], message: "Invalid APP_DATABASE_URL" });
        }
      }
      if (val.MAIL_PROVIDER === "mailpit") {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["MAIL_PROVIDER"], message: "mailpit is forbidden in hosted_beta" });
      }
      if (val.AI_PROVIDER === "deterministic") {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["AI_PROVIDER"], message: "deterministic AI provider is forbidden in hosted_beta" });
      }
    }
  });

export type Env = z.infer<typeof schema>;

/** The only DB URL the long-running API/worker may use: restricted APP_DATABASE_URL, else (dev/test only) DATABASE_URL. */
export function runtimeDatabaseUrl(env: Env): string {
  const url = env.APP_DATABASE_URL ?? (env.APP_ENV === "hosted_beta" ? undefined : env.DATABASE_URL);
  if (!url) throw new Error("No runtime database URL configured (APP_DATABASE_URL)");
  return url;
}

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
  const normalizedPass =
    env.SMTP_HOST.toLowerCase() === "smtp.gmail.com" && /^[a-z0-9]{4}(\s+[a-z0-9]{4}){3}$/i.test(env.SMTP_PASS.trim())
      ? env.SMTP_PASS.replace(/\s+/g, "")
      : env.SMTP_PASS;
  return { user: env.SMTP_USER, pass: normalizedPass };
}

/** Ensures Gmail REST API OAuth 2.0 credentials are present before calling Gmail HTTPS API. */
export function assertGmailApiCredentials(env: Env): {
  clientId: string;
  clientSecret: string;
  refreshToken: string;
  senderEmail: string;
} {
  if (env.MAIL_PROVIDER !== "gmail_api") {
    throw new Error("assertGmailApiCredentials called for non-gmail_api provider");
  }
  if (
    !env.GMAIL_OAUTH_CLIENT_ID ||
    !env.GMAIL_OAUTH_CLIENT_SECRET ||
    !env.GMAIL_OAUTH_REFRESH_TOKEN ||
    !env.GMAIL_SENDER_EMAIL
  ) {
    throw new Error(
      "Gmail REST API credentials not configured (set GMAIL_OAUTH_CLIENT_ID, GMAIL_OAUTH_CLIENT_SECRET, GMAIL_OAUTH_REFRESH_TOKEN, and GMAIL_SENDER_EMAIL)",
    );
  }
  return {
    clientId: env.GMAIL_OAUTH_CLIENT_ID,
    clientSecret: env.GMAIL_OAUTH_CLIENT_SECRET,
    refreshToken: env.GMAIL_OAUTH_REFRESH_TOKEN,
    senderEmail: env.GMAIL_SENDER_EMAIL,
  };
}
