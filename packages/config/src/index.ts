import { z } from "zod";

const schema = z.object({
  DATABASE_URL: z.string().url(),
  API_PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  API_HOST: z.string().default("127.0.0.1"),
  AUTH_SECRET: z.string().min(32),
  PUBLIC_BASE_URL: z.string().url().default("http://localhost:3000"),
  SMTP_HOST: z.string().default("127.0.0.1"),
  SMTP_PORT: z.coerce.number().int().default(1025),
  MAIL_FROM: z.string().default("Sentinel AI <no-reply@sentinel.local>"),
  /** Runtime (non-owner, RLS-subject) DB URL. Falls back to DATABASE_URL only in tests. */
  APP_DATABASE_URL: z.string().url().optional(),
  /** Restricted response-worker DB URL (sentinel_response role). */
  RESPONSE_DATABASE_URL: z.string().url().optional(),
  /** Only trust X-Forwarded-For when running behind a verified reverse proxy. */
  TRUSTED_PROXY: z.coerce.boolean().default(false),
});
export type Env = z.infer<typeof schema>;

/** Fail-closed env validation: throws with key names only (never values). */
export function loadEnv(source: Record<string, string | undefined> = process.env): Env {
  const r = schema.safeParse(source);
  if (!r.success) {
    throw new Error("Invalid environment: " + r.error.issues.map((i) => i.path.join(".")).join(", "));
  }
  return r.data;
}
