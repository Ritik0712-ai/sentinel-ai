import { z } from "zod";

const schema = z.object({
  DATABASE_URL: z.string().url(),
  API_PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  API_HOST: z.string().default("127.0.0.1"),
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
