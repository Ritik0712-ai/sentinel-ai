import { createHash } from "node:crypto";
import { z } from "zod";

export const ALLOWED_EVENT_TYPES = [
  "authentication.success", "authentication.failure", "authentication.mfa_challenge",
  "authentication.mfa_failure", "authentication.password_recovery",
  "authorization.denied", "authorization.role_changed", "authorization.permission_changed",
  "account.created", "account.suspended", "account.recovered",
  "session.created", "session.expired", "session.revoked",
  "api.rate_limit_exceeded", "api.access_denied",
  "api.abnormal_volume", "api.restricted_endpoint_access", "api.suspicious_pattern",
  "api.error_spike", "api.resource_consumption",
  "resource.accessed", "resource.downloaded", "resource.modified", "resource.deleted",
  "resource.bulk_export", "resource.public_shared", "resource.sharing_changed",
  "administration.configuration_changed", "administration.policy_changed",
  "integration.heartbeat", "integration.delivery_failure",
] as const;

const SECRET_KEY_RE = /^(password|passwd|secret|token|access_?token|refresh_?token|api_?key|authorization|bearer|jwt|cookie|session_?cookie|private_?key|credential|ssn|pin|cvv|credit_?card|card_?number|file_?content|file_?body|raw_?body|email|user_?email|actor_?email)$/i;
const EMAIL_VALUE_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;

/** Defense-in-depth: if a client accidentally transmits a raw email as actor.id, hash it into an app-scoped pseudonymous ID. */
export function sanitizeActorId(actorId: string | undefined, appId: string): string | null {
  if (!actorId) return null;
  if (EMAIL_VALUE_RE.test(actorId)) {
    EMAIL_VALUE_RE.lastIndex = 0;
    const digest = createHash("sha256").update(`${appId}:${actorId.trim().toLowerCase()}`).digest("hex").slice(0, 20);
    return `usr_scrubbed_${digest}`;
  }
  return actorId;
}

function checkDepth(v: unknown, depth = 0): boolean {
  if (depth > 5) return false;
  if (v && typeof v === "object") {
    if (Array.isArray(v)) return v.every((x) => checkDepth(x, depth + 1));
    return Object.values(v).every((x) => checkDepth(x, depth + 1));
  }
  return true;
}

export function redactAttributes(v: unknown, depth = 0): Record<string, unknown> {
  if (!v || typeof v !== "object" || Array.isArray(v) || depth > 5) return {};
  const out: Record<string, unknown> = {};
  for (const [k, val] of Object.entries(v)) {
    if (SECRET_KEY_RE.test(k)) {
      out[k] = "[REDACTED]";
    } else if (val && typeof val === "object" && !Array.isArray(val)) {
      out[k] = redactAttributes(val, depth + 1);
    } else if (typeof val === "string") {
      const scrubbed = val.replace(EMAIL_VALUE_RE, "[REDACTED_EMAIL]");
      out[k] = scrubbed.length > 2048 ? scrubbed.slice(0, 2048) : scrubbed;
    } else {
      out[k] = val;
    }
  }
  return out;
}

const refSchema = z.object({
  id: z.string().min(1).max(256),
  type: z.string().min(1).max(64).optional(),
}).strict();

export const ingestEventSchema = z.object({
  schema_version: z.literal("1.0"),
  event_id: z.string().min(1).max(128),
  occurred_at: z.string().datetime(),
  type: z.enum(ALLOWED_EVENT_TYPES),
  outcome: z.enum(["success", "failure", "unknown"]),
  source_severity: z.enum(["low", "medium", "high", "critical"]).optional(),
  actor: refSchema.optional(),
  resource: refSchema.optional(),
  attributes: z.record(z.string(), z.unknown()).refine((a) => checkDepth(a, 1), "Attributes exceed max depth 5").optional(),
}).strict().refine((e) => Buffer.byteLength(JSON.stringify(e), "utf8") <= 16384, "Event exceeds 16KiB limit");

export const ingestBatchSchema = z.object({
  events: z.array(ingestEventSchema).min(1).max(100),
}).strict();

export type IngestEvent = z.infer<typeof ingestEventSchema>;

export function canonicalDigest(ev: IngestEvent, redactedAttrs: Record<string, unknown>): string {
  const canonical = JSON.stringify({
    schema_version: ev.schema_version,
    event_id: ev.event_id,
    occurred_at: new Date(ev.occurred_at).toISOString(),
    type: ev.type,
    outcome: ev.outcome,
    source_severity: ev.source_severity ?? null,
    actor: ev.actor ?? null,
    resource: ev.resource ?? null,
    attributes: redactedAttrs,
  });
  return createHash("sha256").update(canonical).digest("hex");
}
