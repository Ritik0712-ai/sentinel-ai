import { z } from "zod";

export const ENDPOINT_EVENT_TYPES = [
  "device.heartbeat",
  "network.ports_snapshot",
  "network.connections_snapshot",
  "process.snapshot",
  "config.security_snapshot",
  "software.inventory_snapshot",
  "fim.created",
  "fim.modified",
  "fim.deleted",
  "fim.permission_changed",
  "agent.error",
  "agent.degraded",
  "auth.system_activity",
  "privilege.change",
] as const;

export type EndpointEventType = (typeof ENDPOINT_EVENT_TYPES)[number];

export const ENDPOINT_RESPONSE_ACTIONS = [
  "review_service",
  "review_process",
  "review_firewall",
  "update_package",
  "review_file",
  "restore_baseline",
  "lab_stop_test_process",
  "lab_quarantine_test_file",
] as const;

export type EndpointResponseAction = (typeof ENDPOINT_RESPONSE_ACTIONS)[number];

export const endpointEventSchema = z.object({
  external_event_id: z.string().min(4).max(128),
  schema_version: z.literal("1.0").default("1.0"),
  occurred_at: z.string().datetime({ offset: true }),
  event_type: z.enum(ENDPOINT_EVENT_TYPES),
  severity: z.enum(["info", "low", "medium", "high", "critical"]).default("info"),
  summary: z.string().min(1).max(300),
  payload: z.record(z.string(), z.unknown()).default({}),
}).strict();

export const endpointIngestBatchSchema = z.object({
  device_id: z.string().uuid().optional(),
  agent_version: z.string().min(1).max(40).optional(),
  events: z.array(endpointEventSchema).min(1).max(100),
}).strict();

const FORBIDDEN_KEYS = new Set([
  "password", "passwd", "secret", "token", "access_token", "refresh_token",
  "api_key", "apikey", "authorization", "cookie", "cookies", "set_cookie",
  "cmdline", "command_line", "argv", "env", "environ", "environment",
  "file_content", "content", "raw_content", "private_key", "keystroke", "keystrokes",
]);

/** Strip sensitive keys and bound string/array sizes on untrusted endpoint telemetry. */
export function sanitizeEndpointPayload(value: unknown, depth = 0): unknown {
  if (depth > 6) return "[truncated]";
  if (value === null || value === undefined) return value;
  if (typeof value === "string") {
    return value.length > 512 ? `${value.slice(0, 509)}...` : value;
  }
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) {
    return value.slice(0, 200).map((item) => sanitizeEndpointPayload(item, depth + 1));
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const lower = k.toLowerCase();
      if (FORBIDDEN_KEYS.has(lower) || lower.includes("password") || lower.includes("secret") || lower.includes("token")) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = sanitizeEndpointPayload(v, depth + 1);
      }
    }
    return out;
  }
  return String(value).slice(0, 128);
}
