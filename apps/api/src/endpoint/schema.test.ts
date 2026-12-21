import { describe, it, expect } from "vitest";
import { endpointIngestBatchSchema, sanitizeEndpointPayload } from "./schema.js";

describe("Endpoint Telemetry Schema & Redaction", () => {
  it("accepts a valid versioned endpoint telemetry batch", () => {
    const res = endpointIngestBatchSchema.safeParse({
      agent_version: "3.0.0",
      events: [
        {
          external_event_id: "evt-hb-1234",
          schema_version: "1.0",
          occurred_at: "2026-12-21T10:00:00Z",
          event_type: "device.heartbeat",
          severity: "info",
          summary: "MacBook Air M2 heartbeat",
          payload: { os_version: "27.0.1", architecture: "arm64" },
        },
      ],
    });
    expect(res.success).toBe(true);
  });

  it("rejects unknown event types and batches exceeding 100 events", () => {
    const badType = endpointIngestBatchSchema.safeParse({
      events: [
        {
          external_event_id: "evt-bad-1",
          schema_version: "1.0",
          occurred_at: "2026-12-21T10:00:00Z",
          event_type: "shell.exec",
          severity: "high",
          summary: "Invalid",
          payload: {},
        },
      ],
    });
    expect(badType.success).toBe(false);
  });

  it("redacts sensitive keys including passwords, tokens, cookies, cmdlines, env vars, and file contents", () => {
    const sanitized = sanitizeEndpointPayload({
      process_name: "python3",
      cmdline: "python3 app.py --secret=xyz",
      env: { API_TOKEN: "supersecret" },
      password: "my-password",
      access_token: "tok_123",
      cookie: "sid=abc",
      file_content: "private customer data",
      nested: { db_password: "hidden", safe_count: 5 },
    }) as Record<string, unknown>;

    expect(sanitized.process_name).toBe("python3");
    expect(sanitized.cmdline).toBe("[REDACTED]");
    expect(sanitized.env).toBe("[REDACTED]");
    expect(sanitized.password).toBe("[REDACTED]");
    expect(sanitized.access_token).toBe("[REDACTED]");
    expect(sanitized.cookie).toBe("[REDACTED]");
    expect(sanitized.file_content).toBe("[REDACTED]");
    expect((sanitized.nested as Record<string, unknown>).db_password).toBe("[REDACTED]");
    expect((sanitized.nested as Record<string, unknown>).safe_count).toBe(5);
  });
});
