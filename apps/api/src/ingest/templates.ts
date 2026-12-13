export interface IntegrationTemplate {
  id: "express" | "nextjs" | "spring_boot" | "fastapi" | "django" | "rest_api";
  name: string;
  language: string;
  description: string;
  envSnippet: string;
  codeSnippet: string;
  installNote: string;
}

export interface EventCatalogGroup {
  category: string;
  events: { type: string; description: string; exampleAttributes: string }[];
}

export const EVENT_CATALOG: EventCatalogGroup[] = [
  {
    category: "Authentication & Identity",
    events: [
      { type: "authentication.success", description: "Successful user or service login", exampleAttributes: "ip, method, mfa_used" },
      { type: "authentication.failure", description: "Failed login attempt", exampleAttributes: "ip, reason" },
      { type: "authentication.mfa_challenge", description: "MFA challenge issued or verified", exampleAttributes: "method" },
      { type: "authentication.mfa_failure", description: "Failed MFA / TOTP verification", exampleAttributes: "method, ip" },
      { type: "authentication.password_recovery", description: "Password reset requested or completed", exampleAttributes: "stage, ip" },
      { type: "session.created", description: "New authenticated session minted", exampleAttributes: "session_id, ip" },
      { type: "session.expired", description: "Session expired naturally", exampleAttributes: "session_id" },
      { type: "session.revoked", description: "Session revoked by user, admin, or response", exampleAttributes: "session_id, reason" },
      { type: "account.created", description: "New user account registered", exampleAttributes: "ip, invited" },
      { type: "account.suspended", description: "Account locked or suspended", exampleAttributes: "reason" },
      { type: "account.recovered", description: "Suspended account restored", exampleAttributes: "approved_by" },
      { type: "authorization.role_changed", description: "User role elevated or changed", exampleAttributes: "from_role, to_role" },
      { type: "authorization.permission_changed", description: "Fine-grained permission grant updated", exampleAttributes: "permission, grant" },
    ],
  },
  {
    category: "API Security",
    events: [
      { type: "authorization.denied", description: "RBAC or object-level authorization denial", exampleAttributes: "endpoint, required_role" },
      { type: "api.access_denied", description: "API route or token scope rejection (401/403)", exampleAttributes: "path, status_code, ip" },
      { type: "api.rate_limit_exceeded", description: "Caller exceeded API rate limit (429)", exampleAttributes: "path, limit, window_sec, ip" },
      { type: "api.abnormal_volume", description: "Abnormal request burst above expected baseline", exampleAttributes: "path, request_count, window_sec" },
      { type: "api.restricted_endpoint_access", description: "Repeated probing of admin or restricted endpoints", exampleAttributes: "path, status_code, ip" },
      { type: "api.suspicious_pattern", description: "Suspicious query, traversal, or injection pattern detected", exampleAttributes: "path, pattern_kind, ip" },
      { type: "api.error_spike", description: "Unexpected 5xx/4xx HTTP error spike", exampleAttributes: "path, status_class, error_count" },
      { type: "api.resource_consumption", description: "Unusual API compute, TTS, or storage consumption", exampleAttributes: "unit, quantity, quota_pct" },
    ],
  },
  {
    category: "Resource & File Security (DLP)",
    events: [
      { type: "resource.accessed", description: "Sensitive resource or file metadata accessed", exampleAttributes: "classification, bytes" },
      { type: "resource.downloaded", description: "File or record downloaded (metadata only, never file bytes)", exampleAttributes: "classification, bytes, file_count" },
      { type: "resource.modified", description: "Protected resource updated", exampleAttributes: "classification, fields_changed" },
      { type: "resource.deleted", description: "Resource or file deleted", exampleAttributes: "classification, item_count" },
      { type: "resource.bulk_export", description: "Bulk data or multi-file export initiated", exampleAttributes: "row_count, bytes, classification" },
      { type: "resource.public_shared", description: "Resource or file shared via public link", exampleAttributes: "classification, visibility, expires_at" },
      { type: "resource.sharing_changed", description: "Resource sharing or ACL policy modified", exampleAttributes: "classification, previous_visibility, new_visibility" },
    ],
  },
  {
    category: "Administration & Integration",
    events: [
      { type: "administration.configuration_changed", description: "Application security configuration modified", exampleAttributes: "setting, previous, current" },
      { type: "administration.policy_changed", description: "Security or access policy updated", exampleAttributes: "policy_name, change_summary" },
      { type: "integration.heartbeat", description: "Periodic or connectivity-test integration heartbeat", exampleAttributes: "version, uptime_sec" },
      { type: "integration.delivery_failure", description: "Client-side telemetry delivery warning", exampleAttributes: "dropped_count, reason" },
    ],
  },
];

export function buildIntegrationTemplates(ingestBaseUrl: string): IntegrationTemplate[] {
  const endpoint = `${ingestBaseUrl.replace(/\/+$/, "")}/api/v1/ingest/events`;
  return [
    {
      id: "express",
      name: "Node.js & Express",
      language: "JavaScript / TypeScript",
      description: "Non-blocking bounded-queue emitter for Express APIs (used by Voxora). Zero external dependencies on Node 20+.",
      installNote: "No extra npm packages required on Node 20+ (uses native fetch & crypto.randomUUID).",
      envSnippet: `SENTINEL_INGEST_URL=${endpoint}\nSENTINEL_INGEST_KEY=<paste_scoped_snt_live_key>`,
      codeSnippet: `// sentinel-telemetry.js — non-blocking bounded queue with 1-retry & 4s timeout
import crypto from "node:crypto";

const queue = [];
const MAX_QUEUE = 100;
let flushing = false;

export function emitSecurityEvent({ type, outcome, actorId, resourceType = "endpoint", resourceId, attributes = {} }) {
  if (!process.env.SENTINEL_INGEST_URL || !process.env.SENTINEL_INGEST_KEY) return;
  if (queue.length >= MAX_QUEUE) queue.shift(); // bounded memory: drop oldest under backpressure
  queue.push({
    schema_version: "1.0",
    event_id: crypto.randomUUID(),
    occurred_at: new Date().toISOString(),
    type,
    outcome,
    ...(actorId ? { actor: { id: String(actorId), type: "user" } } : {}),
    ...(resourceId ? { resource: { type: resourceType, id: String(resourceId) } } : {}),
    attributes, // never include passwords, JWTs, cookies, or file contents
  });
  void flush();
}

async function flush() {
  if (flushing || queue.length === 0) return;
  flushing = true;
  const batch = queue.splice(0, 25);
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const res = await fetch(process.env.SENTINEL_INGEST_URL, {
        method: "POST",
        headers: {
          authorization: \`Bearer \${process.env.SENTINEL_INGEST_KEY}\`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ events: batch }),
        signal: AbortSignal.timeout(4000),
      });
      if (res.ok || res.status < 500) break;
    } catch { /* non-blocking: never disrupt application requests */ }
  }
  flushing = false;
  if (queue.length > 0) setTimeout(() => void flush(), 250);
}`,
    },
    {
      id: "nextjs",
      name: "Next.js (App Router)",
      language: "TypeScript",
      description: "Server-side telemetry helper for Next.js Route Handlers and Server Actions.",
      installNote: "Call only from server code (Route Handlers / Server Actions). Never expose SENTINEL_INGEST_KEY with NEXT_PUBLIC_.",
      envSnippet: `SENTINEL_INGEST_URL=${endpoint}\nSENTINEL_INGEST_KEY=<paste_scoped_snt_live_key>`,
      codeSnippet: `// lib/sentinel.ts (server-only)
import crypto from "node:crypto";

export async function reportSecurityEvent(input: {
  type: string;
  outcome: "success" | "failure" | "unknown";
  actorId?: string;
  resourceId?: string;
  attributes?: Record<string, unknown>;
}) {
  const url = process.env.SENTINEL_INGEST_URL;
  const key = process.env.SENTINEL_INGEST_KEY;
  if (!url || !key) return;
  try {
    await fetch(url, {
      method: "POST",
      headers: { authorization: \`Bearer \${key}\`, "content-type": "application/json" },
      body: JSON.stringify({
        events: [{
          schema_version: "1.0",
          event_id: crypto.randomUUID(),
          occurred_at: new Date().toISOString(),
          type: input.type,
          outcome: input.outcome,
          ...(input.actorId ? { actor: { id: input.actorId, type: "user" } } : {}),
          ...(input.resourceId ? { resource: { type: "route", id: input.resourceId } } : {}),
          attributes: input.attributes ?? {},
        }],
      }),
      signal: AbortSignal.timeout(4000),
      cache: "no-store",
    });
  } catch { /* non-blocking */ }
}`,
    },
    {
      id: "spring_boot",
      name: "Java Spring Boot",
      language: "Java 17+",
      description: "Asynchronous non-blocking telemetry client for Spring Boot (used by StoreIt for file access, sharing, and download DLP).",
      installNote: "Uses standard java.net.http.HttpClient & @Async (or virtual threads). Never transmit file bytes or JWTs.",
      envSnippet: `SENTINEL_INGEST_URL=${endpoint}\nSENTINEL_INGEST_KEY=<paste_scoped_snt_live_key>`,
      codeSnippet: `// SentinelTelemetryClient.java — StoreIt / Spring Boot metadata-only emitter
package com.example.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import java.net.URI;
import java.net.http.*;
import java.time.*;
import java.util.*;

@Service
public class SentinelTelemetryClient {
  private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
  private final ObjectMapper mapper;
  private final String ingestUrl;
  private final String ingestKey;

  public SentinelTelemetryClient(
      ObjectMapper mapper,
      @Value("\${SENTINEL_INGEST_URL:}") String ingestUrl,
      @Value("\${SENTINEL_INGEST_KEY:}") String ingestKey) {
    this.mapper = mapper;
    this.ingestUrl = ingestUrl;
    this.ingestKey = ingestKey;
  }

  public void emitAsync(String type, String outcome, String actorId, String resourceType, String resourceId, Map<String, Object> attrs) {
    if (ingestUrl == null || ingestUrl.isBlank() || ingestKey == null || ingestKey.isBlank()) return;
    try {
      Map<String, Object> ev = new LinkedHashMap<>();
      ev.put("schema_version", "1.0");
      ev.put("event_id", UUID.randomUUID().toString());
      ev.put("occurred_at", Instant.now().toString());
      ev.put("type", type);
      ev.put("outcome", outcome);
      if (actorId != null) ev.put("actor", Map.of("id", actorId, "type", "user"));
      if (resourceId != null) ev.put("resource", Map.of("type", resourceType, "id", resourceId));
      ev.put("attributes", attrs == null ? Map.of() : attrs);
      String json = mapper.writeValueAsString(Map.of("events", List.of(ev)));
      HttpRequest req = HttpRequest.newBuilder(URI.create(ingestUrl))
          .timeout(Duration.ofSeconds(4))
          .header("Authorization", "Bearer " + ingestKey)
          .header("Content-Type", "application/json")
          .POST(HttpRequest.BodyPublishers.ofString(json))
          .build();
      http.sendAsync(req, HttpResponse.BodyHandlers.discarding());
    } catch (Exception ignored) { /* non-blocking */ }
  }
}`,
    },
    {
      id: "fastapi",
      name: "Python FastAPI",
      language: "Python 3.10+",
      description: "Async non-blocking security event emitter using httpx or BackgroundTasks.",
      installNote: "Requires httpx (already standard with FastAPI tests). Use BackgroundTasks so requests are never delayed.",
      envSnippet: `SENTINEL_INGEST_URL=${endpoint}\nSENTINEL_INGEST_KEY=<paste_scoped_snt_live_key>`,
      codeSnippet: `# sentinel_client.py
import os, uuid, datetime as dt
import httpx

async def emit_security_event(event_type: str, outcome: str, actor_id: str | None = None, resource_id: str | None = None, attributes: dict | None = None):
    url = os.getenv("SENTINEL_INGEST_URL")
    key = os.getenv("SENTINEL_INGEST_KEY")
    if not url or not key:
        return
    event = {
        "schema_version": "1.0",
        "event_id": str(uuid.uuid4()),
        "occurred_at": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        "type": event_type,
        "outcome": outcome,
        "attributes": attributes or {},
    }
    if actor_id:
        event["actor"] = {"id": str(actor_id), "type": "user"}
    if resource_id:
        event["resource"] = {"type": "endpoint", "id": str(resource_id)}
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            await client.post(url, json={"events": [event]}, headers={"Authorization": f"Bearer {key}"})
    except Exception:
        pass  # non-blocking`,
    },
    {
      id: "django",
      name: "Python Django",
      language: "Python 3.10+",
      description: "Thread-backed fire-and-forget Django signal / middleware emitter using stdlib urllib (zero extra deps).",
      installNote: "Uses Python standard library only (threading + urllib.request).",
      envSnippet: `SENTINEL_INGEST_URL=${endpoint}\nSENTINEL_INGEST_KEY=<paste_scoped_snt_live_key>`,
      codeSnippet: `# security/sentinel.py
import json, os, threading, uuid, datetime as dt, urllib.request

def emit_security_event(event_type: str, outcome: str, actor_id=None, resource_id=None, attributes=None):
    url = os.getenv("SENTINEL_INGEST_URL")
    key = os.getenv("SENTINEL_INGEST_KEY")
    if not url or not key:
        return
    payload = {
        "events": [{
            "schema_version": "1.0",
            "event_id": str(uuid.uuid4()),
            "occurred_at": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
            "type": event_type,
            "outcome": outcome,
            **({"actor": {"id": str(actor_id), "type": "user"}} if actor_id else {}),
            **({"resource": {"type": "view", "id": str(resource_id)}} if resource_id else {}),
            "attributes": attributes or {},
        }]
    }
    def _send():
        try:
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=4)
        except Exception:
            pass
    threading.Thread(target=_send, daemon=True).start()`,
    },
    {
      id: "rest_api",
      name: "Generic REST / cURL",
      language: "HTTP + JSON",
      description: "Direct HTTPS batch ingestion endpoint for any language, webhook, or CI job (1–100 events/batch, idempotent by event_id).",
      installNote: "Authenticate with Authorization: Bearer <snt_live_...>. Returns 202 Accepted with durable receipt IDs.",
      envSnippet: `SENTINEL_INGEST_URL=${endpoint}\nSENTINEL_INGEST_KEY=<paste_scoped_snt_live_key>`,
      codeSnippet: `curl -X POST "${endpoint}" \\
  -H "Authorization: Bearer \${SENTINEL_INGEST_KEY}" \\
  -H "Content-Type: application/json" \\
  -d '{
    "events": [{
      "schema_version": "1.0",
      "event_id": "evt-00000000-0000-4000-8000-000000000001",
      "occurred_at": "2026-12-13T12:00:00Z",
      "type": "integration.heartbeat",
      "outcome": "success",
      "attributes": { "version": "1.0.0", "synthetic": true }
    }]
  }'`,
    },
  ];
}
