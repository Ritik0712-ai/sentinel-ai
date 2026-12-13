export interface IntegrationTemplate {
  id: "express" | "nextjs" | "spring_boot" | "fastapi" | "django" | "rest_api";
  name: string;
  language: string;
  description: string;
  envSnippet: string;
  codeSnippet: string;
  installNote: string;
  automaticallyMonitored: string[];
  requiresAppInstrumentation: string[];
}

export interface EventCatalogGroup {
  category: string;
  events: { type: string; description: string; exampleAttributes: string }[];
}

export const EVENT_CATALOG: EventCatalogGroup[] = [
  {
    category: "Authentication & Identity",
    events: [
      { type: "authentication.success", description: "Successful user or service login", exampleAttributes: "ip_hash, method, mfa_used" },
      { type: "authentication.failure", description: "Failed login attempt", exampleAttributes: "ip_hash, reason" },
      { type: "authentication.mfa_challenge", description: "MFA challenge issued or verified", exampleAttributes: "method" },
      { type: "authentication.mfa_failure", description: "Failed MFA / TOTP verification", exampleAttributes: "method" },
      { type: "authentication.password_recovery", description: "Password reset requested or completed", exampleAttributes: "stage" },
      { type: "session.created", description: "New authenticated session minted", exampleAttributes: "session_id" },
      { type: "session.expired", description: "Session expired naturally", exampleAttributes: "session_id" },
      { type: "session.revoked", description: "Session revoked by user, admin, or response", exampleAttributes: "session_id, reason" },
      { type: "account.created", description: "New user account registered", exampleAttributes: "invited" },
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
      { type: "api.access_denied", description: "API route or token scope rejection (401/403)", exampleAttributes: "path, status_code" },
      { type: "api.rate_limit_exceeded", description: "Caller exceeded API rate limit (429)", exampleAttributes: "path, limit, window_sec" },
      { type: "api.abnormal_volume", description: "Abnormal request burst above expected baseline", exampleAttributes: "path, request_count, window_sec" },
      { type: "api.restricted_endpoint_access", description: "Repeated probing of admin or restricted endpoints", exampleAttributes: "path, status_code" },
      { type: "api.suspicious_pattern", description: "Suspicious query, traversal, or injection pattern detected", exampleAttributes: "path, pattern_kind" },
      { type: "api.error_spike", description: "Unexpected 5xx HTTP error spike", exampleAttributes: "path, status_code" },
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

const COMMON_AUTO = [
  "401 authentication failures across all API routes",
  "403 RBAC / object-level authorisation denials",
  "429 rate-limit violations & abuse bursts",
  "5xx unexpected server error spikes",
  "Restricted /admin & /internal endpoint probing",
];

const COMMON_APP_HOOKS = [
  "Successful logins, MFA challenges/failures & password resets",
  "Session creation, expiration & revocation",
  "Role/permission elevations & administrative setting changes",
  "File downloads, bulk exports, public link shares & destructive deletions (metadata only)",
  "Application-specific API quota / compute consumption events",
];

export function buildIntegrationTemplates(ingestBaseUrl: string): IntegrationTemplate[] {
  const endpoint = `${ingestBaseUrl.replace(/\/+$/, "")}/api/v1/ingest/events`;
  const commonEnv = [
    `SENTINEL_INGEST_URL=${endpoint}`,
    `SENTINEL_INGEST_KEY=<paste_scoped_snt_live_key>`,
    `SENTINEL_MODE=STAGING # TEST | STAGING | PRODUCTION (PRODUCTION disabled in hosted beta)`,
    `SENTINEL_APP_NAMESPACE=my-app`,
    `SENTINEL_ACTOR_HMAC_KEY=<generate_32_byte_local_secret_never_sent_to_sentinel>`,
    `# Optional ONLY in TEST mode (leave unset for all-user monitoring):`,
    `# SENTINEL_TEST_ALLOWLIST=synthetic1@example.test,synthetic2@example.test`,
  ].join("\n");

  return [
    {
      id: "express",
      name: "Node.js & Express",
      language: "JavaScript / TypeScript",
      description: "Application-wide Express middleware + keyed HMAC-SHA256 pseudonymiser + bounded non-blocking queue (no manual per-user registration required).",
      installNote: "Zero external dependencies on Node 20+ (or install @sentinel/sdk for typed helpers).",
      envSnippet: commonEnv,
      automaticallyMonitored: COMMON_AUTO,
      requiresAppInstrumentation: COMMON_APP_HOOKS,
      codeSnippet: `// sentinel-telemetry.js — application-wide monitoring (TEST/STAGING/PRODUCTION, keyed HMAC pseudonymisation)
import crypto from "node:crypto";

const MODE = (process.env.SENTINEL_MODE || "TEST").toUpperCase();
const NS = (process.env.SENTINEL_APP_NAMESPACE || "express-app").toLowerCase();
const HMAC_KEY = process.env.SENTINEL_ACTOR_HMAC_KEY || "";
const ALLOWLIST = MODE === "TEST" && process.env.SENTINEL_TEST_ALLOWLIST
  ? new Set(process.env.SENTINEL_TEST_ALLOWLIST.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean))
  : null;
const SAMPLE_LOW_RISK = Number(process.env.SENTINEL_LOW_RISK_SAMPLE_RATE ?? "1");

const queue = [];
const MAX_QUEUE = 200;
let flushing = false;

export function pseudonymizeActor(rawId) {
  if (!rawId) return undefined;
  const clean = String(rawId).trim().toLowerCase();
  if (!HMAC_KEY) throw new Error("SENTINEL_ACTOR_HMAC_KEY required to pseudonymize identifiers");
  return "usr_" + crypto.createHmac("sha256", HMAC_KEY).update(\`\${NS}:\${clean}\`).digest("hex").slice(0, 24);
}

export function emitSecurityEvent({ type, outcome, rawActorId, resourceType = "endpoint", resourceId, attributes = {} }) {
  if (!process.env.SENTINEL_INGEST_URL || !process.env.SENTINEL_INGEST_KEY) return;
  if (ALLOWLIST && (!rawActorId || !ALLOWLIST.has(String(rawActorId).trim().toLowerCase()))) return;
  if (type === "resource.accessed" && SAMPLE_LOW_RISK < 1 && Math.random() > SAMPLE_LOW_RISK) return;
  if (queue.length >= MAX_QUEUE) queue.shift();
  const actorId = rawActorId ? pseudonymizeActor(rawActorId) : undefined;
  queue.push({
    schema_version: "1.0",
    event_id: crypto.randomUUID(),
    occurred_at: new Date().toISOString(),
    type,
    outcome,
    ...(actorId ? { actor: { id: actorId, type: "user" } } : {}),
    ...(resourceId ? { resource: { type: resourceType, id: String(resourceId) } } : {}),
    attributes: { ...attributes, monitoring_mode: MODE }, // NEVER include passwords, tokens, raw emails, or file contents
  });
  void flush();
}

export function sentinelMiddleware(req, res, next) {
  res.on("finish", () => {
    const code = res.statusCode;
    const path = (req.path || req.url || "/").split("?")[0];
    const isAdmin = path.startsWith("/admin") || path.startsWith("/api/admin");
    if (code === 401 || code === 403 || code === 429 || code >= 500) {
      const type = code === 429 ? "api.rate_limit_exceeded"
        : code >= 500 ? "api.error_spike"
        : isAdmin ? "api.restricted_endpoint_access"
        : code === 403 ? "authorization.denied" : "authentication.failure";
      emitSecurityEvent({
        type, outcome: "failure",
        rawActorId: req.user?.id || req.user?.email,
        resourceId: path,
        attributes: { method: req.method, status_code: code, admin_route: isAdmin },
      });
    }
  });
  next();
}

async function flush() {
  if (flushing || queue.length === 0) return;
  flushing = true;
  const batch = queue.splice(0, 25);
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const res = await fetch(process.env.SENTINEL_INGEST_URL, {
        method: "POST",
        headers: { authorization: \`Bearer \${process.env.SENTINEL_INGEST_KEY}\`, "content-type": "application/json" },
        body: JSON.stringify({ events: batch }),
        signal: AbortSignal.timeout(4000),
      });
      if (res.ok || res.status < 500) break;
    } catch { /* non-blocking */ }
  }
  flushing = false;
  if (queue.length > 0) setTimeout(() => void flush(), 250);
}`,
    },
    {
      id: "nextjs",
      name: "Next.js (App Router)",
      language: "TypeScript",
      description: "Server-only Next.js Route Handler wrapper + keyed HMAC pseudonymisation. Never expose keys with NEXT_PUBLIC_.",
      installNote: "Use inside Route Handlers and Server Actions only.",
      envSnippet: commonEnv,
      automaticallyMonitored: COMMON_AUTO,
      requiresAppInstrumentation: COMMON_APP_HOOKS,
      codeSnippet: `// lib/sentinel.ts (server-only)
import { SentinelClient, withSentinelNext } from "@sentinel/sdk";

export const sentinel = new SentinelClient({
  endpoint: process.env.SENTINEL_INGEST_URL!.replace(/\\/api\\/v1\\/ingest\\/events$/, ""),
  apiKey: process.env.SENTINEL_INGEST_KEY!,
  mode: (process.env.SENTINEL_MODE as "TEST" | "STAGING" | "PRODUCTION") || "TEST",
  appNamespace: process.env.SENTINEL_APP_NAMESPACE || "nextjs-app",
  actorHmacSecret: process.env.SENTINEL_ACTOR_HMAC_KEY!,
  testAllowlist: process.env.SENTINEL_TEST_ALLOWLIST?.split(",").filter(Boolean),
  lowRiskSampleRate: Number(process.env.SENTINEL_LOW_RISK_SAMPLE_RATE ?? "1"),
});

// Wrap Route Handlers for automatic 401/403/429/5xx telemetry:
export const GET = withSentinelNext(sentinel, async (req) => {
  return Response.json({ ok: true });
}, { getActor: (req) => req.headers.get("x-internal-user-id") ?? undefined });`,
    },
    {
      id: "spring_boot",
      name: "Java & Spring Boot",
      language: "Java 17+",
      description: "Non-blocking OncePerRequestFilter + keyed HmacSHA256 pseudonymiser + metadata-only DLP telemetry (used by StoreIt).",
      installNote: "Uses standard java.net.http.HttpClient & javax.crypto.Mac; zero extra Maven/Gradle dependencies.",
      envSnippet: commonEnv,
      automaticallyMonitored: COMMON_AUTO,
      requiresAppInstrumentation: [
        ...COMMON_APP_HOOKS,
        "Spring Security AuthenticationFailureEvent / AuthenticationSuccessEvent listeners",
        "StoreIt file download, bulk export, public-share link, and delete metadata hooks",
      ],
      codeSnippet: `// SentinelTelemetryService.java — application-wide, keyed HMAC pseudonymisation, bounded async queue
@Service
public class SentinelTelemetryService {
  private final String ingestUrl = System.getenv("SENTINEL_INGEST_URL");
  private final String ingestKey = System.getenv("SENTINEL_INGEST_KEY");
  private final String mode = System.getenv().getOrDefault("SENTINEL_MODE", "TEST").toUpperCase();
  private final String ns = System.getenv().getOrDefault("SENTINEL_APP_NAMESPACE", "storeit").toLowerCase();
  private final String hmacKey = System.getenv("SENTINEL_ACTOR_HMAC_KEY");
  private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(4)).build();
  private final ExecutorService pool = new ThreadPoolExecutor(
      1, 2, 30, TimeUnit.SECONDS, new ArrayBlockingQueue<>(200), new ThreadPoolExecutor.DiscardOldestPolicy());

  public String pseudonymizeActor(String rawId) {
    if (rawId == null || rawId.isBlank() || hmacKey == null || hmacKey.isBlank()) return null;
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(hmacKey.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
      byte[] digest = mac.doFinal((ns + ":" + rawId.trim().toLowerCase()).getBytes(StandardCharsets.UTF_8));
      return "usr_" + HexFormat.of().formatHex(digest).substring(0, 24);
    } catch (Exception e) { return null; }
  }

  public void emit(String type, String outcome, String rawActorId, String resourceType, String resourceId, Map<String, Object> attrs) {
    if (ingestUrl == null || ingestKey == null) return;
    String actorId = pseudonymizeActor(rawActorId);
    pool.execute(() -> {
      try {
        Map<String, Object> ev = new LinkedHashMap<>();
        ev.put("schema_version", "1.0");
        ev.put("event_id", UUID.randomUUID().toString());
        ev.put("occurred_at", Instant.now().toString());
        ev.put("type", type);
        ev.put("outcome", outcome);
        if (actorId != null) ev.put("actor", Map.of("id", actorId, "type", "user"));
        if (resourceId != null) ev.put("resource", Map.of("type", resourceType, "id", resourceId));
        Map<String, Object> safeAttrs = new LinkedHashMap<>(attrs);
        safeAttrs.put("monitoring_mode", mode);
        ev.put("attributes", safeAttrs); // NEVER send passwords, JWTs, raw emails, or file bytes
        String body = new ObjectMapper().writeValueAsString(Map.of("events", List.of(ev)));
        HttpRequest req = HttpRequest.newBuilder(URI.create(ingestUrl))
            .timeout(Duration.ofSeconds(4))
            .header("Authorization", "Bearer " + ingestKey)
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(body)).build();
        http.send(req, HttpResponse.BodyHandlers.discarding());
      } catch (Exception ignored) { /* never disrupt application requests */ }
    });
  }
}`,
    },
    {
      id: "fastapi",
      name: "Python & FastAPI",
      language: "Python 3.10+",
      description: "Async ASGI middleware + keyed HMAC-SHA256 pseudonymiser + bounded background delivery for FastAPI services.",
      installNote: "Requires httpx (`pip install httpx`).",
      envSnippet: commonEnv,
      automaticallyMonitored: COMMON_AUTO,
      requiresAppInstrumentation: COMMON_APP_HOOKS,
      codeSnippet: `# sentinel_telemetry.py — FastAPI middleware + keyed HMAC pseudonymisation
import asyncio, hashlib, hmac, os, uuid
from datetime import datetime, timezone
import httpx

MODE = os.getenv("SENTINEL_MODE", "TEST").upper()
NS = os.getenv("SENTINEL_APP_NAMESPACE", "fastapi-app").lower()
HMAC_KEY = os.getenv("SENTINEL_ACTOR_HMAC_KEY", "").encode()
ALLOWLIST = {s.strip().lower() for s in os.getenv("SENTINEL_TEST_ALLOWLIST", "").split(",") if s.strip()} if MODE == "TEST" else set()

def pseudonymize_actor(raw_id: str | None) -> str | None:
    if not raw_id or not HMAC_KEY:
        return None
    digest = hmac.new(HMAC_KEY, f"{NS}:{raw_id.strip().lower()}".encode(), hashlib.sha256).hexdigest()[:24]
    return f"usr_{digest}"

async def emit_security_event(event_type: str, outcome: str, raw_actor_id: str | None = None, resource_id: str | None = None, attributes: dict | None = None):
    url, key = os.getenv("SENTINEL_INGEST_URL"), os.getenv("SENTINEL_INGEST_KEY")
    if not url or not key:
        return
    if ALLOWLIST and (not raw_actor_id or raw_actor_id.strip().lower() not in ALLOWLIST):
        return
    actor_id = pseudonymize_actor(raw_actor_id)
    ev = {
        "schema_version": "1.0", "event_id": str(uuid.uuid4()),
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "type": event_type, "outcome": outcome,
        "attributes": {**(attributes or {}), "monitoring_mode": MODE},
    }
    if actor_id: ev["actor"] = {"id": actor_id, "type": "user"}
    if resource_id: ev["resource"] = {"type": "http_endpoint", "id": resource_id}
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            await client.post(url, json={"events": [ev]}, headers={"Authorization": f"Bearer {key}"})
    except Exception:
        pass

# Attach to FastAPI app:
# @app.middleware("http")
# async def sentinel_middleware(request, call_next):
#     resp = await call_next(request)
#     if resp.status_code in (401, 403, 429) or resp.status_code >= 500:
#         ev_type = "api.rate_limit_exceeded" if resp.status_code == 429 else "api.error_spike" if resp.status_code >= 500 else "authorization.denied" if resp.status_code == 403 else "authentication.failure"
#         asyncio.create_task(emit_security_event(ev_type, "failure", getattr(request.state, "user_id", None), request.url.path, {"method": request.method, "status_code": resp.status_code}))
#     return resp`,
    },
    {
      id: "django",
      name: "Python & Django",
      language: "Python 3.10+",
      description: "Non-blocking Django middleware + keyed HMAC pseudonymiser for all authenticated & unauthenticated requests.",
      installNote: "Add 'myapp.middleware.SentinelSecurityMiddleware' to MIDDLEWARE in settings.py.",
      envSnippet: commonEnv,
      automaticallyMonitored: COMMON_AUTO,
      requiresAppInstrumentation: [
        ...COMMON_APP_HOOKS,
        "Django auth signals (user_logged_in, user_login_failed, user_logged_out)",
      ],
      codeSnippet: `# middleware.py — Django non-blocking security middleware
import hashlib, hmac, json, os, threading, urllib.request, uuid
from datetime import datetime, timezone

MODE = os.getenv("SENTINEL_MODE", "TEST").upper()
NS = os.getenv("SENTINEL_APP_NAMESPACE", "django-app").lower()
HMAC_KEY = os.getenv("SENTINEL_ACTOR_HMAC_KEY", "").encode()

def pseudonymize_actor(raw_id):
    if not raw_id or not HMAC_KEY: return None
    return "usr_" + hmac.new(HMAC_KEY, f"{NS}:{str(raw_id).strip().lower()}".encode(), hashlib.sha256).hexdigest()[:24]

def emit_async(event_type, outcome, raw_actor_id=None, resource_id=None, attributes=None):
    url, key = os.getenv("SENTINEL_INGEST_URL"), os.getenv("SENTINEL_INGEST_KEY")
    if not url or not key: return
    def _send():
        try:
            actor = pseudonymize_actor(raw_actor_id)
            ev = {"schema_version": "1.0", "event_id": str(uuid.uuid4()), "occurred_at": datetime.now(timezone.utc).isoformat(),
                  "type": event_type, "outcome": outcome, "attributes": {**(attributes or {}), "monitoring_mode": MODE}}
            if actor: ev["actor"] = {"id": actor, "type": "user"}
            if resource_id: ev["resource"] = {"type": "http_endpoint", "id": resource_id}
            req = urllib.request.Request(url, data=json.dumps({"events": [ev]}).encode(),
                                         headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=4)
        except Exception: pass
    threading.Thread(target=_send, daemon=True).start()

class SentinelSecurityMiddleware:
    def __init__(self, get_response): self.get_response = get_response
    def __call__(self, request):
        resp = self.get_response(request)
        if resp.status_code in (401, 403, 429) or resp.status_code >= 500:
            raw_id = str(request.user.pk) if getattr(request, "user", None) and request.user.is_authenticated else None
            ev_type = "api.rate_limit_exceeded" if resp.status_code == 429 else "api.error_spike" if resp.status_code >= 500 else "authorization.denied" if resp.status_code == 403 else "authentication.failure"
            emit_async(ev_type, "failure", raw_id, request.path, {"method": request.method, "status_code": resp.status_code})
        return resp`,
    },
    {
      id: "rest_api",
      name: "Generic REST API",
      language: "HTTP / JSON (cURL)",
      description: "Direct HTTPS JSON ingestion using stable, app-scoped pseudonymous actor IDs (never raw emails or credentials).",
      installNote: "Any language capable of HTTPS POST with Bearer authentication.",
      envSnippet: commonEnv,
      automaticallyMonitored: ["None automatically — emit events explicitly from your API gateway or service handlers"],
      requiresAppInstrumentation: [...COMMON_AUTO, ...COMMON_APP_HOOKS],
      codeSnippet: `curl -X POST "${endpoint}" \\
  -H "Authorization: Bearer $SENTINEL_INGEST_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{
    "events": [{
      "schema_version": "1.0",
      "event_id": "evt-001",
      "occurred_at": "2026-12-13T18:00:00Z",
      "type": "authorization.denied",
      "outcome": "failure",
      "actor": { "id": "usr_7f8c2a19d4e0b312a5c6e7f8", "type": "user" },
      "resource": { "type": "http_endpoint", "id": "/api/admin/export" },
      "attributes": { "method": "POST", "status_code": 403, "monitoring_mode": "STAGING" }
    }]
  }'`,
    },
  ];
}
