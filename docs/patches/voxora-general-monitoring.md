# Reviewable Upgrade Patch — Voxora (Node.js / Express)

> **Important:** This is a **reviewable patch guide only**. The external `Ritik0712-ai/Voxora` repository and its Render deployment have **not** been modified. Apply only after explicit owner review.

## What Changes
1. **Removes mandatory `SENTINEL_TEST_EMAIL`** so Voxora monitors all application users in `STAGING` (or optionally allowlisted synthetic accounts in `TEST`) without manually registering users in Sentinel AI.
2. **Adds keyed HMAC-SHA256 actor pseudonymisation** (`SENTINEL_ACTOR_HMAC_KEY` + `SENTINEL_APP_NAMESPACE=voxora`) so raw email addresses never leave Voxora.
3. **Adds non-blocking Express security middleware** automatically capturing `401`, `403`, `429`, `5xx`, and restricted `/admin` endpoint denials.
4. **Preserves existing `SENTINEL_INGEST_KEY` and `SENTINEL_INGEST_URL`** without breaking backward compatibility.

## 1. Environment Variables (Render / Local)
```dotenv
# Keep existing scoped key & endpoint:
SENTINEL_INGEST_URL=https://sentinel-ai-api-13do.onrender.com/api/v1/ingest/events
SENTINEL_INGEST_KEY=<existing_snt_live_key>

# New general-purpose monitoring variables:
SENTINEL_MODE=STAGING
SENTINEL_APP_NAMESPACE=voxora
SENTINEL_ACTOR_HMAC_KEY=<generate_with_openssl_rand_hex_32>
SENTINEL_LOW_RISK_SAMPLE_RATE=1.0

# Remove mandatory SENTINEL_TEST_EMAIL.
# Optional ONLY when SENTINEL_MODE=TEST:
# SENTINEL_TEST_ALLOWLIST=synthetic1@example.test,synthetic2@example.test
```

> **Hosted Beta Restriction:** Keep `SENTINEL_MODE=TEST` or `STAGING` while targeting `sentinel-ai-api-13do.onrender.com`. `PRODUCTION` mode is intentionally rejected (`403 production_monitoring_disabled_hosted`) in the restricted hosted beta until security-reviewed.

## 2. Drop-In Telemetry Module (`src/sentinelTelemetry.js`)
```js
import crypto from "node:crypto";

const MODE = (process.env.SENTINEL_MODE || "TEST").toUpperCase();
const NS = (process.env.SENTINEL_APP_NAMESPACE || "voxora").toLowerCase();
const HMAC_KEY = process.env.SENTINEL_ACTOR_HMAC_KEY || "";
const ALLOWLIST =
  MODE === "TEST" && process.env.SENTINEL_TEST_ALLOWLIST
    ? new Set(process.env.SENTINEL_TEST_ALLOWLIST.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean))
    : null;

const queue = [];
const MAX_QUEUE = 200;
let flushing = false;

export function pseudonymizeVoxoraActor(rawIdentifier) {
  if (!rawIdentifier || !HMAC_KEY) return undefined;
  const clean = String(rawIdentifier).trim().toLowerCase();
  return "usr_" + crypto.createHmac("sha256", HMAC_KEY).update(`${NS}:${clean}`).digest("hex").slice(0, 24);
}

export function emitVoxoraSecurityEvent({ type, outcome, rawActorId, resourceType = "http_endpoint", resourceId, attributes = {} }) {
  if (!process.env.SENTINEL_INGEST_URL || !process.env.SENTINEL_INGEST_KEY) return;
  if (ALLOWLIST && (!rawActorId || !ALLOWLIST.has(String(rawActorId).trim().toLowerCase()))) return;
  if (queue.length >= MAX_QUEUE) queue.shift();
  const actorId = rawActorId ? pseudonymizeVoxoraActor(rawActorId) : undefined;
  queue.push({
    schema_version: "1.0",
    event_id: crypto.randomUUID(),
    occurred_at: new Date().toISOString(),
    type,
    outcome,
    ...(actorId ? { actor: { id: actorId, type: "user" } } : {}),
    ...(resourceId ? { resource: { type: resourceType, id: String(resourceId) } } : {}),
    attributes: { ...attributes, monitoring_mode: MODE }, // Never send passwords, JWTs, audio payloads, or raw emails
  });
  void flush();
}

export function voxoraSentinelMiddleware(req, res, next) {
  res.on("finish", () => {
    const code = res.statusCode;
    const path = (req.path || req.url || "/").split("?")[0];
    const isAdmin = path.startsWith("/admin") || path.startsWith("/api/admin");
    if (code === 401 || code === 403 || code === 429 || code >= 500) {
      const type =
        code === 429 ? "api.rate_limit_exceeded"
        : code >= 500 ? "api.error_spike"
        : isAdmin ? "api.restricted_endpoint_access"
        : code === 403 ? "authorization.denied" : "authentication.failure";
      emitVoxoraSecurityEvent({
        type,
        outcome: "failure",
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
        headers: {
          authorization: `Bearer ${process.env.SENTINEL_INGEST_KEY}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ events: batch }),
        signal: AbortSignal.timeout(4000),
      });
      if (res.ok || res.status < 500) break;
    } catch { /* isolated from Voxora requests */ }
  }
  flushing = false;
  if (queue.length > 0) setTimeout(() => void flush(), 250);
}
```

## 3. Application-Specific Hooks
- Register `app.use(voxoraSentinelMiddleware);` after auth middleware attaches `req.user`.
- In login/MFA/password-reset handlers: call `emitVoxoraSecurityEvent({ type: "authentication.success" | "authentication.failure", outcome, rawActorId: user.id || email, resourceId: "/api/auth/login" })`.
- In TTS/voice synthesis quota checks: emit `api.resource_consumption` with `{ unit: "characters", quantity, quota_pct }` (never transmit voice audio or prompt text).
