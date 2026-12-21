#!/usr/bin/env node
/**
 * Sentinel AI — Lightweight Terminal Event Tail CLI (Zero Dependencies)
 * Usage:
 *   SENTINEL_BASE_URL=https://sentinel-ai-api-13do.onrender.com \
 *   SENTINEL_COOKIE="better-auth.session_token=..." \
 *   SENTINEL_ORG_ID="<org-uuid>" \
 *   node scripts/sentinel-tail.mjs [--interval 5000]
 */
const base = (process.env.SENTINEL_BASE_URL || "http://127.0.0.1:4000").replace(/\/+$/, "");
const orgId = process.env.SENTINEL_ORG_ID;
const cookie = process.env.SENTINEL_COOKIE;
const intervalMs = Math.max(2000, Number(process.argv.includes("--interval") ? process.argv[process.argv.indexOf("--interval") + 1] : 5000));

if (!orgId || !cookie) {
  console.error("Usage: SENTINEL_ORG_ID=<uuid> SENTINEL_COOKIE=<session-cookie> [SENTINEL_BASE_URL=...] node scripts/sentinel-tail.mjs");
  process.exit(1);
}

const seen = new Set();

async function poll() {
  try {
    const res = await fetch(`${base}/api/v1/organisations/${orgId}/events?limit=25`, {
      headers: { cookie },
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) {
      console.error(`[sentinel-tail] HTTP ${res.status}`);
      return;
    }
    const { events = [] } = await res.json();
    for (const ev of [...events].reverse()) {
      if (seen.has(ev.id)) continue;
      seen.add(ev.id);
      const ts = new Date(ev.occurred_at || ev.received_at).toISOString();
      console.log(`${ts}  ${String(ev.outcome).padEnd(7)}  ${String(ev.event_type).padEnd(30)}  actor=${ev.actor_id || "-"}  res=${ev.resource_id || "-"}`);
    }
  } catch (err) {
    console.error(`[sentinel-tail] ${err instanceof Error ? err.message : "network error"}`);
  }
}

console.log(`Tailing Sentinel AI events for org ${orgId} (${base}) every ${intervalMs}ms…`);
void poll();
setInterval(() => void poll(), intervalMs);
