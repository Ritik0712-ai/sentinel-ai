#!/usr/bin/env node
/**
 * Sentinel AI — Hosted Cloud Verification & Voxora Integration Readiness Provisioner (Sections 15 & 16).
 *
 * Usage against live hosted deployment:
 *   HOSTED_BASE_URL="https://sentinel-ai-beta.vercel.app" \
 *   BETA_OWNER_EMAIL="your@gmail.com" \
 *   BETA_OWNER_PASSWORD="..." \
 *   BETA_OWNER_TOTP_SECRET="..." \
 *   node scripts/provision-voxora-integration.mjs
 */
import { createHmac, randomUUID } from "node:crypto";

const BASE = (process.env.HOSTED_BASE_URL ?? "").replace(/\/+$/, "");
const EMAIL = process.env.BETA_OWNER_EMAIL?.trim();
const PASSWORD = process.env.BETA_OWNER_PASSWORD;
const TOTP_SECRET = process.env.BETA_OWNER_TOTP_SECRET?.replace(/\s+/g, "");

if (!BASE || !BASE.startsWith("https://")) {
  console.error("Set HOSTED_BASE_URL to your deployed HTTPS Sentinel AI URL (e.g. https://sentinel-ai-beta.vercel.app).");
  process.exit(1);
}

function b32decode(s) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of s.replace(/=+$/, "").toUpperCase()) bits += A.indexOf(ch).toString(2).padStart(5, "0");
  const out = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
function totp(secret) {
  const ctr = Buffer.alloc(8);
  ctr.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = createHmac("sha1", b32decode(secret)).update(ctr).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

let cookieJar = new Map();
async function req(method, path, body, extraHeaders = {}) {
  const cookieHeader = [...cookieJar.values()].join("; ");
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: {
      origin: BASE,
      ...(body !== undefined ? { "content-type": "application/json" } : {}),
      ...(cookieHeader ? { cookie: cookieHeader } : {}),
      ...extraHeaders,
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const setCookies = res.headers.getSetCookie?.() ?? [];
  for (const sc of setCookies) {
    const kv = sc.split(";")[0];
    if (kv) cookieJar.set(kv.split("=")[0], kv);
  }
  const json = await res.json().catch(() => null);
  return { status: res.status, ok: res.ok, json };
}

console.log(`[1/7] Checking hosted infrastructure health & readiness at ${BASE}...`);
const hz = await req("GET", "/api/healthz").then((r) => (r.status === 404 ? req("GET", "/healthz") : r));
const rz = await req("GET", "/api/readyz").then((r) => (r.status === 404 ? req("GET", "/readyz") : r));
console.log("  readyz:", JSON.stringify(rz.json));
if (!rz.ok || !rz.json?.db) {
  throw new Error("Hosted backend /readyz is not ready: " + JSON.stringify(rz));
}

if (!EMAIL || !PASSWORD || !TOTP_SECRET) {
  console.log("\nInfrastructure health verified! Provide BETA_OWNER_EMAIL, BETA_OWNER_PASSWORD, and BETA_OWNER_TOTP_SECRET to provision Voxora and run full e2e AI verification.");
  process.exit(0);
}

console.log("[2/7] Authenticating hosted beta owner with TOTP...");
const si = await req("POST", "/api/auth/sign-in/email", { email: EMAIL, password: PASSWORD });
if (!si.ok) throw new Error(`Sign-in failed (${si.status}): ${JSON.stringify(si.json)}`);
if (si.json?.twoFactorRedirect) {
  const vf = await req("POST", "/api/auth/two-factor/verify-totp", { code: totp(TOTP_SECRET) });
  if (!vf.ok) throw new Error(`TOTP sign-in verification failed (${vf.status})`);
}

console.log("[3/7] Resolving or creating '[Hosted Beta] Security Operations' workspace...");
const orgList = (await req("GET", "/api/v1/organisations")).json?.organisations ?? [];
let org = orgList.find((o) => o.slug === "sentinel-hosted-beta") ?? orgList[0];
if (!org) {
  const createdOrg = await req("POST", "/api/v1/organisations", {
    name: "[Hosted Beta] Security Operations",
    slug: "sentinel-hosted-beta",
  });
  if (!createdOrg.ok) throw new Error("Failed to create workspace: " + JSON.stringify(createdOrg.json));
  org = createdOrg.json;
}

console.log(`[4/7] Registering 'Voxora' application, 'development' environment, and scoped integration in org ${org.id}...`);
const apps = (await req("GET", `/api/v1/organisations/${org.id}/applications`)).json?.applications ?? [];
let voxApp = apps.find((a) => a.name === "Voxora");
if (!voxApp) {
  const ca = await req("POST", `/api/v1/organisations/${org.id}/applications`, { name: "Voxora", criticality: "high" });
  if (!ca.ok) throw new Error("Failed to create Voxora application: " + JSON.stringify(ca.json));
  voxApp = ca.json;
}

const envs = (await req("GET", `/api/v1/organisations/${org.id}/applications/${voxApp.id}/environments`)).json?.environments ?? [];
let devEnv = envs.find((e) => e.name === "development");
if (!devEnv) {
  const ce = await req("POST", `/api/v1/organisations/${org.id}/applications/${voxApp.id}/environments`, {
    name: "development",
    type: "development",
  });
  if (!ce.ok) throw new Error("Failed to create Voxora development env: " + JSON.stringify(ce.json));
  devEnv = ce.json;
}

const ints = (await req("GET", `/api/v1/organisations/${org.id}/integrations?application_id=${voxApp.id}`)).json?.integrations ?? [];
let voxInt = ints.find((i) => i.name === "voxora-dev-express");
if (!voxInt) {
  const ci = await req("POST", `/api/v1/organisations/${org.id}/integrations`, {
    application_id: voxApp.id,
    environment_id: devEnv.id,
    name: "voxora-dev-express",
    source_type: "express",
  });
  if (!ci.ok) throw new Error("Failed to create Voxora integration: " + JSON.stringify(ci.json));
  voxInt = ci.json;
}

await req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(TOTP_SECRET) });
const cred = await req("POST", `/api/v1/organisations/${org.id}/integrations/${voxInt.id}/credentials`, { expires_in_days: 90 });
if (!cred.ok) throw new Error("Failed to mint Voxora ingest credential: " + JSON.stringify(cred.json));
const ingestKey = cred.json.token;

console.log("[5/7] Delivering synthetic Voxora security telemetry over HTTPS & verifying durable receipt...");
const now = Date.now();
const syntheticActor = "synthetic-voxora-tester";
const batch = [
  ...[0, 1, 2, 3, 4].map((n) => ({
    schema_version: "1.0",
    event_id: randomUUID(),
    occurred_at: new Date(now - (6 - n) * 1000).toISOString(),
    type: "authentication.failure",
    outcome: "failure",
    actor: { id: syntheticActor, type: "user" },
    resource: { type: "endpoint", id: "/api/auth/login" },
    attributes: { source: "voxora-synthetic-verification", synthetic: true },
  })),
  {
    schema_version: "1.0",
    event_id: randomUUID(),
    occurred_at: new Date(now - 500).toISOString(),
    type: "authentication.success",
    outcome: "success",
    actor: { id: syntheticActor, type: "user" },
    resource: { type: "endpoint", id: "/api/auth/login" },
    attributes: { source: "voxora-synthetic-verification", synthetic: true },
  },
];

const ing = await fetch(`${BASE}/api/v1/ingest/events`, {
  method: "POST",
  headers: { authorization: `Bearer ${ingestKey}`, "content-type": "application/json" },
  body: JSON.stringify({ events: batch }),
});
const ingBody = await ing.json();
if (ing.status !== 202) throw new Error(`Expected 202 Accepted from ingest, got ${ing.status}: ${JSON.stringify(ingBody)}`);
const firstReceiptId = ingBody.receipts[0].id;

let receiptProcessed = false;
for (let i = 0; i < 20; i++) {
  const rc = await (
    await fetch(`${BASE}/api/v1/ingest/receipts/${firstReceiptId}`, {
      headers: { authorization: `Bearer ${ingestKey}` },
    })
  ).json();
  if (rc.status === "processed") {
    receiptProcessed = true;
    break;
  }
  await new Promise((r) => setTimeout(r, 1000));
}
if (!receiptProcessed) throw new Error("Ingested receipt did not transition to processed within 20s.");

console.log("[6/7] Verifying incident correlation, real Cloudflare Workers AI investigation, and streaming Copilot...");
const incs = (await req("GET", `/api/v1/organisations/${org.id}/incidents`)).json?.incidents ?? [];
const voxInc = incs.find((i) => i.application_id === voxApp.id);
if (!voxInc) throw new Error("Expected correlated Voxora incident after synthetic auth-anomaly sequence.");

const startInv = await req("POST", `/api/v1/organisations/${org.id}/incidents/${voxInc.id}/investigations`, {});
if (startInv.status !== 202) throw new Error("Investigation start failed: " + JSON.stringify(startInv.json));

let invReport = null;
for (let i = 0; i < 30; i++) {
  const check = await req("GET", `/api/v1/organisations/${org.id}/investigations/${startInv.json.id}`);
  if (check.json?.investigation?.status === "completed") {
    invReport = check.json.report;
    break;
  }
  if (["failed", "incomplete", "budget_exceeded"].includes(check.json?.investigation?.status)) {
    throw new Error("Hosted AI investigation ended with status: " + check.json.investigation.status);
  }
  await new Promise((r) => setTimeout(r, 1500));
}
if (!invReport) throw new Error("Timed out waiting for Cloudflare Workers AI investigation report.");

const thread = await req("POST", `/api/v1/organisations/${org.id}/copilot/threads`, {
  title: "Voxora Hosted Verification",
  scope_kind: "application",
  application_id: voxApp.id,
});
const copMsg = await req("POST", `/api/v1/organisations/${org.id}/copilot/threads/${thread.json.id}/messages`, {
  question: "Summarise detected threats and correlated evidence for Voxora.",
  stream: false,
});
if (copMsg.status !== 201) throw new Error("Hosted Copilot turn failed: " + JSON.stringify(copMsg.json));

console.log("\n[7/7] HOSTED_E2E_VERIFIED_PASS!");
console.log("  Public Ingest Endpoint:", `${BASE}/api/v1/ingest/events`);
console.log("  Voxora Application ID :", voxApp.id);
console.log("  Voxora Dev Env ID     :", devEnv.id);
console.log("  Correlated Incident ID:", voxInc.id);
console.log("  AI Provider / Model   :", copMsg.json.assistant_message.provider, "/", copMsg.json.assistant_message.model);
console.log("  Scoped Ingest Key Prefix:", cred.json.key_prefix, "(full key held only in memory; re-issue or store securely in Voxora dev env)");
