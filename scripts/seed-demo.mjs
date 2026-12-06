import { createHmac } from "node:crypto";
import { SentinelClient } from "../packages/sdk/dist/index.js";

const WEB = "http://localhost:3000";
const API = "http://localhost:4000";
const MAILPIT = "http://localhost:8025";
const DEMO_APP = "http://localhost:4010";
const PW = "SentinelDemoPassphrase!2026";
const OWNER_EMAIL = "owner@demo.sentinel.local";
const ANALYST_EMAIL = "analyst@demo.sentinel.local";

function b32decode(s) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = "";
  for (const ch of s.replace(/=+$/, "").toUpperCase()) bits += A.indexOf(ch).toString(2).padStart(5, "0");
  const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
function totp(secret) {
  const ctr = Buffer.alloc(8); ctr.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = createHmac("sha1", b32decode(secret)).update(ctr).digest();
  const o = h[h.length - 1] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000)).padStart(6, "0");
}
async function mailTo(email, subjectPart) {
  for (let i = 0; i < 40; i++) {
    const r = await fetch(`${MAILPIT}/api/v1/search?query=${encodeURIComponent(`to:${email} subject:"${subjectPart}"`)}`);
    const j = await r.json();
    if (j.messages?.[0]) {
      const m = await (await fetch(`${MAILPIT}/api/v1/message/${j.messages[0].ID}`)).json();
      return m.Text;
    }
    await new Promise((x) => setTimeout(x, 200));
  }
  throw new Error(`No mail to ${email}`);
}

class HttpClient {
  cookie = "";
  async req(method, path, body) {
    const r = await fetch(`${API}${path}`, {
      method,
      headers: {
        origin: WEB,
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
        ...(this.cookie ? { cookie: this.cookie } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      redirect: "manual",
    });
    const sc = r.headers.getSetCookie?.() ?? [];
    if (sc.length) {
      const jar = new Map(this.cookie.split("; ").filter(Boolean).map((p) => [p.split("=")[0], p]));
      for (const c of sc) { const kv = c.split(";")[0]; jar.set(kv.split("=")[0], kv); }
      this.cookie = [...jar.values()].join("; ");
    }
    let data = null;
    try { data = await r.json(); } catch {}
    return { status: r.status, data };
  }
}

async function signUpAndVerify(name, email) {
  const c = new HttpClient();
  const su = await c.req("POST", "/api/auth/sign-up/email", { name, email, password: PW });
  if (su.status === 200) {
    const text = await mailTo(email, "Verify");
    const link = new URL(text.match(/https?:\/\/\S+/)[0]);
    await c.req("GET", link.pathname + link.search);
  }
  const si = await c.req("POST", "/api/auth/sign-in/email", { email, password: PW });
  if (si.status !== 200) throw new Error(`Signin failed for ${email}: ${JSON.stringify(si)}`);
  return c;
}

const owner = await signUpAndVerify("Demo Owner", OWNER_EMAIL);
const en = await owner.req("POST", "/api/auth/two-factor/enable", { password: PW });
const totpSecret = new URL(en.data.totpURI).searchParams.get("secret");
await owner.req("POST", "/api/auth/two-factor/verify-totp", { code: totp(totpSecret) });

const slug = "synthetic-demo-" + Date.now().toString(36).slice(-4);
const org = await owner.req("POST", "/api/v1/organisations", { name: "[Synthetic Demo] Acme SaaS", slug });
const orgId = org.data.id;

// Invite & accept analyst
const analyst = await signUpAndVerify("Demo Analyst", ANALYST_EMAIL);
await owner.req("POST", `/api/v1/organisations/${orgId}/invitations`, { email: ANALYST_EMAIL, role: "analyst" });
const invLink = (await mailTo(ANALYST_EMAIL, "invited")).match(/https?:\/\/\S+/)[0];
await analyst.req("POST", "/api/v1/invitations/accept", { token: invLink.split("/").pop() });

// App, Env, Context, Integration, Credential, Policy, Playbook
const app = await owner.req("POST", `/api/v1/organisations/${orgId}/applications`, { name: "Acme Customer API", criticality: "critical" });
const appId = app.data.id;
const env = await owner.req("POST", `/api/v1/organisations/${orgId}/applications/${appId}/environments`, { name: "production", type: "production" });
const envId = env.data.id;
await owner.req("PUT", `/api/v1/organisations/${orgId}/applications/${appId}/context`, {
  environment_id: envId, approved_ips: ["10.0.0.1"], known_actors: ["deploy-bot"], sensitive_resources: ["billing-export"],
});
const integ = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations`, {
  application_id: appId, environment_id: envId, name: "Acme Node SDK", source_type: "typescript_sdk",
});
await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(totpSecret) });
const cred = await owner.req("POST", `/api/v1/organisations/${orgId}/integrations/${integ.data.id}/credentials`, {});
await owner.req("POST", `/api/v1/organisations/${orgId}/policies`, { name: "Demo Response Policy", allowed_actions: ["session.revoke"] });

const doc = await owner.req("POST", `/api/v1/organisations/${orgId}/knowledge/documents`, {
  title: "Account Takeover & Bulk Export Playbook", source_type: "playbook",
  content: "When repeated authentication failures are followed by login from an unapproved IP and a bulk export, treat as suspected account takeover and propose session.revoke.",
});
await owner.req("POST", `/api/v1/organisations/${orgId}/knowledge/documents/${doc.data.id}/approve`, {});

// Create a live session on demo-app
const demoSess = await (await fetch(`${DEMO_APP}/demo/login`, {
  method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ userId: "alice.compromised" }),
})).json();

// Send realistic synthetic events through real @sentinel/sdk
const sdk = new SentinelClient({ endpoint: API, apiKey: cred.data.token });
const now = Date.now();
const batch = [];
for (let i = 0; i < 5; i++) {
  batch.push({ event_id: `demo-fail-${i}-${now}`, occurred_at: new Date(now - (10 - i) * 1000).toISOString(), type: "authentication.failure", outcome: "failure", actor: { id: "alice.compromised", type: "user" }, resource: { id: "/login", type: "endpoint" } });
}
batch.push({ event_id: `demo-ok-${now}`, occurred_at: new Date(now - 3000).toISOString(), type: "authentication.success", outcome: "success", actor: { id: "alice.compromised", type: "user" }, attributes: { ip: "203.0.113.42" } });
batch.push({ event_id: `demo-exp-${now}`, occurred_at: new Date(now - 1000).toISOString(), type: "resource.bulk_export", outcome: "success", actor: { id: "alice.compromised", type: "user" }, resource: { id: "billing-export", type: "dataset" } });
await sdk.sendBatch(batch);

// Wait for worker to correlate incident
let incId = null;
for (let i = 0; i < 40; i++) {
  const r = await owner.req("GET", `/api/v1/organisations/${orgId}/incidents`);
  if (r.data?.incidents?.[0]) { incId = r.data.incidents[0].id; break; }
  await new Promise((x) => setTimeout(x, 300));
}
if (!incId) throw new Error("Worker did not correlate incident in time");

// Trigger real Ollama investigation
const inv = await owner.req("POST", `/api/v1/organisations/${orgId}/incidents/${incId}/investigations`, {});
for (let i = 0; i < 60; i++) {
  const det = await owner.req("GET", `/api/v1/organisations/${orgId}/investigations/${inv.data.id}`);
  if (["completed", "incomplete", "failed"].includes(det.data?.investigation?.status)) break;
  await new Promise((x) => setTimeout(x, 500));
}

// Analyst proposes session.revoke targeting the live demo-app session (pending owner approval)
await analyst.req("POST", `/api/v1/organisations/${orgId}/responses`, {
  incident_id: incId, action: "session.revoke", target_type: "demo_session", target_id: demoSess.id,
});

console.log(JSON.stringify({
  orgId, incId, demoSessionId: demoSess.id,
  ownerEmail: OWNER_EMAIL, analystEmail: ANALYST_EMAIL, password: PW, totpSecret,
  backupCodes: en.data.backupCodes,
}, null, 2));
