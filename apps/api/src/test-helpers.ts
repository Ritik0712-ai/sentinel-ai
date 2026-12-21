import { createHmac, randomBytes } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { loadEnv, runtimeDatabaseUrl } from "@sentinel/config";
import { createPool } from "@sentinel/database";
import { buildApp } from "./app.js";
import { authPool, createAuth } from "./auth/auth.js";
import type { Mailer } from "./auth/mailer.js";
import { smtpMailer } from "./auth/mailer.js";
import type { SecurityPolicy } from "./org/security.js";

export const ORIGIN = "http://localhost:3000";
export const MAILPIT = process.env.MAILPIT_HTTP_URL ?? "http://localhost:8025";
export const GOOD_PW = "correct horse battery staple 42";

export function testEnv() {
  return loadEnv({
    ...process.env,
    PUBLIC_BASE_URL: ORIGIN,
    TRUSTED_PROXY: "true",
    DATABASE_URL: process.env.DATABASE_URL,
    APP_DATABASE_URL: process.env.APP_DATABASE_URL ?? process.env.DATABASE_URL,
    // Strictly isolate automated tests & CI from real external SMTP delivery (never touch Gmail in tests).
    MAIL_PROVIDER: "mailpit",
    SMTP_HOST: process.env.MAILPIT_SMTP_HOST ?? "127.0.0.1",
    SMTP_PORT: process.env.MAILPIT_SMTP_PORT ?? "1025",
    SMTP_SECURE: "false",
    SMTP_USER: undefined,
    SMTP_PASS: undefined,
    MAIL_FROM: "Sentinel AI <no-reply@sentinel.local>",
  });
}

export function makeApp(policy?: SecurityPolicy) {
  const env = testEnv();
  const url = runtimeDatabaseUrl(env);
  const pool = createPool(url);
  const aPool = authPool(url);
  const mailer: Mailer = smtpMailer(env, { pool });
  const auth = createAuth(env, aPool, mailer);
  const app = buildApp({ dbPing: async () => true, identity: { pool, auth, mailer, baseUrl: ORIGIN, env, policy } });
  return { app, pool, mailer, env, close: async () => { await app.close(); await pool.end(); await aPool.end(); } };
}

let ipN = Math.floor(Math.random() * 200) + 20;
const nextIp = () => `10.${Math.floor(Math.random() * 250)}.${ipN++ % 250}.${Math.floor(Math.random() * 250)}`;

export class Client {
  cookie = ""; ip = nextIp();
  constructor(public app: FastifyInstance, public email: string) {}
  async req(method: string, url: string, body?: unknown, extra: Record<string, string> = {}) {
    const r = await this.app.inject({
      method: method as never, url, payload: body as never,
      headers: { origin: ORIGIN, "x-forwarded-for": this.ip, ...(this.cookie ? { cookie: this.cookie } : {}), ...extra },
    });
    const sc = r.headers["set-cookie"];
    if (sc) {
      const arr = Array.isArray(sc) ? sc : [sc];
      const jar = new Map(this.cookie.split("; ").filter(Boolean).map((p) => [p.split("=")[0]!, p] as const));
      for (const c of arr) { const kv = c.split(";")[0]!; jar.set(kv.split("=")[0]!, kv); }
      this.cookie = [...jar.values()].join("; ");
    }
    return { status: r.statusCode, json: (() => { try { return r.json(); } catch { return undefined; } })(), headers: r.headers };
  }
}

export async function mailMessageTo(email: string, subjectPart: string): Promise<{ Text: string; HTML: string; Subject: string }> {
  for (let i = 0; i < 40; i++) {
    const r = await fetch(`${MAILPIT}/api/v1/search?query=${encodeURIComponent(`to:${email} subject:"${subjectPart}"`)}`);
    const j = (await r.json()) as { messages?: { ID: string }[] };
    if (j.messages?.[0]) {
      return (await (await fetch(`${MAILPIT}/api/v1/message/${j.messages[0].ID}`)).json()) as {
        Text: string;
        HTML: string;
        Subject: string;
      };
    }
    await new Promise((x) => setTimeout(x, 150));
  }
  throw new Error(`no mail to ${email} (${subjectPart})`);
}

async function mailTo(email: string, subjectPart: string): Promise<string> {
  return (await mailMessageTo(email, subjectPart)).Text;
}
export const linkIn = (text: string) => text.match(/https?:\/\/\S+/)![0];

export async function signUpVerified(app: FastifyInstance, tag: string): Promise<Client> {
  const email = `${tag.toLowerCase()}-${randomBytes(4).toString("hex")}@example.test`;
  const c = new Client(app, email);
  const su = await c.req("POST", "/api/auth/sign-up/email", { name: tag, email, password: GOOD_PW });
  if (su.status !== 200) throw new Error("signup failed " + JSON.stringify(su.json));
  const link = new URL(linkIn(await mailTo(email, "Verify")));
  await c.req("GET", link.pathname + link.search);
  const si = await c.req("POST", "/api/auth/sign-in/email", { email, password: GOOD_PW });
  if (si.status !== 200) throw new Error("signin failed " + JSON.stringify(si.json));
  return c;
}

function b32decode(s: string): Buffer {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = ""; 
  for (const ch of s.replace(/=+$/, "").toUpperCase()) bits += A.indexOf(ch).toString(2).padStart(5, "0");
  const out: number[] = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
export function totp(secretB32: string, t = Date.now()): string {
  const ctr = Buffer.alloc(8); ctr.writeBigUInt64BE(BigInt(Math.floor(t / 30000)));
  const h = createHmac("sha1", b32decode(secretB32)).update(ctr).digest();
  const o = h[h.length - 1]! & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000)).padStart(6, "0");
}

export async function enrolTotp(c: Client): Promise<{ secret: string; backupCodes: string[] }> {
  const en = await c.req("POST", "/api/auth/two-factor/enable", { password: GOOD_PW });
  if (en.status !== 200) throw new Error("2fa enable " + JSON.stringify(en.json));
  const secret = new URL(en.json.totpURI).searchParams.get("secret")!;
  let v = await c.req("POST", "/api/auth/two-factor/verify-totp", { code: totp(secret) });
  if (v.status !== 200) {
    // Retry once if the call straddled a 30-second TOTP step boundary
    v = await c.req("POST", "/api/auth/two-factor/verify-totp", { code: totp(secret, Date.now()) });
  }
  if (v.status !== 200) throw new Error("2fa verify " + JSON.stringify(v.json));
  return { secret, backupCodes: en.json.backupCodes ?? [] };
}
export async function stepUpTotp(c: Client, secret: string): Promise<void> {
  let r = await c.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) });
  if (r.status !== 200) {
    // Retry once if the call straddled a 30-second TOTP step boundary
    r = await c.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret, Date.now()) });
  }
  if (r.status !== 200) throw new Error("step-up failed " + JSON.stringify(r.json));
}

export { mailTo };
