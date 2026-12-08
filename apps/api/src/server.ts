import { loadEnv } from "@sentinel/config";
import { createPool, pingDb } from "@sentinel/database";
import { buildApp } from "./app.js";
import { authPool, createAuth } from "./auth/auth.js";
import { smtpMailer } from "./auth/mailer.js";

const env = loadEnv();
const url = env.APP_DATABASE_URL ?? env.DATABASE_URL;
const pool = createPool(url);
const mailer = smtpMailer(env, { pool });
const aPool = authPool(url);
const auth = createAuth(env, aPool, mailer);
const app = buildApp({ dbPing: () => pingDb(pool), identity: { pool, auth, mailer, baseUrl: env.PUBLIC_BASE_URL } });

const flushTimer = setInterval(() => {
  mailer.flushQueued().catch(() => {});
}, 2_000);
flushTimer.unref();

const stop = async () => {
  clearInterval(flushTimer);
  await app.close();
  await pool.end();
  await aPool.end();
  process.exit(0);
};
process.on("SIGTERM", stop);
process.on("SIGINT", stop);

await app.listen({ port: env.API_PORT, host: env.API_HOST });
console.log(
  `api listening on ${env.API_HOST}:${env.API_PORT} | mail provider=${env.MAIL_PROVIDER} host=${env.SMTP_HOST}:${env.SMTP_PORT} secure=${env.SMTP_SECURE} configured=${mailer.isConfigured()}`,
);
