import { loadEnv } from "@sentinel/config";
import { createPool, pingDb } from "@sentinel/database";
import { buildApp } from "./app.js";
import { authPool, createAuth } from "./auth/auth.js";
import { smtpMailer } from "./auth/mailer.js";

const env = loadEnv();
const url = env.APP_DATABASE_URL ?? env.DATABASE_URL;
const pool = createPool(url);
const mailer = smtpMailer(env);
const aPool = authPool(url);
const auth = createAuth(env, aPool, mailer);
const app = buildApp({ dbPing: () => pingDb(pool), identity: { pool, auth, mailer, baseUrl: env.PUBLIC_BASE_URL } });
const stop = async () => { await app.close(); await pool.end(); await aPool.end(); process.exit(0); };
process.on("SIGTERM", stop); process.on("SIGINT", stop);
await app.listen({ port: env.API_PORT, host: env.API_HOST });
console.log(`api listening on ${env.API_HOST}:${env.API_PORT}`);
