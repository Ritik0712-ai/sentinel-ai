import { loadEnv } from "@sentinel/config";
import { createPool, pingDb } from "@sentinel/database";
import { buildApp } from "./app.js";

const env = loadEnv();
const pool = createPool(env.DATABASE_URL);
const app = buildApp({ dbPing: () => pingDb(pool) });
const stop = async () => { await app.close(); await pool.end(); process.exit(0); };
process.on("SIGTERM", stop); process.on("SIGINT", stop);
await app.listen({ port: env.API_PORT, host: env.API_HOST });
console.log(`api listening on ${env.API_HOST}:${env.API_PORT}`);
