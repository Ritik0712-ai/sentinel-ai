import { loadEnv, runtimeDatabaseUrl } from "@sentinel/config";
import { createPool, pingDb } from "@sentinel/database";
import { buildApp } from "./app.js";
import { authPool, createAuth } from "./auth/auth.js";
import { smtpMailer } from "./auth/mailer.js";
import { startWorkspaceMaintenance } from "./operations/maintenance.js";
import { startEmbeddedWorker, type EmbeddedWorkerHandle } from "./embedded-worker.js";

const env = loadEnv();
const url = runtimeDatabaseUrl(env);
const pool = createPool(url, { max: env.DB_POOL_MAX });
if (env.APP_ENV === "hosted_beta") {
  await pool.query("select identity.configure_hosted_signup_capacity($1)", [env.HOSTED_MAX_ACCOUNTS]);
}
const mailer = smtpMailer(env, { pool });
const aPool = authPool(url, Math.max(2, Math.min(5, env.DB_POOL_MAX)));
const auth = createAuth(env, aPool, mailer);

let embeddedWorker: EmbeddedWorkerHandle | null = null;
let localMailTimer: NodeJS.Timeout | null = null;

if (env.EMBEDDED_WORKER_ENABLED) {
  embeddedWorker = startEmbeddedWorker(pool, mailer, {
    concurrency: env.WORKER_CONCURRENCY,
    maxBackoffMs: env.WORKER_IDLE_MAX_BACKOFF_MS,
  });
} else {
  // Local multi-process development mode: standalone @sentinel/worker runs outbox jobs; API drains queued alert emails.
  localMailTimer = setInterval(() => {
    mailer.flushQueued().catch(() => {});
  }, 2_000);
  localMailTimer.unref();
}

const app = buildApp({
  dbPing: () => pingDb(pool),
  identity: {
    pool,
    auth,
    mailer,
    baseUrl: env.PUBLIC_BASE_URL,
    env,
    onWorkQueued: () => embeddedWorker?.nudge(),
    getWorkerStatus: () =>
      embeddedWorker
        ? embeddedWorker.status()
        : { enabled: false, state: "external_process", processedTotal: 0 },
  },
});

const stopMaintenance = startWorkspaceMaintenance(pool, () => embeddedWorker?.nudge());
const stop = async () => {
  await stopMaintenance();
  if (localMailTimer) clearInterval(localMailTimer);
  if (embeddedWorker) await embeddedWorker.stop();
  await app.close();
  await pool.end();
  await aPool.end();
  process.exit(0);
};
process.on("SIGTERM", stop);
process.on("SIGINT", stop);

await app.listen({ port: env.API_PORT, host: env.API_HOST });
console.log(
  `api listening on ${env.API_HOST}:${env.API_PORT} | profile=${env.APP_ENV} | ai=${env.AI_PROVIDER} | mail=${env.MAIL_PROVIDER} (configured=${mailer.isConfigured()}) | embeddedWorker=${env.EMBEDDED_WORKER_ENABLED} | responseExec=${env.RESPONSE_EXECUTION_ENABLED}`,
);
