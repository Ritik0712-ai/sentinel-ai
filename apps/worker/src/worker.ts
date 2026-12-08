import { loadEnv, runtimeDatabaseUrl } from "@sentinel/config";
import { createPool } from "@sentinel/database";
import { processNextJob } from "./processor.js";

const env = loadEnv();
const pool = createPool(runtimeDatabaseUrl(env));
let stopping = false;
const stop = async () => { stopping = true; await pool.end(); process.exit(0); };
process.on("SIGTERM", stop); process.on("SIGINT", stop);

console.log("worker started");
while (!stopping) {
  try {
    const worked = await processNextJob(pool);
    if (!worked) await new Promise((r) => setTimeout(r, 500));
  } catch (e) {
    console.error("worker error", e);
    await new Promise((r) => setTimeout(r, 1000));
  }
}
