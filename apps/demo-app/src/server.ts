import { buildDemoApp } from "./index.js";

const port = Number(process.env.DEMO_APP_PORT ?? 4010);
const host = process.env.DEMO_APP_HOST ?? "127.0.0.1";
const secret = process.env.DEMO_APP_SECRET ?? "demo-adapter-secret-dev-only";
const { app } = buildDemoApp(secret);

const stop = async () => { await app.close(); process.exit(0); };
process.on("SIGTERM", stop); process.on("SIGINT", stop);
await app.listen({ port, host });
console.log(`demo-app listening on ${host}:${port}`);
