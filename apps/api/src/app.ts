import Fastify from "fastify";

export interface Deps { dbPing: () => Promise<boolean> }

export function buildApp(deps: Deps) {
  const app = Fastify({ logger: false });
  app.get("/healthz", async () => ({ status: "ok" }));
  app.get("/readyz", async (_req, reply) => {
    const db = await deps.dbPing();
    return reply.code(db ? 200 : 503).send({ status: db ? "ready" : "unavailable", db });
  });
  return app;
}
