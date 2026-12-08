import Fastify from "fastify";
import type { Auth } from "./auth/auth.js";
import type { Mailer } from "./auth/mailer.js";
import type pg from "pg";
import { AppError } from "./errors.js";
import { mountAuth } from "./auth/plugin.js";
import { registerOrgRoutes } from "./org/routes.js";
import type { SecurityPolicy } from "./org/security.js";

export interface Deps {
  dbPing: () => Promise<boolean>;
  identity?: { pool: pg.Pool; auth: Auth; mailer: Mailer; baseUrl: string; policy?: SecurityPolicy };
}

export function buildApp(deps: Deps) {
  const app = Fastify({ logger: false, genReqId: () => crypto.randomUUID(), bodyLimit: 1024 * 1024 });

  // Default-deny: every route must declare access (public | session | capability).
  const unclassified: string[] = [];
  app.addHook("onRoute", (r) => {
    const a = (r.config as { access?: string } | undefined)?.access;
    if (!a) unclassified.push(`${String(r.method)} ${r.url}`);
  });
  app.decorate("unclassifiedRoutes", unclassified);

  app.setErrorHandler((err: Error & { statusCode?: number }, req, reply) => {
    if (err instanceof AppError) {
      return reply.code(err.status).send({ error: { code: err.code, message: err.message, request_id: req.id, details: err.details ?? [] } });
    }
    const status = err.statusCode && err.statusCode < 500 ? err.statusCode : 500;
    return reply.code(status).send({ error: { code: status === 500 ? "internal" : "bad_request", message: status === 500 ? "Internal error" : "Bad request", request_id: req.id, details: [] } });
  });
  app.setNotFoundHandler((req, reply) => reply.code(404).send({ error: { code: "not_found", message: "Not found", request_id: req.id, details: [] } }));

  app.route({ method: "GET", url: "/healthz", config: { access: "public" }, handler: async () => ({ status: "ok" }) });
  app.route({ method: "GET", url: "/readyz", config: { access: "public" }, handler: async (_req, reply) => {
    const db = await deps.dbPing();
    return reply.code(db ? 200 : 503).send({ status: db ? "ready" : "unavailable", db });
  } });

  if (deps.identity) {
    mountAuth(app, deps.identity.auth, deps.identity.baseUrl, {
      pool: deps.identity.pool,
      mailer: deps.identity.mailer,
    });
    registerOrgRoutes(app, deps.identity);
  }
  return app;
}

declare module "fastify" { interface FastifyInstance { unclassifiedRoutes: string[] } }
