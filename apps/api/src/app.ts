import Fastify from "fastify";
import type { Auth } from "./auth/auth.js";
import type { Mailer } from "./auth/mailer.js";
import type { Env } from "@sentinel/config";
import type pg from "pg";
import { AppError } from "./errors.js";
import { mountAuth } from "./auth/plugin.js";
import { registerOrgRoutes } from "./org/routes.js";
import type { SecurityPolicy } from "./org/security.js";

export interface Deps {
  dbPing: () => Promise<boolean>;
  identity?: {
    pool: pg.Pool;
    auth: Auth;
    mailer: Mailer;
    baseUrl: string;
    env?: Env;
    onWorkQueued?: () => void;
    getWorkerStatus?: () => { enabled: boolean; state: string; processedTotal: number };
    policy?: SecurityPolicy;
  };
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

  // Security & cache-hygiene headers on every API response (SEC-02).
  app.addHook("onSend", async (req, reply, payload) => {
    if (!reply.hasHeader("x-content-type-options")) reply.header("x-content-type-options", "nosniff");
    if (!reply.hasHeader("x-frame-options")) reply.header("x-frame-options", "DENY");
    if (!reply.hasHeader("referrer-policy")) reply.header("referrer-policy", "no-referrer");
    if (req.url.startsWith("/api/v1/") || req.url.startsWith("/api/auth/")) {
      if (!reply.hasHeader("cache-control")) {
        reply.header("cache-control", "no-store, no-cache, must-revalidate, private");
        reply.header("pragma", "no-cache");
      }
    }
    return payload;
  });

  app.setErrorHandler((err: Error & { statusCode?: number }, req, reply) => {
    if (err instanceof AppError) {
      return reply.code(err.status).send({ error: { code: err.code, message: err.message, request_id: req.id, details: err.details ?? [] } });
    }
    const status = err.statusCode && err.statusCode < 500 ? err.statusCode : 500;
    if (status === 500) {
      const rawCode = (err as { code?: unknown }).code;
      const code = typeof rawCode === "string" && /^[A-Z0-9_]{2,40}$/.test(rawCode) ? rawCode : undefined;
      console.error(JSON.stringify({ event: "api_error", requestId: req.id, method: req.method, route: req.routeOptions.url, code }));
    }
    return reply.code(status).send({ error: { code: status === 500 ? "internal" : "bad_request", message: status === 500 ? "Internal error" : "Bad request", request_id: req.id, details: [] } });
  });
  app.setNotFoundHandler((req, reply) => reply.code(404).send({ error: { code: "not_found", message: "Not found", request_id: req.id, details: [] } }));

  app.route({ method: "GET", url: "/healthz", config: { access: "public" }, handler: async () => ({ status: "ok" }) });
  app.route({ method: "GET", url: "/readyz", config: { access: "public" }, handler: async (_req, reply) => {
    const db = await deps.dbPing();
    const env = deps.identity?.env;
    const worker = deps.identity?.getWorkerStatus?.();
    return reply.code(db ? 200 : 503).send({
      status: db ? "ready" : "unavailable",
      db,
      profile: env?.APP_ENV ?? "development",
      ai_provider: env?.AI_PROVIDER ?? "ollama",
      mail_provider: deps.identity?.mailer.provider ?? "smtp",
      mail_configured: deps.identity?.mailer.isConfigured() ?? false,
      embedded_worker: worker ?? { enabled: false, state: "external" },
      response_execution_enabled: env?.RESPONSE_EXECUTION_ENABLED ?? true,
    });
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
