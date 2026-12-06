import { randomUUID } from "node:crypto";
import Fastify from "fastify";

export interface DemoSession { id: string; userId: string; active: boolean; revokedAt?: string }

export function buildDemoApp(adapterSecret: string) {
  const app = Fastify({ logger: false });
  const sessions = new Map<string, DemoSession>();
  const idempotency = new Map<string, { ref: string; sessionId: string }>();

  app.post("/demo/login", async (req) => {
    const body = (req.body ?? {}) as { userId?: string; sessionId?: string };
    const id = body.sessionId ?? `demo-sess-${randomUUID()}`;
    const s: DemoSession = { id, userId: body.userId ?? "demo-user", active: true };
    sessions.set(id, s);
    return s;
  });

  app.get("/demo/protected", async (req, reply) => {
    const sid = req.headers["x-demo-session"] as string | undefined;
    const s = sid ? sessions.get(sid) : undefined;
    if (!s || !s.active) return reply.code(401).send({ error: "session_revoked" });
    return { ok: true, userId: s.userId };
  });

  // Authorised Sentinel response adapter endpoints (idempotent revoke + read-only verification)
  app.post("/sentinel/sessions/:id/revoke", async (req, reply) => {
    if (req.headers["x-sentinel-adapter-secret"] !== adapterSecret) return reply.code(401).send({ error: "unauthorized" });
    const id = (req.params as { id: string }).id;
    const idem = req.headers["idempotency-key"] as string | undefined;
    if (idem && idempotency.has(idem)) return idempotency.get(idem);
    const s = sessions.get(id);
    if (!s) return reply.code(404).send({ error: "not_found" });
    s.active = false;
    s.revokedAt = new Date().toISOString();
    const res = { ref: `demo-rev-${id}`, sessionId: id, active: false };
    if (idem) idempotency.set(idem, res);
    return res;
  });

  app.get("/sentinel/sessions/:id", async (req, reply) => {
    if (req.headers["x-sentinel-adapter-secret"] !== adapterSecret) return reply.code(401).send({ error: "unauthorized" });
    const s = sessions.get((req.params as { id: string }).id);
    if (!s) return reply.code(404).send({ error: "not_found" });
    return { sessionId: s.id, active: s.active, revokedAt: s.revokedAt ?? null };
  });

  return { app, sessions };
}
