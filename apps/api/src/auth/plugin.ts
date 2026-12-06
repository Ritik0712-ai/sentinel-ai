import type { FastifyInstance, FastifyRequest } from "fastify";
import type { Auth } from "./auth.js";

export function toHeaders(req: FastifyRequest): Headers {
  const h = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (Array.isArray(v)) v.forEach((x) => h.append(k, x)); else if (v !== undefined) h.set(k, v);
  }
  return h;
}

/** Mounts Better Auth at /api/auth/* (Fastify -> Web Request bridge). */
export function mountAuth(app: FastifyInstance, auth: Auth, baseUrl: string) {
  app.route({
    method: ["GET", "POST"],
    url: "/api/auth/*",
    config: { access: "public" },
    handler: async (req, reply) => {
      const url = new URL(req.url, baseUrl);
      const hasBody = req.method !== "GET" && req.body !== undefined;
      const res = await auth.handler(new Request(url, {
        method: req.method, headers: toHeaders(req), body: hasBody ? JSON.stringify(req.body) : undefined,
      }));
      reply.status(res.status);
      res.headers.forEach((v, k) => { if (k.toLowerCase() !== "set-cookie") reply.header(k, v); });
      const cookies = res.headers.getSetCookie();
      if (cookies.length) reply.header("set-cookie", cookies);
      return reply.send(Buffer.from(await res.arrayBuffer()));
    },
  });
}

export interface SessionUser { id: string; email: string; emailVerified: boolean; twoFactorEnabled: boolean; sessionId: string; sessionCreatedAt: Date }

export async function getSessionUser(auth: Auth, req: FastifyRequest): Promise<SessionUser | null> {
  const s = await auth.api.getSession({ headers: toHeaders(req) });
  if (!s) return null;
  const u = s.user as unknown as SessionUser;
  if (!u.emailVerified) return null;
  return { id: u.id, email: u.email, emailVerified: u.emailVerified, twoFactorEnabled: !!u.twoFactorEnabled, sessionId: s.session.id, sessionCreatedAt: new Date(s.session.createdAt) };
}
