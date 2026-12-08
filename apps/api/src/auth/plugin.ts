import type { FastifyInstance, FastifyRequest } from "fastify";
import type pg from "pg";
import type { Auth } from "./auth.js";
import type { Mailer } from "./mailer.js";
import { withTenant } from "../db.js";
import { AppError } from "../errors.js";
import * as sec from "../org/security.js";
import { sendAccountSecurityEmail } from "../mail/notifications.js";

export function toHeaders(req: FastifyRequest): Headers {
  const h = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (Array.isArray(v)) v.forEach((x) => h.append(k, x));
    else if (v !== undefined) h.set(k, v);
  }
  return h;
}

export interface MountAuthExtra {
  pool?: pg.Pool;
  mailer?: Mailer;
}

/** Mounts Better Auth at /api/auth/* (Fastify -> Web Request bridge) with MFA step-up guards & no-store secret hygiene. */
export function mountAuth(app: FastifyInstance, auth: Auth, baseUrl: string, extra: MountAuthExtra = {}) {
  app.route({
    method: ["GET", "POST"],
    url: "/api/auth/*",
    config: { access: "public" },
    handler: async (req, reply) => {
      const url = new URL(req.url, baseUrl);
      const path = url.pathname;
      const isTwoFactorPath = path.startsWith("/api/auth/two-factor/");

      if (isTwoFactorPath) {
        reply.header("cache-control", "no-store, no-cache, must-revalidate, private");
        reply.header("pragma", "no-cache");
      }

      let preUser: SessionUser | null = null;
      if (
        req.method === "POST" &&
        (path === "/api/auth/two-factor/disable" ||
          path === "/api/auth/two-factor/generate-backup-codes" ||
          path === "/api/auth/two-factor/verify-totp")
      ) {
        preUser = await getSessionUser(auth, req).catch(() => null);
      }

      // Enforce second-factor step-up before allowing MFA disable or recovery-code regeneration.
      if (
        req.method === "POST" &&
        (path === "/api/auth/two-factor/disable" || path === "/api/auth/two-factor/generate-backup-codes")
      ) {
        if (!preUser) throw new AppError(401, "unauthenticated", "Authentication required");
        if (preUser.twoFactorEnabled && extra.pool) {
          await withTenant(extra.pool, { userId: preUser.id }, (cl) =>
            sec.requireStepUp(cl, preUser!.id, preUser!.sessionId),
          );
        }
      }

      const hasBody = req.method !== "GET" && req.body !== undefined;
      const res = await auth.handler(
        new Request(url, {
          method: req.method,
          headers: toHeaders(req),
          body: hasBody ? JSON.stringify(req.body) : undefined,
        }),
      );
      reply.status(res.status);
      res.headers.forEach((v, k) => {
        if (k.toLowerCase() !== "set-cookie") reply.header(k, v);
      });
      const cookies = res.headers.getSetCookie();
      if (cookies.length) reply.header("set-cookie", cookies);
      if (isTwoFactorPath) {
        reply.header("cache-control", "no-store, no-cache, must-revalidate, private");
      }

      // Send non-sensitive account security notifications on MFA lifecycle transitions (never log secrets/codes).
      if (res.status === 200 && preUser && extra.pool && extra.mailer) {
        const secUrl = `${baseUrl}/account/security`;
        const minuteKey = new Date().toISOString().slice(0, 16);
        if (path === "/api/auth/two-factor/verify-totp" && !preUser.twoFactorEnabled) {
          void sendAccountSecurityEmail(extra.pool, extra.mailer, {
            userId: preUser.id,
            email: preUser.email,
            eventTitle: "Two-Factor Authentication Enabled",
            summary: "TOTP two-factor authentication was verified and enabled on your Sentinel AI account.",
            url: secUrl,
            dedupeKey: `sec:2fa_enabled:${preUser.id}:${minuteKey}`,
          });
        } else if (path === "/api/auth/two-factor/disable") {
          void sendAccountSecurityEmail(extra.pool, extra.mailer, {
            userId: preUser.id,
            email: preUser.email,
            eventTitle: "Two-Factor Authentication Disabled",
            summary: "Two-factor authentication was disabled on your Sentinel AI account after password and second-factor verification.",
            url: secUrl,
            dedupeKey: `sec:2fa_disabled:${preUser.id}:${minuteKey}`,
          });
        } else if (path === "/api/auth/two-factor/generate-backup-codes") {
          void sendAccountSecurityEmail(extra.pool, extra.mailer, {
            userId: preUser.id,
            email: preUser.email,
            eventTitle: "Two-Factor Recovery Codes Regenerated",
            summary: "A fresh set of single-use two-factor recovery codes was generated for your account, invalidating previous codes.",
            url: secUrl,
            dedupeKey: `sec:2fa_recovery_regen:${preUser.id}:${minuteKey}`,
          });
        }
      }

      return reply.send(Buffer.from(await res.arrayBuffer()));
    },
  });
}

export interface SessionUser {
  id: string;
  email: string;
  emailVerified: boolean;
  twoFactorEnabled: boolean;
  sessionId: string;
  sessionCreatedAt: Date;
}

export async function getSessionUser(auth: Auth, req: FastifyRequest): Promise<SessionUser | null> {
  const s = await auth.api.getSession({ headers: toHeaders(req) });
  if (!s) return null;
  const u = s.user as unknown as SessionUser;
  if (!u.emailVerified) return null;
  return {
    id: u.id,
    email: u.email,
    emailVerified: u.emailVerified,
    twoFactorEnabled: !!u.twoFactorEnabled,
    sessionId: s.session.id,
    sessionCreatedAt: new Date(s.session.createdAt),
  };
}
