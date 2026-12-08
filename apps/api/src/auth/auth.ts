import { betterAuth } from "better-auth";
import { twoFactor } from "better-auth/plugins";
import { APIError, createAuthMiddleware } from "better-auth/api";
import type pg from "pg";
import type { Env } from "@sentinel/config";
import { createPool } from "@sentinel/database";
import { MailDeliveryError, type Mailer } from "./mailer.js";
import { isBlockedPassword } from "./passwords.js";

/**
 * Pool for Better Auth (`identity` schema).
 * Note: `sentinel_app` already has `ALTER ROLE sentinel_app SET search_path = core, identity, public` from migration 0002,
 * and Neon's PgBouncer (`-pooler`) rejects startup `-c search_path` packets (08P01). We only send `-c search_path` when
 * connecting directly as a non-`sentinel_app` role (such as local test fallback using `DATABASE_URL`).
 */
export function authPool(url: string, max = 5): pg.Pool {
  const parsed = new URL(url);
  const role = decodeURIComponent(parsed.username);
  const isPooler = parsed.hostname.includes("-pooler.");
  const needsStartupSearchPath = role !== "sentinel_app" && !isPooler;
  return createPool(url, {
    max,
    ...(needsStartupSearchPath ? { options: "-c search_path=identity,public" } : {}),
  });
}

function toAuthMailError(err: unknown): never {
  if (err instanceof MailDeliveryError) {
    throw new APIError("SERVICE_UNAVAILABLE", { message: err.safeMessage });
  }
  throw new APIError("SERVICE_UNAVAILABLE", { message: "Email delivery service is temporarily unavailable." });
}

export function resolveTrustedOrigins(env: Pick<Env, "PUBLIC_BASE_URL" | "EXTRA_TRUSTED_ORIGINS">): string[] {
  const origins = new Set<string>([new URL(env.PUBLIC_BASE_URL).origin]);
  if (env.EXTRA_TRUSTED_ORIGINS) {
    for (const raw of env.EXTRA_TRUSTED_ORIGINS.split(",")) {
      const trimmed = raw.trim();
      if (!trimmed) continue;
      try {
        origins.add(new URL(trimmed).origin);
      } catch {
        /* ignore malformed extra origin */
      }
    }
  }
  return [...origins];
}

export function authOptions(env: Env, pool: pg.Pool, mailer: Mailer) {
  const base = env.PUBLIC_BASE_URL;
  const trustedOrigins = resolveTrustedOrigins(env);
  const allowlist = new Set(
    (env.REGISTRATION_ALLOWED_EMAILS ?? "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );

  return {
    appName: "Sentinel AI",
    baseURL: base,
    basePath: "/api/auth",
    secret: env.AUTH_SECRET,
    trustedOrigins,
    database: pool,
    emailAndPassword: {
      enabled: true,
      requireEmailVerification: true,
      minPasswordLength: 15,
      maxPasswordLength: 128,
      resetPasswordTokenExpiresIn: 60 * 30,
      revokeSessionsOnPasswordReset: true,
      sendResetPassword: async ({ user, url }: { user: { email: string; name?: string }; url: string }) => {
        try {
          await mailer.sendTemplate(user.email, { category: "password_reset", userName: user.name, url });
        } catch (err) {
          toAuthMailError(err);
        }
      },
    },
    emailVerification: {
      sendOnSignUp: true,
      expiresIn: 60 * 60 * 24,
      sendVerificationEmail: async (
        { user, url }: { user: { email: string; name?: string }; url: string },
        request?: Request,
      ) => {
        const isResend = Boolean(request?.url?.includes("/send-verification-email"));
        try {
          await mailer.sendTemplate(user.email, {
            category: isResend ? "verification_resend" : "account_verification",
            userName: user.name,
            url,
          });
        } catch (err) {
          toAuthMailError(err);
        }
      },
    },
    session: { expiresIn: 60 * 60 * 24 * 7, updateAge: 60 * 60 * 24 },
    advanced: {
      useSecureCookies: base.startsWith("https://"), // loopback dev exception
      defaultCookieAttributes: { httpOnly: true, sameSite: "lax" as const },
      ...(env.TRUSTED_PROXY ? { ipAddress: { ipAddressHeaders: ["x-forwarded-for", "x-real-ip"] } } : {}),
    },
    rateLimit: {
      enabled: true,
      storage: "database" as const,
      window: 60,
      max: 100,
      customRules: {
        "/sign-in/email": { window: 15 * 60, max: 5 },
        "/request-password-reset": { window: 60 * 60, max: 3 },
        "/send-verification-email": { window: 60 * 60, max: 3 },
        "/sign-up/email": { window: 60 * 60, max: 10 },
      },
    },
    hooks: {
      before: createAuthMiddleware(async (ctx) => {
        // Uniform readiness check BEFORE user lookup preserves account enumeration protection when mail is unconfigured.
        if (
          ctx.path === "/sign-up/email" ||
          ctx.path === "/send-verification-email" ||
          ctx.path === "/request-password-reset"
        ) {
          try {
            mailer.assertReady();
          } catch (err) {
            toAuthMailError(err);
          }
        }

        // Enforce hosted beta registration gates before creating accounts.
        if (ctx.path === "/sign-up/email") {
          const email = String(ctx.body?.email ?? "").trim().toLowerCase();
          if (env.REGISTRATION_MODE === "closed") {
            throw new APIError("FORBIDDEN", {
              message: "Public account registration is closed on this restricted beta deployment.",
            });
          }
          if (env.REGISTRATION_MODE === "allowlist" || env.REGISTRATION_MODE === "invite_only") {
            const inAllowlist = email.length > 0 && allowlist.has(email);
            let hasInvite = false;
            if (!inAllowlist && email.length > 0) {
              try {
                const invChk = await pool.query<{ ok: boolean }>("select core.has_pending_invitation($1) as ok", [email]);
                hasInvite = Boolean(invChk.rows[0]?.ok);
              } catch {
                hasInvite = false;
              }
            }
            if (!inAllowlist && !(env.REGISTRATION_MODE === "invite_only" && hasInvite) && !(env.REGISTRATION_MODE === "allowlist" && hasInvite)) {
              throw new APIError("FORBIDDEN", {
                message:
                  "This Sentinel AI hosted beta restricts registration to invited or pre-approved accounts. Request a workspace invitation from the administrator.",
              });
            }
          }
          if (env.APP_ENV === "hosted_beta") {
            const cnt = await pool.query<{ n: number }>('select count(*)::int as n from identity."user"');
            if ((cnt.rows[0]?.n ?? 0) >= env.HOSTED_MAX_ACCOUNTS) {
              throw new APIError("FORBIDDEN", {
                message: "Hosted beta account capacity has been reached to preserve free-tier quotas.",
              });
            }
          }
        }

        if (ctx.path === "/sign-up/email" || ctx.path === "/reset-password") {
          const pw = (ctx.body?.password ?? ctx.body?.newPassword) as string | undefined;
          if (pw && isBlockedPassword(pw, ctx.body?.email as string | undefined)) {
            throw new APIError("BAD_REQUEST", { message: "Password is too common or predictable" });
          }
        }
      }),
    },
    plugins: [twoFactor({ issuer: "Sentinel AI" })],
  };
}

export function createAuth(env: Env, pool: pg.Pool, mailer: Mailer) {
  return betterAuth(authOptions(env, pool, mailer));
}
export type Auth = ReturnType<typeof createAuth>;
