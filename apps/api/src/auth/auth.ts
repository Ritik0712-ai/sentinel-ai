import { betterAuth } from "better-auth";
import { twoFactor } from "better-auth/plugins";
import { APIError, createAuthMiddleware } from "better-auth/api";
import pg from "pg";
import type { Env } from "@sentinel/config";
import { MailDeliveryError, type Mailer } from "./mailer.js";
import { isBlockedPassword } from "./passwords.js";

/** Pool whose search_path puts Better Auth tables in the `identity` schema. */
export function authPool(url: string): pg.Pool {
  return new pg.Pool({ connectionString: url, max: 5, options: "-c search_path=identity,public" });
}

function toAuthMailError(err: unknown): never {
  if (err instanceof MailDeliveryError) {
    throw new APIError("SERVICE_UNAVAILABLE", { message: err.safeMessage });
  }
  throw new APIError("SERVICE_UNAVAILABLE", { message: "Email delivery service is temporarily unavailable." });
}

export function authOptions(env: Env, pool: pg.Pool, mailer: Mailer) {
  const base = env.PUBLIC_BASE_URL;
  return {
    appName: "Sentinel AI",
    baseURL: base,
    basePath: "/api/auth",
    secret: env.AUTH_SECRET,
    trustedOrigins: [base],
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
        // Uniform readiness check BEFORE user lookup preserves account enumeration protection when SMTP is unconfigured.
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
