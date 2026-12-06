import { betterAuth } from "better-auth";
import { twoFactor } from "better-auth/plugins";
import { APIError } from "better-auth/api";
import { createAuthMiddleware } from "better-auth/api";
import pg from "pg";
import type { Env } from "@sentinel/config";
import type { Mailer } from "./mailer.js";
import { isBlockedPassword } from "./passwords.js";

/** Pool whose search_path puts Better Auth tables in the `identity` schema. */
export function authPool(url: string): pg.Pool {
  return new pg.Pool({ connectionString: url, max: 5, options: "-c search_path=identity,public" });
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
      sendResetPassword: async ({ user, url }: { user: { email: string }; url: string }) => {
        await mailer.send(user.email, "Reset your Sentinel AI password", `Reset link (expires in 30 minutes): ${url}`);
      },
    },
    emailVerification: {
      sendOnSignUp: true,
      expiresIn: 60 * 60 * 24,
      sendVerificationEmail: async ({ user, url }: { user: { email: string }; url: string }) => {
        await mailer.send(user.email, "Verify your Sentinel AI email", `Verify link: ${url}`);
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
