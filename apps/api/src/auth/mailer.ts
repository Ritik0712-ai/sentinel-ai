import { randomBytes } from "node:crypto";
import tls from "node:tls";
import nodemailer from "nodemailer";
import type { Transporter } from "nodemailer";
import type pg from "pg";
import { assertGmailApiCredentials, assertSmtpCredentials, type Env } from "@sentinel/config";
import {
  renderEmailTemplate,
  escapeHtml,
  type EmailCategory,
  type EmailTemplateInput,
} from "../mail/templates.js";

export type MailErrorCode =
  | "smtp_not_configured"
  | "gmail_api_not_configured"
  | "oauth_token_expired"
  | "smtp_auth_failed"
  | "smtp_tls_failed"
  | "smtp_connection_failed"
  | "email_quota_exceeded"
  | "email_rate_limited"
  | "email_rejected"
  | "email_delivery_failed";

export class MailDeliveryError extends Error {
  constructor(
    public readonly code: MailErrorCode,
    public readonly safeMessage: string,
  ) {
    super(safeMessage);
    this.name = "MailDeliveryError";
  }
}

export interface SendMailOptions {
  to: string;
  subject: string;
  text: string;
  html?: string;
  category?: EmailCategory;
  orgId?: string;
  dedupeKey?: string;
}

export interface Mailer {
  readonly provider: "smtp" | "gmail_api" | "mailpit";
  isConfigured(): boolean;
  assertReady(): void;
  send(to: string, subject: string, text: string, html?: string): Promise<void>;
  sendRich(opts: SendMailOptions): Promise<{ duplicate?: boolean; skipped?: boolean }>;
  sendTemplate(
    to: string,
    input: EmailTemplateInput,
    meta?: { orgId?: string; dedupeKey?: string },
  ): Promise<{ duplicate?: boolean; skipped?: boolean }>;
  /** Drains worker-queued alert emails (critical_incident, integration_health, etc.) from operations.email_deliveries. */
  flushQueued(limit?: number): Promise<number>;
}

const RESERVED_TEST_DOMAIN_RE = /(^|\.)(local|test|invalid|example)$/i;
const RESERVED_EXACT_DOMAINS = new Set(["localhost", "example.com", "example.org", "example.net"]);

/** Detects RFC 2606 / synthetic local domains that must never be sent to external Gmail SMTP or Gmail REST API. */
export function isNonRoutableAddress(email: string): boolean {
  const domain = email.trim().toLowerCase().split("@")[1] ?? "";
  if (!domain) return true;
  if (RESERVED_EXACT_DOMAINS.has(domain)) return true;
  return RESERVED_TEST_DOMAIN_RE.test(domain);
}

/** Strips CRLF characters from MIME headers to prevent header injection. */
function cleanHeader(v: string): string {
  return v.replace(/[\r\n]+/g, " ").trim();
}

function wrapBase64(b64: string): string {
  return b64.match(/.{1,76}/g)?.join("\r\n") ?? b64;
}

/** Builds an RFC 2822 multipart/alternative (plain text + HTML) message encoded as RFC 4648 base64url for Gmail API. */
export function buildGmailRawMessage(opts: {
  from: string;
  to: string;
  subject: string;
  text: string;
  html: string;
}): string {
  const boundary = `sentinel_alt_${randomBytes(12).toString("hex")}`;
  const encodedSubject = `=?UTF-8?B?${Buffer.from(cleanHeader(opts.subject), "utf8").toString("base64")}?=`;
  const textB64 = wrapBase64(Buffer.from(opts.text, "utf8").toString("base64"));
  const htmlB64 = wrapBase64(Buffer.from(opts.html, "utf8").toString("base64"));

  const mime = [
    `From: ${cleanHeader(opts.from)}`,
    `To: ${cleanHeader(opts.to)}`,
    `Subject: ${encodedSubject}`,
    `Date: ${new Date().toUTCString()}`,
    "MIME-Version: 1.0",
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    "",
    `--${boundary}`,
    'Content-Type: text/plain; charset="UTF-8"',
    "Content-Transfer-Encoding: base64",
    "",
    textB64,
    "",
    `--${boundary}`,
    'Content-Type: text/html; charset="UTF-8"',
    "Content-Transfer-Encoding: base64",
    "",
    htmlB64,
    "",
    `--${boundary}--`,
    "",
  ].join("\r\n");

  return Buffer.from(mime, "utf8").toString("base64url");
}

/** Classifies Nodemailer / Gmail API / network errors without EVER leaking credentials, tokens, or verification links. */
export function classifyMailError(err: unknown): MailDeliveryError {
  if (err instanceof MailDeliveryError) return err;
  const e = err as { code?: string; responseCode?: number; status?: number; message?: string } | undefined;
  const code = String(e?.code ?? "").toUpperCase();
  const resp = Number(e?.responseCode ?? e?.status ?? 0);
  const msg = String(e?.message ?? "");

  if (code === "EAUTH" || resp === 535 || resp === 534) {
    return new MailDeliveryError(
      "smtp_auth_failed",
      "Email delivery failed: SMTP authentication was rejected. Verify SMTP_USER and your 16-character Google App Password.",
    );
  }
  if (code === "ETLS" || /certificate|tls|ssl|self[- ]signed/i.test(msg)) {
    return new MailDeliveryError(
      "smtp_tls_failed",
      "Email delivery failed: TLS/SSL certificate handshake failed.",
    );
  }
  if (
    code === "ESOCKET" ||
    code === "ECONNECTION" ||
    code === "ETIMEDOUT" ||
    code === "ECONNRESET" ||
    code === "ECONNREFUSED" ||
    code === "EDNS" ||
    code === "EAI_AGAIN"
  ) {
    return new MailDeliveryError(
      "smtp_connection_failed",
      "Email delivery failed: unable to reach the configured mail service.",
    );
  }
  if (code === "EENVELOPE" || (resp >= 550 && resp < 560)) {
    return new MailDeliveryError(
      "email_rejected",
      "Email delivery failed: recipient address was rejected by the mail server.",
    );
  }
  return new MailDeliveryError(
    "email_delivery_failed",
    "Email delivery failed due to an upstream mail service error.",
  );
}

function isTransientMailError(err: unknown): boolean {
  if (err instanceof MailDeliveryError) {
    return err.code === "smtp_connection_failed";
  }
  const e = err as { code?: string; responseCode?: number; status?: number } | undefined;
  const code = String(e?.code ?? "").toUpperCase();
  const resp = Number(e?.responseCode ?? e?.status ?? 0);
  if (code === "EAUTH" || resp === 535 || resp === 534 || resp === 400 || resp === 401 || resp === 403) return false;
  if (code === "EENVELOPE" || (resp >= 500 && resp < 560 && resp !== 502 && resp !== 503 && resp !== 504)) return false;
  if (resp === 421 || resp === 450 || resp === 451 || resp === 452 || resp === 502 || resp === 503 || resp === 504) return true;
  return ["ETIMEDOUT", "ECONNRESET", "EAI_AGAIN", "ESOCKET", "ECONNECTION"].includes(code);
}

export interface SmtpMailerExtraOptions {
  pool?: pg.Pool;
  /** Allows unit/integration tests to override the Nodemailer transport while exercising full mailer logic. */
  transportOverride?: Pick<Transporter, "sendMail">;
  /** Force quota/rate-limit checks even when MAIL_PROVIDER=mailpit (used in quota unit/int tests). */
  enforceLimits?: boolean;
  /** Custom fetch override for Gmail REST API unit tests. */
  fetchImpl?: typeof fetch;
}

export function smtpMailer(env: Env, extra: SmtpMailerExtraOptions = {}): Mailer {
  let cachedTransport: Pick<Transporter, "sendMail"> | null = extra.transportOverride ?? null;
  let cachedOauthToken: { accessToken: string; expiresAtMs: number } | null = null;
  const httpFetch = extra.fetchImpl ?? globalThis.fetch;

  const memSentTimestamps: number[] = [];
  const memRecipientTimestamps = new Map<string, number[]>();
  const memDedupe = new Set<string>();

  const isExternalProvider = env.MAIL_PROVIDER === "smtp" || env.MAIL_PROVIDER === "gmail_api";

  function isConfigured(): boolean {
    if (env.MAIL_PROVIDER === "mailpit") return true;
    if (env.MAIL_PROVIDER === "gmail_api") {
      return Boolean(
        env.GMAIL_OAUTH_CLIENT_ID &&
          env.GMAIL_OAUTH_CLIENT_SECRET &&
          env.GMAIL_OAUTH_REFRESH_TOKEN &&
          env.GMAIL_SENDER_EMAIL,
      );
    }
    return Boolean(env.SMTP_SECURE && env.SMTP_USER && env.SMTP_PASS);
  }

  function assertReady(): void {
    if (env.MAIL_PROVIDER === "mailpit") return;
    if (env.MAIL_PROVIDER === "gmail_api") {
      if (!isConfigured()) {
        throw new MailDeliveryError(
          "gmail_api_not_configured",
          "Hosted email delivery (Gmail REST API) is not configured yet. Configure GMAIL_OAUTH_CLIENT_ID, GMAIL_OAUTH_CLIENT_SECRET, GMAIL_OAUTH_REFRESH_TOKEN, and GMAIL_SENDER_EMAIL.",
        );
      }
      return;
    }
    if (!env.SMTP_SECURE) {
      throw new MailDeliveryError(
        "smtp_tls_failed",
        "SMTP_SECURE must be enabled; Sentinel AI never transmits SMTP credentials over unencrypted connections.",
      );
    }
    if (!env.SMTP_USER || !env.SMTP_PASS) {
      throw new MailDeliveryError(
        "smtp_not_configured",
        "Real email delivery is not configured yet. Add SMTP_USER and SMTP_PASS (Google App Password) to your local .env file and restart Sentinel AI.",
      );
    }
  }

  function getTransport(): Pick<Transporter, "sendMail"> {
    if (cachedTransport) return cachedTransport;
    if (env.MAIL_PROVIDER === "mailpit") {
      cachedTransport = nodemailer.createTransport({
        host: env.SMTP_HOST,
        port: env.SMTP_PORT,
        secure: false,
        ignoreTLS: true,
      });
      return cachedTransport;
    }

    assertReady();
    const { user, pass } = assertSmtpCredentials(env);
    cachedTransport = nodemailer.createTransport({
      host: env.SMTP_HOST,
      port: env.SMTP_PORT,
      secure: true,
      auth: { user, pass },
      connectionTimeout: 10_000,
      greetingTimeout: 10_000,
      socketTimeout: 15_000,
      tls: {
        rejectUnauthorized: true,
        minVersion: "TLSv1.2",
        servername: env.SMTP_HOST,
        ca: [...tls.rootCertificates],
      },
    });
    return cachedTransport;
  }

  async function getGmailAccessToken(forceRefresh = false): Promise<string> {
    if (!forceRefresh && cachedOauthToken && cachedOauthToken.expiresAtMs > Date.now() + 30_000) {
      return cachedOauthToken.accessToken;
    }
    const creds = assertGmailApiCredentials(env);
    const form = new URLSearchParams({
      client_id: creds.clientId,
      client_secret: creds.clientSecret,
      refresh_token: creds.refreshToken,
      grant_type: "refresh_token",
    });

    let res: Response;
    try {
      res = await httpFetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: form.toString(),
        signal: AbortSignal.timeout(12_000),
      });
    } catch {
      throw new MailDeliveryError("smtp_connection_failed", "Email delivery failed: unable to reach Google OAuth token endpoint.");
    }

    if (!res.ok) {
      cachedOauthToken = null;
      const errJson = (await res.json().catch(() => ({}))) as { error?: string };
      if (errJson.error === "invalid_grant" || res.status === 400 || res.status === 401) {
        throw new MailDeliveryError(
          "oauth_token_expired",
          "Email delivery failed: Gmail OAuth refresh token expired or was revoked. Re-authorise the sender account.",
        );
      }
      throw new MailDeliveryError("email_delivery_failed", "Email delivery failed: unable to refresh Gmail API access token.");
    }

    const tok = (await res.json()) as { access_token?: string; expires_in?: number };
    if (!tok.access_token) {
      throw new MailDeliveryError("email_delivery_failed", "Email delivery failed: Google OAuth did not return an access token.");
    }
    cachedOauthToken = {
      accessToken: tok.access_token,
      expiresAtMs: Date.now() + Math.max(60, (tok.expires_in ?? 3500) - 60) * 1000,
    };
    return cachedOauthToken.accessToken;
  }

  async function sendViaGmailRestApi(to: string, subject: string, text: string, html: string): Promise<void> {
    const raw = buildGmailRawMessage({
      from: env.MAIL_FROM,
      to,
      subject,
      text,
      html,
    });

    let token = await getGmailAccessToken(false);
    for (let tryAuth = 0; tryAuth < 2; tryAuth++) {
      let res: Response;
      try {
        res = await httpFetch("https://gmail.googleapis.com/gmail/v1/users/me/messages/send", {
          method: "POST",
          headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ raw }),
          signal: AbortSignal.timeout(15_000),
        });
      } catch {
        throw new MailDeliveryError("smtp_connection_failed", "Email delivery failed: unable to reach Gmail HTTPS API.");
      }

      if (res.ok) return;

      if (res.status === 401 && tryAuth === 0) {
        token = await getGmailAccessToken(true);
        continue;
      }
      if (res.status === 429) {
        throw new MailDeliveryError("email_quota_exceeded", "Gmail API rate or daily quota limit reached. Please retry later.");
      }
      if (res.status === 400) {
        throw new MailDeliveryError("email_rejected", "Email delivery failed: Gmail API rejected the recipient envelope.");
      }
      if (res.status === 403) {
        throw new MailDeliveryError(
          "oauth_token_expired",
          "Email delivery failed: Gmail API permission denied (ensure https://www.googleapis.com/auth/gmail.send scope is authorised).",
        );
      }
      if (res.status >= 502 && res.status <= 504) {
        throw new MailDeliveryError("smtp_connection_failed", "Gmail API temporarily unavailable.");
      }
      throw new MailDeliveryError("email_delivery_failed", `Email delivery failed: Gmail API returned HTTP ${res.status}.`);
    }
  }

  const shouldEnforceLimits = extra.enforceLimits ?? isExternalProvider;

  function checkMemLimits(recipient: string) {
    if (!shouldEnforceLimits) return;
    const now = Date.now();
    const dayAgo = now - 86_400_000;
    const hourAgo = now - 3_600_000;
    while (memSentTimestamps.length > 0 && memSentTimestamps[0]! < dayAgo) memSentTimestamps.shift();
    if (memSentTimestamps.length >= env.EMAIL_DAILY_QUOTA) {
      throw new MailDeliveryError("email_quota_exceeded", "Daily email delivery quota reached. Please try again later.");
    }
    const rec = (memRecipientTimestamps.get(recipient) ?? []).filter((t) => t >= hourAgo);
    memRecipientTimestamps.set(recipient, rec);
    if (rec.length >= env.EMAIL_RECIPIENT_HOURLY_LIMIT) {
      throw new MailDeliveryError("email_rate_limited", "Too many emails sent to this address recently. Please wait before retrying.");
    }
  }

  function recordMemSent(recipient: string) {
    if (!shouldEnforceLimits) return;
    const now = Date.now();
    memSentTimestamps.push(now);
    const rec = memRecipientTimestamps.get(recipient) ?? [];
    rec.push(now);
    memRecipientTimestamps.set(recipient, rec);
  }

  async function checkDbLimitsAndReserve(opts: SendMailOptions, recipient: string): Promise<{ deliveryId: string | null; duplicate: boolean }> {
    if (!extra.pool) {
      if (opts.dedupeKey) {
        if (memDedupe.has(opts.dedupeKey)) return { deliveryId: null, duplicate: true };
        memDedupe.add(opts.dedupeKey);
      }
      checkMemLimits(recipient);
      return { deliveryId: null, duplicate: false };
    }

    const cl = await extra.pool.connect();
    try {
      await cl.query("begin");
      await cl.query("select set_config('app.mail_dispatch','1',true)");
      if (opts.orgId) await cl.query("select set_config('app.organisation_id',$1,true)", [opts.orgId]);

      if (shouldEnforceLimits) {
        const daily = await cl.query<{ n: number }>(
          "select count(*)::int as n from operations.email_deliveries where provider in ('smtp','gmail_api') and status in ('sent','processing') and created_at >= now() - interval '24 hours'",
        );
        if ((daily.rows[0]?.n ?? 0) >= env.EMAIL_DAILY_QUOTA) {
          throw new MailDeliveryError("email_quota_exceeded", "Daily email delivery quota reached. Please try again later.");
        }
        const hourly = await cl.query<{ n: number }>(
          "select count(*)::int as n from operations.email_deliveries where provider=$1 and recipient_email=$2 and status in ('sent','processing') and created_at >= now() - interval '1 hour'",
          [env.MAIL_PROVIDER, recipient],
        );
        if ((hourly.rows[0]?.n ?? 0) >= env.EMAIL_RECIPIENT_HOURLY_LIMIT) {
          throw new MailDeliveryError("email_rate_limited", "Too many emails sent to this address recently. Please wait before retrying.");
        }
      }

      const category = opts.category ?? "security_notification";
      const ins = await cl.query<{ id: string }>(
        `insert into operations.email_deliveries
         (organisation_id, recipient_email, category, dedupe_key, subject, provider, status, attempt)
         values ($1, $2, $3, $4, $5, $6, 'processing', 1)
         on conflict (dedupe_key) where dedupe_key is not null do nothing
         returning id`,
        [opts.orgId ?? null, recipient, category, opts.dedupeKey ?? null, opts.subject.slice(0, 240), env.MAIL_PROVIDER],
      );
      await cl.query("commit");
      if (opts.dedupeKey && !ins.rows[0]) {
        return { deliveryId: null, duplicate: true };
      }
      return { deliveryId: ins.rows[0]?.id ?? null, duplicate: false };
    } catch (e) {
      await cl.query("rollback").catch(() => {});
      throw e;
    } finally {
      cl.release();
    }
  }

  async function finalizeDbDelivery(deliveryId: string | null, orgId: string | undefined, status: "sent" | "failed" | "skipped", attempt: number, errorCode?: string) {
    if (!extra.pool || !deliveryId) return;
    const cl = await extra.pool.connect();
    try {
      await cl.query("begin");
      await cl.query("select set_config('app.mail_dispatch','1',true)");
      if (orgId) await cl.query("select set_config('app.organisation_id',$1,true)", [orgId]);
      await cl.query(
        `update operations.email_deliveries
         set status=$2, attempt=$3, error_code=$4, sent_at=case when $2='sent' then now() else sent_at end, updated_at=now()
         where id=$1`,
        [deliveryId, status, attempt, errorCode ?? null],
      );
      await cl.query("commit");
    } catch {
      await cl.query("rollback").catch(() => {});
    } finally {
      cl.release();
    }
  }

  async function sendWithBoundedRetry(to: string, subject: string, text: string, html: string): Promise<number> {
    const maxAttempts = 2;
    let attempt = 0;
    let lastErr: unknown;
    while (attempt < maxAttempts) {
      attempt++;
      try {
        if (env.MAIL_PROVIDER === "gmail_api") {
          await sendViaGmailRestApi(to, subject, text, html);
        } else {
          const transport = getTransport();
          await transport.sendMail({
            from: env.MAIL_FROM,
            to,
            subject,
            text,
            html,
          });
        }
        return attempt;
      } catch (err) {
        lastErr = err;
        if (attempt >= maxAttempts || !isTransientMailError(err)) {
          throw classifyMailError(err);
        }
        await new Promise((r) => setTimeout(r, 350 * attempt));
      }
    }
    throw classifyMailError(lastErr);
  }

  async function sendRich(opts: SendMailOptions): Promise<{ duplicate?: boolean; skipped?: boolean }> {
    const recipient = opts.to.trim().toLowerCase();
    const category = opts.category ?? "security_notification";
    const isInteractive =
      category === "account_verification" ||
      category === "verification_resend" ||
      category === "password_reset" ||
      category === "workspace_invitation";

    if (isExternalProvider) {
      assertReady();
      if (isNonRoutableAddress(recipient)) {
        if (!isInteractive) {
          return { skipped: true };
        }
        throw new MailDeliveryError(
          "email_rejected",
          "Cannot deliver real external email to a reserved local or synthetic test domain.",
        );
      }
    }

    const { deliveryId, duplicate } = await checkDbLimitsAndReserve(opts, recipient);
    if (duplicate) return { duplicate: true };

    const html =
      opts.html ??
      `<!DOCTYPE html><html><body style="font-family:sans-serif;color:#0f172a;line-height:1.6;"><pre style="white-space:pre-wrap;font-family:inherit;">${escapeHtml(opts.text)}</pre></body></html>`;

    try {
      const attemptsUsed = await sendWithBoundedRetry(recipient, opts.subject, opts.text, html);
      recordMemSent(recipient);
      await finalizeDbDelivery(deliveryId, opts.orgId, "sent", attemptsUsed);
      return {};
    } catch (err) {
      const safeErr = classifyMailError(err);
      if (opts.dedupeKey && !extra.pool) memDedupe.delete(opts.dedupeKey);
      await finalizeDbDelivery(deliveryId, opts.orgId, "failed", 1, safeErr.code);
      console.error(`[mail] delivery failed provider=${env.MAIL_PROVIDER} category=${category} code=${safeErr.code}`);
      throw safeErr;
    }
  }

  return {
    provider: env.MAIL_PROVIDER,
    isConfigured,
    assertReady,
    async send(to, subject, text, html) {
      await sendRich({ to, subject, text, html });
    },
    sendRich,
    async sendTemplate(to, input, meta) {
      const rendered = renderEmailTemplate(input);
      return sendRich({
        to,
        subject: rendered.subject,
        text: rendered.text,
        html: rendered.html,
        category: rendered.category,
        orgId: meta?.orgId,
        dedupeKey: meta?.dedupeKey,
      });
    },
    async flushQueued(limit = 15): Promise<number> {
      if (!extra.pool) return 0;
      let processed = 0;
      for (let i = 0; i < limit; i++) {
        const cl = await extra.pool.connect();
        let row:
          | {
              id: string;
              organisation_id: string | null;
              recipient_email: string;
              category: EmailCategory;
              template_payload: Record<string, unknown>;
              attempt: number;
              max_attempts: number;
            }
          | undefined;
        try {
          await cl.query("begin");
          await cl.query("select set_config('app.mail_dispatch','1',true)");
          const r = await cl.query(
            `with next_mail as (
               select id from operations.email_deliveries
               where ((status = 'queued' and available_at <= now())
                   or (status = 'processing' and lease_until is not null and lease_until < now()))
               order by available_at, id
               limit 1
               for update skip locked
             )
             update operations.email_deliveries d
             set status = 'processing',
                 attempt = d.attempt + 1,
                 provider = $1,
                 lease_until = now() + interval '30 seconds',
                 updated_at = now()
             from next_mail
             where d.id = next_mail.id
             returning d.id, d.organisation_id, d.recipient_email, d.category, d.template_payload, d.attempt, d.max_attempts`,
            [env.MAIL_PROVIDER],
          );
          row = r.rows[0];
          await cl.query("commit");
        } catch {
          await cl.query("rollback").catch(() => {});
          return processed;
        } finally {
          cl.release();
        }

        if (!row) break;
        processed++;

        const recipient = row.recipient_email.trim().toLowerCase();
        if (isExternalProvider && isNonRoutableAddress(recipient)) {
          await finalizeDbDelivery(row.id, row.organisation_id ?? undefined, "skipped", row.attempt, "non_routable_recipient");
          continue;
        }

        try {
          if (isExternalProvider) assertReady();
          checkMemLimits(recipient);
          const p = row.template_payload ?? {};
          let tplInput: EmailTemplateInput;
          if (row.category === "critical_incident") {
            const orgId = String(row.organisation_id ?? p.orgId ?? "");
            const incidentId = String(p.incidentId ?? "");
            tplInput = {
              category: "critical_incident",
              orgName: String(p.orgName ?? "Workspace"),
              incidentId,
              incidentTitle: String(p.incidentTitle ?? "Critical security incident"),
              severity: String(p.severity ?? "critical"),
              ruleId: p.ruleId ? String(p.ruleId) : undefined,
              environmentName: p.environmentName ? String(p.environmentName) : undefined,
              url: `${env.PUBLIC_BASE_URL}/app/${orgId}/incidents/${incidentId}`,
            };
          } else if (row.category === "integration_health") {
            const orgId = String(row.organisation_id ?? p.orgId ?? "");
            tplInput = {
              category: "integration_health",
              orgName: String(p.orgName ?? "Workspace"),
              integrationName: String(p.integrationName ?? "SDK Integration"),
              sourceType: p.sourceType ? String(p.sourceType) : undefined,
              healthState: String(p.healthState ?? "degraded"),
              detail: String(p.detail ?? "Integration health requires attention."),
              url: `${env.PUBLIC_BASE_URL}/app/${orgId}`,
            };
          } else {
            const orgId = row.organisation_id ? String(row.organisation_id) : "";
            tplInput = {
              category: "security_notification",
              orgName: p.orgName ? String(p.orgName) : undefined,
              eventTitle: String(p.eventTitle ?? "Security Notification"),
              summary: String(p.summary ?? "A security event occurred in your workspace."),
              url: orgId ? `${env.PUBLIC_BASE_URL}/app/${orgId}` : `${env.PUBLIC_BASE_URL}/account/security`,
            };
          }
          const rendered = renderEmailTemplate(tplInput);
          await sendWithBoundedRetry(recipient, rendered.subject, rendered.text, rendered.html);
          recordMemSent(recipient);
          await finalizeDbDelivery(row.id, row.organisation_id ?? undefined, "sent", row.attempt);
        } catch (err) {
          const safeErr = classifyMailError(err);
          const exhausted =
            row.attempt >= row.max_attempts ||
            safeErr.code === "smtp_auth_failed" ||
            safeErr.code === "smtp_not_configured" ||
            safeErr.code === "gmail_api_not_configured" ||
            safeErr.code === "oauth_token_expired" ||
            safeErr.code === "email_rejected";
          if (exhausted) {
            await finalizeDbDelivery(row.id, row.organisation_id ?? undefined, "failed", row.attempt, safeErr.code);
          } else {
            const backoffSec = Math.min(120, 15 * 2 ** (row.attempt - 1));
            const retryCl = await extra.pool.connect();
            try {
              await retryCl.query("begin");
              await retryCl.query("select set_config('app.mail_dispatch','1',true)");
              await retryCl.query(
                `update operations.email_deliveries
                 set status='queued', lease_until=null, error_code=$2, available_at=now() + ($3 || ' seconds')::interval, updated_at=now()
                 where id=$1`,
                [row.id, safeErr.code, String(backoffSec)],
              );
              await retryCl.query("commit");
            } catch {
              await retryCl.query("rollback").catch(() => {});
            } finally {
              retryCl.release();
            }
          }
        }
      }
      return processed;
    },
  };
}
