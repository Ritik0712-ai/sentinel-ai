import type pg from "pg";
import type { Role } from "../permissions.js";
import type { Mailer } from "../auth/mailer.js";
import type { EmailTemplateInput } from "./templates.js";

export interface RecipientTarget {
  userId: string;
  email: string;
}

/**
 * Resolves active workspace members matching `roles`, records in-app notifications (if enabled),
 * and returns verified email recipients who have `email_enabled = true`.
 * Must be called inside a tenant transaction (`app.organisation_id` set).
 */
export async function prepareWorkspaceNotifications(
  cl: pg.PoolClient,
  opts: {
    orgId: string;
    roles: Role[];
    excludeUserId?: string;
    kind: string;
    title: string;
    dedupePrefix: string;
  },
): Promise<{ orgName: string; emailRecipients: RecipientTarget[] }> {
  await cl.query("select set_config('app.mail_dispatch','1',true)");
  const orgRow = (
    await cl.query<{ name: string }>("select name from core.organisations where id=$1", [opts.orgId])
  ).rows[0];
  const orgName = orgRow?.name ?? "Sentinel AI Workspace";

  const members = await cl.query<{
    user_id: string;
    email: string;
    email_verified: boolean;
    email_enabled: boolean;
    in_app_enabled: boolean;
  }>(
    `select m.user_id,
            lower(u.email) as email,
            u."emailVerified" as email_verified,
            coalesce(np.email_enabled, true) as email_enabled,
            coalesce(np.in_app_enabled, true) as in_app_enabled
     from core.memberships m
     join identity."user" u on u.id = m.user_id
     left join operations.notification_preferences np on np.user_id = m.user_id
     where m.organisation_id = $1
       and m.status = 'active'
       and m.role = any($2::text[])
       and ($3::text is null or m.user_id <> $3)`,
    [opts.orgId, opts.roles, opts.excludeUserId ?? null],
  );

  const emailRecipients: RecipientTarget[] = [];
  for (const row of members.rows) {
    if (row.in_app_enabled) {
      await cl.query(
        `insert into operations.notifications (organisation_id, user_id, kind, title, dedupe_key)
         values ($1, $2, $3, $4, $5)
         on conflict (dedupe_key) where dedupe_key is not null do nothing`,
        [opts.orgId, row.user_id, opts.kind, opts.title.slice(0, 240), `${opts.dedupePrefix}:inapp:${row.user_id}`],
      );
    }
    if (row.email_verified && row.email_enabled) {
      emailRecipients.push({ userId: row.user_id, email: row.email });
    }
  }

  return { orgName, emailRecipients };
}

/** Dispatches prepared email templates best-effort after the domain DB transaction commits. */
export async function dispatchEmailBatch(
  mailer: Mailer,
  recipients: RecipientTarget[],
  buildInput: (r: RecipientTarget) => EmailTemplateInput,
  meta: { orgId?: string; dedupePrefix: string },
): Promise<void> {
  for (const r of recipients) {
    try {
      await mailer.sendTemplate(r.email, buildInput(r), {
        orgId: meta.orgId,
        dedupeKey: `${meta.dedupePrefix}:mail:${r.email}`,
      });
    } catch {
      // Sanitized failure is already logged and recorded in operations.email_deliveries by mailer;
      // do not fail an already-committed governance/security state transition.
    }
  }
}

/** Sends a personal account security notification email if the user has email notifications enabled. */
export async function sendAccountSecurityEmail(
  pool: pg.Pool,
  mailer: Mailer,
  opts: {
    userId: string;
    email: string;
    eventTitle: string;
    summary: string;
    url: string;
    dedupeKey?: string;
  },
): Promise<void> {
  const cl = await pool.connect();
  let emailEnabled = true;
  try {
    await cl.query("begin");
    await cl.query("select set_config('app.user_id',$1,true)", [opts.userId]);
    const r = await cl.query<{ email_enabled: boolean }>(
      "select email_enabled from operations.notification_preferences where user_id=$1",
      [opts.userId],
    );
    if (r.rows[0]) emailEnabled = r.rows[0].email_enabled;
    await cl.query("commit");
  } catch {
    await cl.query("rollback").catch(() => {});
  } finally {
    cl.release();
  }
  if (!emailEnabled) return;
  try {
    await mailer.sendTemplate(
      opts.email,
      {
        category: "security_notification",
        eventTitle: opts.eventTitle,
        summary: opts.summary,
        occurredIso: new Date().toISOString(),
        url: opts.url,
      },
      { dedupeKey: opts.dedupeKey },
    );
  } catch {
    // Sanitized failure logged by mailer.
  }
}
