import { createHash, createHmac, randomBytes } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import { assertSafePublicUrl } from "../security/web-security.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const uuid = z.string().uuid();

export function formatWebhookPayload(
  channelType: string,
  alert: { title: string; severity: string; summary: string; organisation: string; href: string },
): Record<string, unknown> {
  const headline = `[Sentinel AI · ${alert.severity.toUpperCase()}] ${alert.title}`;
  if (channelType === "discord") {
    return {
      username: "Sentinel AI Security",
      embeds: [{
        title: headline,
        description: alert.summary,
        url: alert.href,
        color: alert.severity === "critical" ? 0xf43f5e : alert.severity === "high" ? 0xf97316 : 0x0ea5e9,
        footer: { text: `Workspace: ${alert.organisation}` },
        timestamp: new Date().toISOString(),
      }],
    };
  }
  if (channelType === "slack") {
    return {
      text: `${headline}\n${alert.summary}\n${alert.href}`,
    };
  }
  if (channelType === "teams") {
    return {
      "@type": "MessageCard",
      summary: headline,
      title: headline,
      text: `${alert.summary} ([Open in Sentinel AI](${alert.href}))`,
    };
  }
  return {
    source: "sentinel-ai",
    timestamp: new Date().toISOString(),
    ...alert,
  };
}

export function registerWebhookChannelRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  app.route({ method: "GET", url: `${O}/:orgId/webhook-channels`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const r = await cl.query(
        `select id, name, channel_type, min_severity, enabled, last_sent_at, last_status, created_at
         from operations.webhook_channels where organisation_id=$1 order by created_at desc`,
        [p.orgId],
      );
      return { channels: r.rows };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/webhook-channels`, config: { access: "policy.manage" }, handler: async (req, reply) =>
    scoped(c, req, "policy.manage", async (cl, p) => {
      const b = z.object({
        name: z.string().min(2).max(100),
        channel_type: z.enum(["slack", "discord", "teams", "generic"]),
        webhook_url: z.string().url().max(500),
        min_severity: z.enum(["low", "medium", "high", "critical"]).default("high"),
      }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Invalid webhook channel configuration");

      // SSRF protection: block private, loopback, link-local, metadata, and non-https URLs
      const { url } = await assertSafePublicUrl(b.data.webhook_url);
      if (url.protocol !== "https:") {
        throw new AppError(400, "https_required", "Outbound alert webhooks must use HTTPS");
      }

      const signingSecret = `snt_wh_${randomBytes(24).toString("hex")}`;
      const secretHash = createHash("sha256").update(signingSecret).digest("hex");

      const ins = (await cl.query(
        `insert into operations.webhook_channels
           (organisation_id, name, channel_type, webhook_url, min_severity, signing_secret_hash, created_by)
         values ($1,$2,$3,$4,$5,$6,$7)
         returning id, name, channel_type, min_severity, enabled, created_at`,
        [p.orgId, b.data.name, b.data.channel_type, b.data.webhook_url, b.data.min_severity, secretHash, p.userId],
      )).rows[0];

      await writeAudit(cl, {
        orgId: p.orgId, actorId: p.userId, action: "webhook_channel.create", targetType: "webhook_channel", targetId: ins.id,
        result: "success", requestId: req.id, metadata: { channel_type: b.data.channel_type, min_severity: b.data.min_severity },
      });
      return reply.code(201).send({ ...ins, signing_secret: signingSecret });
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/webhook-channels/:id/test`, config: { access: "policy.manage" }, handler: async (req) =>
    scoped(c, req, "policy.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const ch = (await cl.query<{ id: string; name: string; channel_type: string; webhook_url: string; signing_secret_hash: string | null }>(
        "select id, name, channel_type, webhook_url, signing_secret_hash from operations.webhook_channels where organisation_id=$1 and id=$2",
        [p.orgId, id.data],
      )).rows[0];
      if (!ch) throw notFound();

      await assertSafePublicUrl(ch.webhook_url);
      const orgName = (await cl.query<{ name: string }>("select name from core.organisations where id=$1", [p.orgId])).rows[0]?.name ?? "Workspace";
      const payload = formatWebhookPayload(ch.channel_type, {
        title: "Synthetic Webhook Connectivity Test",
        severity: "low",
        summary: `Verified outbound alert delivery for channel "${ch.name}".`,
        organisation: orgName,
        href: `${c.baseUrl.replace(/\/+$/, "")}/app/${p.orgId}/responses`,
      });
      const bodyStr = JSON.stringify(payload);
      const ts = Math.floor(Date.now() / 1000).toString();
      const sig = createHmac("sha256", ch.signing_secret_hash ?? "sentinel").update(`${ts}.${bodyStr}`).digest("hex");

      let status = "failed";
      let httpCode = 0;
      try {
        const res = await fetch(ch.webhook_url, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-sentinel-timestamp": ts,
            "x-sentinel-signature": `sha256=${sig}`,
          },
          body: bodyStr,
          signal: AbortSignal.timeout(5000),
        });
        httpCode = res.status;
        status = res.ok ? `ok:${res.status}` : `http_${res.status}`;
      } catch {
        status = "network_error";
      }
      await cl.query(
        "update operations.webhook_channels set last_sent_at=now(), last_status=$3, updated_at=now() where organisation_id=$1 and id=$2",
        [p.orgId, ch.id, status],
      );
      return { delivered: status.startsWith("ok:"), status, http_status: httpCode };
    }) });

  app.route({ method: "DELETE", url: `${O}/:orgId/webhook-channels/:id`, config: { access: "policy.manage" }, handler: async (req) =>
    scoped(c, req, "policy.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      if (!id.success) throw notFound();
      const r = await cl.query("delete from operations.webhook_channels where organisation_id=$1 and id=$2 returning id", [p.orgId, id.data]);
      if (!r.rowCount) throw notFound();
      await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "webhook_channel.delete", targetType: "webhook_channel", targetId: id.data, result: "success", requestId: req.id });
      return { ok: true };
    }) });
}
