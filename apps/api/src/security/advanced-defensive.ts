import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import { sanitizeFindingText } from "./vulnerabilities.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const uuid = z.string().uuid();
const SOURCE_ENUM = z.enum(["osquery", "native_auth", "sysmon", "yara", "clamav", "suricata"]);

const DEFAULT_MITRE: Record<string, string> = {
  osquery: "T1082",
  native_auth: "T1078",
  sysmon: "T1059",
  yara: "T1204",
  clamav: "T1204",
  suricata: "T1071",
};

const SEV_RANK: Record<string, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export function computeSignatureFreshness(source: string, updatedAtIso?: string | null): "fresh" | "stale" | "not_applicable" | "unknown" {
  if (source !== "clamav" && source !== "yara" && source !== "suricata") return "not_applicable";
  if (!updatedAtIso) return "unknown";
  const ms = new Date(updatedAtIso).getTime();
  if (!Number.isFinite(ms)) return "unknown";
  return Date.now() - ms <= 7 * 24 * 60 * 60 * 1000 ? "fresh" : "stale";
}

export function registerAdvancedDefensiveRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  app.route({
    method: "GET",
    url: `${O}/:orgId/defensive/overview`,
    config: { access: "application.read" },
    handler: async (req) =>
      scoped(c, req, "application.read", async (cl, p) => {
        const health = (await cl.query(
          `select * from endpoint.scanner_health where organisation_id=$1 order by source asc`,
          [p.orgId],
        )).rows;
        const events = (await cl.query(
          `select * from endpoint.defensive_events where organisation_id=$1 order by occurred_at desc limit 60`,
          [p.orgId],
        )).rows;
        const correlations = (await cl.query(
          `select * from incidents.cross_source_correlations where organisation_id=$1 order by created_at desc limit 30`,
          [p.orgId],
        )).rows;
        return {
          scanner_health: health,
          events,
          correlations,
          optional_tools_note: "osquery, YARA, ClamAV, and Suricata are strictly optional metadata feeds (no raw files, packet captures, or keylogging). See B16 for locally absent binaries.",
        };
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/defensive/ingest`,
    config: { access: "application.manage" },
    handler: async (req, reply) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const b = z.object({
          source: SOURCE_ENUM,
          signature_updated_at: z.string().datetime().optional().nullable(),
          events: z.array(z.object({
            host_label: z.string().min(1).max(120),
            event_code: z.string().min(1).max(80),
            title: z.string().min(2).max(260),
            severity: z.enum(["info", "low", "medium", "high", "critical"]),
            confidence: z.enum(["low", "medium", "high"]).default("medium"),
            mitre_attack_ref: z.string().max(40).optional().nullable(),
            metadata: z.record(z.string(), z.unknown()).default({}),
            occurred_at: z.string().datetime().optional(),
          }).strict()).min(1).max(100),
        }).strict().safeParse(req.body);
        if (!b.success) throw new AppError(400, "invalid_body", "Invalid defensive telemetry payload");

        const freshness = computeSignatureFreshness(b.data.source, b.data.signature_updated_at);
        const inserted = [];
        for (const ev of b.data.events) {
          // Strip forbidden raw content fields if supplied inadvertently
          const safeMeta = { ...ev.metadata };
          delete safeMeta.raw_packet;
          delete safeMeta.packet_payload;
          delete safeMeta.file_content;
          delete safeMeta.password;
          const r = await cl.query(
            `insert into endpoint.defensive_events (
               organisation_id, source, host_label, event_code, title, severity, confidence,
               mitre_attack_ref, metadata, occurred_at
             ) values ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10) returning id`,
            [
              p.orgId, b.data.source, ev.host_label.trim(), ev.event_code.trim(),
              sanitizeFindingText(ev.title, 260) ?? ev.title, ev.severity, ev.confidence,
              ev.mitre_attack_ref ?? DEFAULT_MITRE[b.data.source] ?? null,
              JSON.stringify(safeMeta), ev.occurred_at ?? new Date().toISOString(),
            ],
          );
          inserted.push(r.rows[0].id);
        }

        await cl.query(
          `insert into endpoint.scanner_health (organisation_id, source, status, signature_updated_at, signature_freshness, events_ingested, last_ingested_at)
           values ($1,$2,'healthy',$3,$4,$5,now())
           on conflict (organisation_id, source) do update set
             status='healthy',
             signature_updated_at=coalesce(excluded.signature_updated_at, endpoint.scanner_health.signature_updated_at),
             signature_freshness=excluded.signature_freshness,
             events_ingested=endpoint.scanner_health.events_ingested + excluded.events_ingested,
             last_ingested_at=now()`,
          [p.orgId, b.data.source, b.data.signature_updated_at ?? null, freshness, inserted.length],
        );

        await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "defensive.ingest", targetType: "organisation", targetId: p.orgId, result: "success", requestId: req.id, metadata: { source: b.data.source, count: inserted.length, freshness } });
        return reply.code(202).send({ accepted: inserted.length, source: b.data.source, signature_freshness: freshness });
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/defensive/correlate`,
    config: { access: "incident.manage" },
    handler: async (req, reply) =>
      scoped(c, req, "incident.manage", async (cl, p) => {
        const rows = (await cl.query<{
          id: string; source: string; host_label: string; title: string; severity: string;
          confidence: string; mitre_attack_ref: string | null; occurred_at: string;
        }>(
          `select id, source, host_label, title, severity, confidence, mitre_attack_ref, occurred_at
             from endpoint.defensive_events
            where organisation_id=$1 and occurred_at >= now() - interval '7 days'
            order by occurred_at asc limit 200`,
          [p.orgId],
        )).rows;

        const byHost = new Map<string, typeof rows>();
        for (const r of rows) {
          const arr = byHost.get(r.host_label) ?? [];
          arr.push(r);
          byHost.set(r.host_label, arr);
        }

        const created = [];
        for (const [host, events] of byHost.entries()) {
          const sources = [...new Set(events.map((e) => e.source))];
          if (sources.length < 2) continue; // Only cross-source correlations
          const mitre = [...new Set(events.map((e) => e.mitre_attack_ref).filter(Boolean))] as string[];
          const maxSev = events.reduce((m, e) => (SEV_RANK[e.severity] ?? 0) > (SEV_RANK[m] ?? 0) ? e.severity : m, "low");
          const severity = maxSev === "info" ? "low" : maxSev;
          const confidence = sources.length >= 3 ? "high" : "medium";
          const timeline = events.slice(-15).map((e) => ({
            occurred_at: e.occurred_at, source: e.source, title: e.title, severity: e.severity, mitre: e.mitre_attack_ref,
          }));
          const title = `Cross-source activity on ${host} (${sources.join(" + ")})`;
          const ins = await cl.query(
            `insert into incidents.cross_source_correlations (
               organisation_id, host_label, title, sources, mitre_refs, timeline, severity, confidence, event_count
             ) values ($1,$2,$3,$4::jsonb,$5::jsonb,$6::jsonb,$7,$8,$9) returning *`,
            [p.orgId, host, title, JSON.stringify(sources), JSON.stringify(mitre), JSON.stringify(timeline), severity, confidence, events.length],
          );
          created.push(ins.rows[0]);
        }
        return reply.code(201).send({ created_count: created.length, correlations: created });
      }),
  });

  app.route({
    method: "PATCH",
    url: `${O}/:orgId/defensive/correlations/:id/suppress`,
    config: { access: "incident.manage" },
    handler: async (req) =>
      scoped(c, req, "incident.manage", async (cl, p) => {
        const id = uuid.safeParse((req.params as { id: string }).id);
        const b = z.object({ suppressed: z.boolean(), suppression_reason: z.string().max(400).optional() }).strict().safeParse(req.body);
        if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid suppression payload");
        const upd = await cl.query(
          `update incidents.cross_source_correlations
              set suppressed=$3, suppression_reason=$4, updated_at=now()
            where organisation_id=$1 and id=$2 returning *`,
          [p.orgId, id.data, b.data.suppressed, b.data.suppression_reason ?? null],
        );
        if (!upd.rows[0]) throw notFound();
        return upd.rows[0];
      }),
  });
}
