import type { FastifyInstance } from "fastify";
import { AppError } from "../errors.js";
import { writeAudit } from "../audit.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

interface CisaKevEntry {
  cveID: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  dateAdded?: string;
  shortDescription?: string;
  requiredAction?: string;
}

export function registerThreatIntelRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  app.route({ method: "GET", url: `${O}/:orgId/threat-intel`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const q = (req.query as { source?: string; q?: string }) ?? {};
      const conds: string[] = [];
      const params: unknown[] = [];
      if (q.source && ["cisa_kev", "mitre_attack", "osv", "ghsa"].includes(q.source)) {
        params.push(q.source);
        conds.push(`source = $${params.length}`);
      }
      if (q.q && q.q.trim()) {
        params.push(`%${q.q.trim()}%`);
        conds.push(`(external_id ilike $${params.length} or title ilike $${params.length} or coalesce(affected_product,'') ilike $${params.length})`);
      }
      const where = conds.length ? `where ${conds.join(" and ")}` : "";
      const entries = (await cl.query(
        `select id, source, external_id, title, severity, description, affected_product, reference_url, published_at, fetched_at
         from intelligence.threat_intel_entries ${where}
         order by published_at desc nulls last, fetched_at desc limit 120`,
        params,
      )).rows;

      const matched = (await cl.query(
        `select vf.id, vf.advisory_id, vf.title, vf.severity, vf.component_name, vf.status, r.name as repository_name
         from security.vulnerability_findings vf
         join security.repositories r on r.organisation_id=vf.organisation_id and r.id=vf.repository_id
         where vf.organisation_id=$1 and vf.is_kev=true
         order by vf.last_observed_at desc limit 50`,
        [p.orgId],
      )).rows;

      const counts = (await cl.query<{ source: string; n: number; last_fetched: string | null }>(
        `select source, count(*)::int as n, max(fetched_at) as last_fetched
         from intelligence.threat_intel_entries group by source`,
      )).rows;

      return { entries, matched_kev_vulnerabilities: matched, sources: counts };
    }) });

  /** Refreshes latest CISA KEV entries (bounded, cached, public source) and enriches workspace vulnerability findings. */
  app.route({ method: "POST", url: `${O}/:orgId/threat-intel/refresh`, config: { access: "application.manage" }, handler: async (req) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const recent = (await cl.query<{ n: number }>(
        "select count(*)::int as n from intelligence.threat_intel_entries where source='cisa_kev' and fetched_at > now() - interval '1 hour'",
      )).rows[0]?.n ?? 0;

      let fetchedCount = 0;
      if (recent === 0) {
        let data: { vulnerabilities?: CisaKevEntry[] };
        try {
          const r = await fetch(CISA_KEV_URL, { signal: AbortSignal.timeout(12000) });
          if (!r.ok) throw new Error(`HTTP ${r.status}`);
          data = (await r.json()) as { vulnerabilities?: CisaKevEntry[] };
        } catch (err) {
          throw new AppError(502, "threat_intel_upstream", `CISA KEV feed temporarily unavailable: ${err instanceof Error ? err.message : "network error"}`);
        }
        const latest = (data.vulnerabilities ?? [])
          .sort((a, b) => String(b.dateAdded ?? "").localeCompare(String(a.dateAdded ?? "")))
          .slice(0, 200);
        for (const v of latest) {
          if (!v.cveID) continue;
          await cl.query(
            `insert into intelligence.threat_intel_entries
               (source, external_id, title, severity, description, affected_product, reference_url, published_at, fetched_at)
             values ('cisa_kev', $1, $2, 'critical', $3, $4, $5, $6, now())
             on conflict (source, external_id) do update set
               title=excluded.title, description=excluded.description, affected_product=excluded.affected_product, fetched_at=now()`,
            [
              v.cveID,
              (v.vulnerabilityName || v.cveID).slice(0, 260),
              (v.shortDescription || v.requiredAction || "").slice(0, 1000),
              [v.vendorProject, v.product].filter(Boolean).join(" ").slice(0, 200) || null,
              `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cveID)}`,
              v.dateAdded ? new Date(v.dateAdded) : null,
            ],
          );
          fetchedCount++;
        }
      }

      // Enrich workspace vulnerabilities against cached CISA KEV catalog (never auto-classifies accounts malicious)
      const enriched = await cl.query(
        `update security.vulnerability_findings vf
         set is_kev = true, updated_at = now()
         where vf.organisation_id = $1
           and vf.is_kev = false
           and exists (
             select 1 from intelligence.threat_intel_entries ti
             where ti.source = 'cisa_kev' and upper(ti.external_id) = upper(vf.advisory_id)
           )`,
        [p.orgId],
      );

      await writeAudit(cl, {
        orgId: p.orgId, actorId: p.userId, action: "threat_intel.refresh", targetType: "threat_intel",
        result: "success", requestId: req.id, metadata: { fetched_kev: fetchedCount, enriched_vulns: enriched.rowCount ?? 0, cached: recent > 0 },
      });

      return { cached: recent > 0, fetched_kev: fetchedCount, enriched_vulnerabilities: enriched.rowCount ?? 0 };
    }) });
}
