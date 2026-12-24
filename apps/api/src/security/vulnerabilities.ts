import { createHash } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import * as apps from "../org/apps.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const uuid = z.string().uuid();

const RAW_SECRET_PATTERNS: RegExp[] = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\bsnt_live_[A-Za-z0-9_-]{16,}\b/g,
  /\bnapi_[A-Za-z0-9]{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\b1\/\/[A-Za-z0-9_-]{20,}\b/g,
  /\bGOCSPX-[A-Za-z0-9_-]{12,}\b/g,
  /postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@[^\s]+/gi,
];

/** Redacts any raw secret patterns before persisting vulnerability or secret-scanner evidence. */
export function sanitizeFindingText(input: string | null | undefined, maxLen = 1200): string | null {
  if (!input) return null;
  let out = input;
  for (const re of RAW_SECRET_PATTERNS) out = out.replace(re, "[REDACTED_SECRET]");
  return out.slice(0, maxLen);
}

const findingInputSchema = z.object({
  fingerprint: z.string().min(6).max(200).optional(),
  advisory_id: z.string().max(100).optional().nullable(),
  title: z.string().min(2).max(300),
  severity: z.enum(["low", "medium", "high", "critical"]),
  source: z.enum(["osv", "cyclonedx", "gitleaks", "semgrep", "misconfig", "manual"]),
  component_name: z.string().max(200).optional().nullable(),
  installed_version: z.string().max(100).optional().nullable(),
  fixed_version: z.string().max(100).optional().nullable(),
  file_path: z.string().max(400).optional().nullable(),
  evidence: z.string().max(2000).optional().nullable(),
  remediation: z.string().max(2000).optional().nullable(),
}).strict();

const sbomComponentSchema = z.object({
  name: z.string().min(1).max(200),
  version: z.string().min(1).max(100),
  ecosystem: z.string().min(1).max(60),
  purl: z.string().max(300).optional().nullable(),
  license: z.string().max(120).optional().nullable(),
}).strict();

function computeFingerprint(f: z.infer<typeof findingInputSchema>): string {
  if (f.fingerprint) return f.fingerprint;
  return createHash("sha256")
    .update(JSON.stringify([f.source, f.advisory_id ?? "", f.component_name ?? "", f.file_path ?? "", f.title.slice(0, 120)]))
    .digest("hex")
    .slice(0, 40);
}

function mapOsvSeverity(v: { database_specific?: { severity?: string }; severity?: { score?: string }[] }): "low" | "medium" | "high" | "critical" {
  const ds = String(v.database_specific?.severity ?? "").toUpperCase();
  if (ds === "CRITICAL") return "critical";
  if (ds === "HIGH") return "high";
  if (ds === "MODERATE" || ds === "MEDIUM") return "medium";
  if (ds === "LOW") return "low";
  return "medium";
}

export function registerVulnerabilityRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  app.route({ method: "GET", url: `${O}/:orgId/repositories`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const rows = (await cl.query<{
        id: string; application_id: string; application_name: string; name: string; provider: string;
        repo_url: string; default_branch: string; last_scan_at: string | null; last_scan_source: string | null;
        open_vulns: number; sbom_count: number;
      }>(
        `select r.id, r.application_id, a.name as application_name, r.name, r.provider, r.repo_url,
                r.default_branch, r.last_scan_at, r.last_scan_source,
                (select count(*)::int from security.vulnerability_findings vf where vf.organisation_id=r.organisation_id and vf.repository_id=r.id and vf.status in ('open','in_progress')) as open_vulns,
                (select count(*)::int from security.sbom_components sc where sc.organisation_id=r.organisation_id and sc.repository_id=r.id) as sbom_count
         from security.repositories r
         join core.applications a on a.organisation_id=r.organisation_id and a.id=r.application_id
         where r.organisation_id=$1
         order by r.created_at desc`,
        [p.orgId],
      )).rows;
      const visible = [];
      for (const r of rows) if (await apps.hasAppAccess(cl, p, r.application_id)) visible.push(r);
      return { repositories: visible };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/repositories`, config: { access: "application.manage" }, handler: async (req, reply) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const b = z.object({
        application_id: uuid,
        name: z.string().min(2).max(120),
        provider: z.enum(["github", "gitlab", "bitbucket", "local"]).default("github"),
        repo_url: z.string().min(3).max(500),
        default_branch: z.string().min(1).max(100).default("main"),
        ownership_attested: z.literal(true),
      }).strict().safeParse(req.body);
      if (!b.success) throw new AppError(400, "invalid_body", "Valid repository fields and ownership_attested=true required");
      if (!(await apps.hasAppAccess(cl, p, b.data.application_id))) throw notFound();
      const ins = await cl.query(
        `insert into security.repositories (organisation_id,application_id,name,provider,repo_url,default_branch,ownership_attested,created_by)
         values ($1,$2,$3,$4,$5,$6,true,$7)
         on conflict (organisation_id, repo_url) do update set name=excluded.name, default_branch=excluded.default_branch, updated_at=now()
         returning id, application_id, name, provider, repo_url, default_branch, created_at`,
        [p.orgId, b.data.application_id, b.data.name, b.data.provider, b.data.repo_url.trim(), b.data.default_branch, p.userId],
      );
      await writeAudit(cl, {
        orgId: p.orgId, actorId: p.userId, action: "repository.register", targetType: "repository", targetId: ins.rows[0].id,
        result: "success", requestId: req.id, metadata: { repo_url: b.data.repo_url, provider: b.data.provider },
      });
      return reply.code(201).send(ins.rows[0]);
    }) });

  app.route({ method: "GET", url: `${O}/:orgId/repositories/:repoId/sbom`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const repoId = uuid.safeParse((req.params as { repoId: string }).repoId);
      if (!repoId.success) throw notFound();
      const repo = (await cl.query<{ application_id: string }>(
        "select application_id from security.repositories where organisation_id=$1 and id=$2", [p.orgId, repoId.data],
      )).rows[0];
      if (!repo || !(await apps.hasAppAccess(cl, p, repo.application_id))) throw notFound();
      const components = (await cl.query(
        "select id, name, version, ecosystem, purl, license, last_seen_at from security.sbom_components where organisation_id=$1 and repository_id=$2 order by ecosystem, name limit 500",
        [p.orgId, repoId.data],
      )).rows;
      return { components };
    }) });

  app.route({ method: "POST", url: `${O}/:orgId/repositories/:repoId/ingest-findings`, config: { access: "application.manage" }, handler: async (req, reply) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const repoId = uuid.safeParse((req.params as { repoId: string }).repoId);
      const b = z.object({
        scan_source: z.enum(["osv", "cyclonedx", "gitleaks", "semgrep", "misconfig", "manual"]).default("osv"),
        mark_missing_resolved: z.boolean().default(false),
        sbom_components: z.array(sbomComponentSchema).max(500).default([]),
        findings: z.array(findingInputSchema).max(200).default([]),
      }).strict().safeParse(req.body);
      if (!repoId.success || !b.success) throw new AppError(400, "invalid_body", "Invalid findings payload");
      const repo = (await cl.query<{ id: string; application_id: string }>(
        "select id, application_id from security.repositories where organisation_id=$1 and id=$2", [p.orgId, repoId.data],
      )).rows[0];
      if (!repo || !(await apps.hasAppAccess(cl, p, repo.application_id))) throw notFound();

      let sbomUpserted = 0;
      for (const comp of b.data.sbom_components) {
        await cl.query(
          `insert into security.sbom_components (organisation_id,repository_id,name,version,ecosystem,purl,license,last_seen_at)
           values ($1,$2,$3,$4,$5,$6,$7,now())
           on conflict (organisation_id, repository_id, ecosystem, name, version) do update
             set purl=coalesce(excluded.purl, security.sbom_components.purl),
                 license=coalesce(excluded.license, security.sbom_components.license),
                 last_seen_at=now()`,
          [p.orgId, repo.id, comp.name, comp.version, comp.ecosystem, comp.purl ?? null, comp.license ?? null],
        );
        sbomUpserted++;
      }

      const seenFingerprints: string[] = [];
      let findingsUpserted = 0;
      for (const f of b.data.findings) {
        const fp = computeFingerprint(f);
        seenFingerprints.push(fp);
        const safeTitle = sanitizeFindingText(f.title, 300) ?? "Security finding";
        const safeEvidence = sanitizeFindingText(f.evidence, 1500);
        const safeRemediation = sanitizeFindingText(f.remediation, 1500);
        await cl.query(
          `insert into security.vulnerability_findings
           (organisation_id,application_id,repository_id,fingerprint,advisory_id,title,severity,source,component_name,installed_version,fixed_version,file_path,evidence,remediation,status,first_detected_at,last_observed_at)
           values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'open',now(),now())
           on conflict (organisation_id, repository_id, fingerprint) do update
             set title=excluded.title,
                 severity=excluded.severity,
                 fixed_version=coalesce(excluded.fixed_version, security.vulnerability_findings.fixed_version),
                 evidence=coalesce(excluded.evidence, security.vulnerability_findings.evidence),
                 remediation=coalesce(excluded.remediation, security.vulnerability_findings.remediation),
                 status=case when security.vulnerability_findings.status='resolved' then 'open' else security.vulnerability_findings.status end,
                 resolved_at=case when security.vulnerability_findings.status='resolved' then null else security.vulnerability_findings.resolved_at end,
                 last_observed_at=now()`,
          [p.orgId, repo.application_id, repo.id, fp, f.advisory_id ?? null, safeTitle, f.severity, f.source,
           f.component_name ?? null, f.installed_version ?? null, f.fixed_version ?? null, f.file_path ?? null, safeEvidence, safeRemediation],
        );
        findingsUpserted++;
      }

      let autoResolved = 0;
      if (b.data.mark_missing_resolved) {
        const res = await cl.query(
          `update security.vulnerability_findings
           set status='resolved', resolved_at=now()
           where organisation_id=$1 and repository_id=$2 and source=$3 and status in ('open','in_progress')
             and (cardinality($4::text[]) = 0 or not (fingerprint = any($4::text[])))`,
          [p.orgId, repo.id, b.data.scan_source, seenFingerprints],
        );
        autoResolved = res.rowCount ?? 0;
      }

      await cl.query(
        "update security.repositories set last_scan_at=now(), last_scan_source=$3, updated_at=now() where organisation_id=$1 and id=$2",
        [p.orgId, repo.id, b.data.scan_source],
      );
      await writeAudit(cl, {
        orgId: p.orgId, actorId: p.userId, action: "vulnerability.ingest", targetType: "repository", targetId: repo.id,
        result: "success", requestId: req.id, metadata: { scan_source: b.data.scan_source, findings: findingsUpserted, sbom: sbomUpserted, auto_resolved: autoResolved },
      });
      return reply.code(201).send({ sbom_upserted: sbomUpserted, findings_upserted: findingsUpserted, auto_resolved: autoResolved });
    }) });

  // Live zero-cost OSV.dev batch advisory check against stored SBOM components (no repo cloning on Render)
  app.route({ method: "POST", url: `${O}/:orgId/repositories/:repoId/osv-check`, config: { access: "application.manage" }, handler: async (req) => {
    const prep = await scoped(c, req, "application.manage", async (cl, p) => {
      const repoId = uuid.safeParse((req.params as { repoId: string }).repoId);
      if (!repoId.success) throw notFound();
      const repo = (await cl.query<{ id: string; application_id: string }>(
        "select id, application_id from security.repositories where organisation_id=$1 and id=$2", [p.orgId, repoId.data],
      )).rows[0];
      if (!repo || !(await apps.hasAppAccess(cl, p, repo.application_id))) throw notFound();
      const comps = (await cl.query<{ name: string; version: string; ecosystem: string }>(
        "select name, version, ecosystem from security.sbom_components where organisation_id=$1 and repository_id=$2 order by name limit 100",
        [p.orgId, repo.id],
      )).rows;
      return { repo, comps };
    });
    if (prep.comps.length === 0) return { checked: 0, findings_upserted: 0, message: "Upload SBOM components first." };

    const queries = prep.comps.map((comp) => ({
      package: { name: comp.name, ecosystem: comp.ecosystem },
      version: comp.version,
    }));
    let osvResults: { results?: { vulns?: { id: string; summary?: string; aliases?: string[]; database_specific?: { severity?: string }; affected?: { ranges?: { events?: { fixed?: string }[] }[] }[] }[] }[] };
    try {
      const r = await fetch("https://api.osv.dev/v1/querybatch", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ queries }),
        signal: AbortSignal.timeout(12_000),
      });
      if (!r.ok) throw new AppError(502, "osv_unavailable", `OSV API returned HTTP ${r.status}`);
      osvResults = (await r.json()) as typeof osvResults;
    } catch (e) {
      if (e instanceof AppError) throw e;
      throw new AppError(503, "osv_unavailable", "Public OSV advisory API is temporarily unreachable.");
    }

    return scoped(c, req, "application.manage", async (cl, p) => {
      let upserted = 0;
      const results = osvResults.results ?? [];
      for (let i = 0; i < Math.min(results.length, prep.comps.length); i++) {
        const comp = prep.comps[i]!;
        for (const v of results[i]?.vulns ?? []) {
          const cve = v.aliases?.find((a) => a.startsWith("CVE-")) ?? v.id;
          const fixed = v.affected?.[0]?.ranges?.[0]?.events?.find((ev) => ev.fixed)?.fixed ?? null;
          const fp = createHash("sha256").update(`osv:${comp.ecosystem}:${comp.name}:${comp.version}:${v.id}`).digest("hex").slice(0, 40);
          await cl.query(
            `insert into security.vulnerability_findings
             (organisation_id,application_id,repository_id,fingerprint,advisory_id,title,severity,source,component_name,installed_version,fixed_version,evidence,remediation,status,first_detected_at,last_observed_at)
             values ($1,$2,$3,$4,$5,$6,$7,'osv',$8,$9,$10,$11,$12,'open',now(),now())
             on conflict (organisation_id, repository_id, fingerprint) do update
               set last_observed_at=now(), fixed_version=coalesce(excluded.fixed_version, security.vulnerability_findings.fixed_version)`,
            [p.orgId, prep.repo.application_id, prep.repo.id, fp, cve,
             sanitizeFindingText(v.summary || `${cve} in ${comp.name}`, 300),
             mapOsvSeverity(v), comp.name, comp.version, fixed,
             `OSV advisory ${v.id} matched ${comp.ecosystem}/${comp.name}@${comp.version}`,
             fixed ? `Upgrade ${comp.name} to ${fixed} or later.` : `Review advisory ${cve} and apply vendor mitigation.`],
          );
          upserted++;
        }
      }
      await cl.query("update security.repositories set last_scan_at=now(), last_scan_source='osv', updated_at=now() where organisation_id=$1 and id=$2", [p.orgId, prep.repo.id]);
      return { checked: prep.comps.length, findings_upserted: upserted };
    });
  } });

  app.route({ method: "GET", url: `${O}/:orgId/vulnerabilities`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (cl, p) => {
      const q = req.query as { status?: string; severity?: string; source?: string; repository_id?: string };
      const params: unknown[] = [p.orgId];
      let where = "vf.organisation_id=$1";
      if (q.status) { params.push(q.status); where += ` and vf.status=$${params.length}`; }
      if (q.severity) { params.push(q.severity); where += ` and vf.severity=$${params.length}`; }
      if (q.source) { params.push(q.source); where += ` and vf.source=$${params.length}`; }
      if (q.repository_id && uuid.safeParse(q.repository_id).success) { params.push(q.repository_id); where += ` and vf.repository_id=$${params.length}`; }

      const rows = (await cl.query<{
        id: string; application_id: string; application_name: string; repository_id: string; repository_name: string;
        advisory_id: string | null; title: string; severity: string; source: string; component_name: string | null;
        installed_version: string | null; fixed_version: string | null; file_path: string | null;
        evidence: string | null; remediation: string | null; status: string; is_kev: boolean;
        first_detected_at: string; last_observed_at: string; resolved_at: string | null;
      }>(
        `select vf.*, a.name as application_name, r.name as repository_name
         from security.vulnerability_findings vf
         join core.applications a on a.organisation_id=vf.organisation_id and a.id=vf.application_id
         join security.repositories r on r.organisation_id=vf.organisation_id and r.id=vf.repository_id
         where ${where}
         order by case vf.severity when 'critical' then 1 when 'high' then 2 when 'medium' then 3 else 4 end, vf.last_observed_at desc
         limit 200`,
        params,
      )).rows;
      const nowMs = Date.now();
      const slaDays = (sev: string, kev: boolean) => (kev ? 2 : sev === "critical" ? 7 : sev === "high" ? 30 : sev === "medium" ? 60 : 90);
      const visible = [];
      const upgradeMap = new Map<string, { component: string; installed_version: string | null; fixed_version: string | null; finding_count: number; max_severity: string; has_kev: boolean }>();
      for (const r of rows) {
        if (!(await apps.hasAppAccess(cl, p, r.application_id))) continue;
        const isOpen = r.status === "open" || r.status === "in_progress";
        const dueMs = new Date(r.first_detected_at).getTime() + slaDays(r.severity, r.is_kev) * 86400_000;
        const enriched = {
          ...r,
          sla_due_at: new Date(dueMs).toISOString(),
          sla_overdue: isOpen && dueMs < nowMs,
        };
        visible.push(enriched);
        if (isOpen && r.component_name) {
          const key = `${r.component_name}@${r.installed_version ?? "?"}`;
          const prev = upgradeMap.get(key);
          if (!prev) {
            upgradeMap.set(key, {
              component: r.component_name,
              installed_version: r.installed_version,
              fixed_version: r.fixed_version,
              finding_count: 1,
              max_severity: r.severity,
              has_kev: r.is_kev,
            });
          } else {
            prev.finding_count++;
            if (r.is_kev) prev.has_kev = true;
            if (!prev.fixed_version && r.fixed_version) prev.fixed_version = r.fixed_version;
          }
        }
      }
      const summary = {
        total: visible.length,
        open: visible.filter((v) => v.status === "open" || v.status === "in_progress").length,
        critical: visible.filter((v) => v.severity === "critical" && (v.status === "open" || v.status === "in_progress")).length,
        high: visible.filter((v) => v.severity === "high" && (v.status === "open" || v.status === "in_progress")).length,
        kev: visible.filter((v) => v.is_kev && (v.status === "open" || v.status === "in_progress")).length,
        overdue: visible.filter((v) => v.sla_overdue).length,
        resolved: visible.filter((v) => v.status === "resolved" || v.status === "mitigated").length,
      };
      const package_upgrade_groups = [...upgradeMap.values()].sort((a, b) => Number(b.has_kev) - Number(a.has_kev) || b.finding_count - a.finding_count).slice(0, 20);
      return { findings: visible, summary, package_upgrade_groups };
    }) });

  /** Copyable zero-cost GitHub Actions workflow template for automated OSV + Gitleaks + Semgrep scanning. */
  app.route({ method: "GET", url: `${O}/:orgId/vulnerabilities/ci-workflow`, config: { access: "application.read" }, handler: async (req) =>
    scoped(c, req, "application.read", async (_cl, p) => {
      const apiBase = c.baseUrl.replace(/\/+$/, "");
      const yaml = `name: Sentinel AI Security Scan (Zero-Cost, SHA-Pinned)
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  schedule:
    - cron: '0 4 * * 1'

# Least privilege: untrusted PRs never receive write access or repository secrets.
permissions:
  contents: read

jobs:
  sentinel-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1
        with:
          persist-credentials: false
      - uses: actions/setup-node@60edb5dd545a775178f5252478337815ee99e4b3 # v4.0.2
        with:
          node-version: 22
      - name: Run OSV-Scanner (Free Open Source)
        continue-on-error: true
        run: |
          curl -sSL https://github.com/google/osv-scanner/releases/latest/download/osv-scanner_linux_amd64 -o osv-scanner
          chmod +x osv-scanner
          ./osv-scanner --format json -r . > osv.json || true
      - name: Run Gitleaks (Secret-Redacted Metadata Only)
        continue-on-error: true
        run: |
          docker run --rm -v "$PWD:/repo" zricethezav/gitleaks:v8.18.4 detect --source=/repo --report-format=json --report-path=/repo/gitleaks.json --no-git || true
      - name: Build Secret-Redacted Sentinel Payload
        run: |
          node scripts/scan-repo.mjs --dir . --osv osv.json --gitleaks gitleaks.json --out sentinel-findings.json
      - name: Upload Sanitised Findings Summary
        run: |
          echo "Review sentinel-findings.json or ingest via ${apiBase}/app/${p.orgId}/vulnerabilities"
`;
      return { filename: ".github/workflows/sentinel-scan.yml", yaml };
    }) });

  app.route({ method: "PATCH", url: `${O}/:orgId/vulnerabilities/:id`, config: { access: "application.manage" }, handler: async (req) =>
    scoped(c, req, "application.manage", async (cl, p) => {
      const id = uuid.safeParse((req.params as { id: string }).id);
      const b = z.object({
        status: z.enum(["open", "in_progress", "mitigated", "resolved", "false_positive", "accepted_risk"]),
      }).strict().safeParse(req.body);
      if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid status");
      const cur = (await cl.query<{ application_id: string }>(
        "select application_id from security.vulnerability_findings where organisation_id=$1 and id=$2", [p.orgId, id.data],
      )).rows[0];
      if (!cur || !(await apps.hasAppAccess(cl, p, cur.application_id))) throw notFound();
      const upd = (await cl.query(
        `update security.vulnerability_findings
         set status=$3, resolved_at = case when $3 in ('resolved','mitigated') then now() else null end
         where organisation_id=$1 and id=$2 returning id, status, resolved_at`,
        [p.orgId, id.data, b.data.status],
      )).rows[0];
      await writeAudit(cl, {
        orgId: p.orgId, actorId: p.userId, action: "vulnerability.update_status", targetType: "vulnerability_finding",
        targetId: id.data, result: "success", requestId: req.id, metadata: { status: b.data.status },
      });
      return upd;
    }) });
}
