import { createHash } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import * as apps from "../org/apps.js";
import * as sec from "../org/security.js";
import { sanitizeFindingText } from "./vulnerabilities.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const uuid = z.string().uuid();

export interface ExtractedComponent {
  name: string;
  version: string;
  ecosystem: "npm" | "PyPI" | "Go" | "Maven";
  purl: string;
}

/** Deterministic lockfile SBOM extractor supporting direct & transitive packages without executing code. */
export function extractLockfileComponents(lockfileName: string, content: string): ExtractedComponent[] {
  const name = lockfileName.toLowerCase();
  const seen = new Map<string, ExtractedComponent>();
  const add = (pkg: string, ver: string, ecosystem: ExtractedComponent["ecosystem"]) => {
    const cleanPkg = pkg.trim().slice(0, 180);
    const cleanVer = ver.trim().replace(/^[\^~>=<v]+/, "").slice(0, 80);
    if (!cleanPkg || !cleanVer || cleanVer === "*") return;
    const key = `${ecosystem}:${cleanPkg}@${cleanVer}`;
    if (seen.has(key)) return;
    const type = ecosystem === "npm" ? "npm" : ecosystem === "PyPI" ? "pypi" : ecosystem === "Go" ? "golang" : "maven";
    seen.set(key, { name: cleanPkg, version: cleanVer, ecosystem, purl: `pkg:${type}/${encodeURIComponent(cleanPkg)}@${encodeURIComponent(cleanVer)}` });
  };

  if (name.endsWith("package-lock.json")) {
    try {
      const parsed = JSON.parse(content) as { packages?: Record<string, { version?: string }>; dependencies?: Record<string, { version?: string }> };
      if (parsed.packages && typeof parsed.packages === "object") {
        for (const [k, meta] of Object.entries(parsed.packages)) {
          if (!k || !meta?.version) continue;
          const idx = k.lastIndexOf("node_modules/");
          const pkgName = idx >= 0 ? k.slice(idx + "node_modules/".length) : k;
          add(pkgName, String(meta.version), "npm");
        }
      } else if (parsed.dependencies && typeof parsed.dependencies === "object") {
        for (const [pkgName, meta] of Object.entries(parsed.dependencies)) {
          if (meta?.version) add(pkgName, String(meta.version), "npm");
        }
      }
    } catch {
      throw new AppError(400, "invalid_lockfile", "Malformed package-lock.json");
    }
  } else if (name.endsWith("pnpm-lock.yaml")) {
    for (const line of content.split(/\r?\n/)) {
      const m = line.match(/^\s*['"]?\/?(@?[a-zA-Z0-9._/-]+)@([0-9][0-9A-Za-z.+-]*)(?:\([^)]*\))?['"]?:\s*$/);
      if (m) add(m[1]!, m[2]!, "npm");
    }
  } else if (name.endsWith("requirements.txt")) {
    for (const raw of content.split(/\r?\n/)) {
      const line = raw.split("#")[0]?.trim() ?? "";
      const m = line.match(/^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.-]+)/);
      if (m) add(m[1]!, m[2]!, "PyPI");
    }
  } else if (name.endsWith("go.mod")) {
    for (const line of content.split(/\r?\n/)) {
      const m = line.match(/^\s*([a-zA-Z0-9._/-]+)\s+v([0-9][0-9A-Za-z.+-]*)/);
      if (m && !m[1]!.startsWith("go")) add(m[1]!, m[2]!, "Go");
    }
  } else if (name.endsWith("pom.xml")) {
    const depRe = /<dependency>[\s\S]*?<groupId>([^<]+)<\/groupId>[\s\S]*?<artifactId>([^<]+)<\/artifactId>[\s\S]*?<version>([^<${}]+)<\/version>[\s\S]*?<\/dependency>/g;
    let m: RegExpExecArray | null;
    while ((m = depRe.exec(content)) !== null) {
      add(`${m[1]!.trim()}:${m[2]!.trim()}`, m[3]!.trim(), "Maven");
    }
  } else {
    throw new AppError(400, "unsupported_lockfile", "Supported lockfiles: package-lock.json, pnpm-lock.yaml, requirements.txt, go.mod, pom.xml");
  }
  return [...seen.values()].slice(0, 500);
}

export function diffFindingFingerprints(prev: string[], curr: string[]) {
  const prevSet = new Set(prev);
  const currSet = new Set(curr);
  const added = curr.filter((x) => !prevSet.has(x));
  const existing = curr.filter((x) => prevSet.has(x));
  const resolved = prev.filter((x) => !currSet.has(x));
  return { added, existing, resolved };
}

export function registerSupplyChainRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  app.route({
    method: "POST",
    url: `${O}/:orgId/repositories/:repoId/scan-lockfile`,
    config: { access: "application.manage" },
    handler: async (req, reply) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const repoId = uuid.safeParse((req.params as { repoId: string }).repoId);
        const body = z
          .object({
            lockfile_name: z.enum(["package-lock.json", "pnpm-lock.yaml", "requirements.txt", "go.mod", "pom.xml"]),
            content: z.string().min(4).max(250_000),
            commit_sha: z.string().regex(/^[0-9a-f]{7,40}$/i).optional(),
            findings: z
              .array(
                z.object({
                  advisory_id: z.string().max(100).optional().nullable(),
                  title: z.string().min(2).max(280),
                  severity: z.enum(["low", "medium", "high", "critical"]),
                  component_name: z.string().max(180).optional().nullable(),
                  installed_version: z.string().max(80).optional().nullable(),
                  fixed_version: z.string().max(80).optional().nullable(),
                  evidence: z.string().max(1000).optional().nullable(),
                }).strict(),
              )
              .max(100)
              .default([]),
          })
          .strict()
          .safeParse(req.body);
        if (!repoId.success || !body.success) throw new AppError(400, "invalid_body", "Invalid lockfile scan payload");

        const repo = (
          await cl.query<{ id: string; application_id: string; name: string }>(
            "select id, application_id, name from security.repositories where organisation_id=$1 and id=$2",
            [p.orgId, repoId.data],
          )
        ).rows[0];
        if (!repo || !(await apps.hasAppAccess(cl, p, repo.application_id))) throw notFound();

        const components = extractLockfileComponents(body.data.lockfile_name, body.data.content);
        for (const comp of components) {
          await cl.query(
            `insert into security.sbom_components (organisation_id, repository_id, name, version, ecosystem, purl, last_seen_at)
             values ($1,$2,$3,$4,$5,$6,now())
             on conflict (organisation_id, repository_id, ecosystem, name, version) do update set purl=excluded.purl, last_seen_at=now()`,
            [p.orgId, repo.id, comp.name, comp.version, comp.ecosystem, comp.purl],
          );
        }

        const currFps: string[] = [];
        for (const f of body.data.findings) {
          const fp = createHash("sha256")
            .update(JSON.stringify(["lockfile", f.advisory_id ?? "", f.component_name ?? "", f.title]))
            .digest("hex")
            .slice(0, 40);
          currFps.push(fp);
          await cl.query(
            `insert into security.vulnerability_findings (
               organisation_id, application_id, repository_id, fingerprint, advisory_id, title, severity,
               source, component_name, installed_version, fixed_version, evidence, remediation, status, last_observed_at
             ) values ($1,$2,$3,$4,$5,$6,$7,'osv',$8,$9,$10,$11,$12,'open',now())
             on conflict (organisation_id, repository_id, fingerprint) do update set
               severity=excluded.severity, fixed_version=excluded.fixed_version, evidence=excluded.evidence,
               last_observed_at=now()`,
            [
              p.orgId,
              repo.application_id,
              repo.id,
              fp,
              f.advisory_id ?? null,
              sanitizeFindingText(f.title, 280) ?? f.title,
              f.severity,
              f.component_name ?? null,
              f.installed_version ?? null,
              f.fixed_version ?? null,
              sanitizeFindingText(f.evidence, 1000),
              f.fixed_version ? `Upgrade ${f.component_name ?? "dependency"} to ${f.fixed_version} via reviewed PR.` : "Review upstream advisory and pin patched release.",
            ],
          );
        }

        const prevScan = (
          await cl.query<{ finding_fingerprints: string[] }>(
            `select finding_fingerprints from security.repository_scans
              where organisation_id=$1 and repository_id=$2 order by created_at desc limit 1`,
            [p.orgId, repo.id],
          )
        ).rows[0];
        const prevFps = Array.isArray(prevScan?.finding_fingerprints) ? prevScan.finding_fingerprints.map(String) : [];
        const diff = diffFindingFingerprints(prevFps, currFps);

        const scanIns = await cl.query(
          `insert into security.repository_scans (
             organisation_id, repository_id, scan_source, lockfile_name, commit_sha,
             components_count, total_findings, new_findings_count, existing_findings_count,
             resolved_findings_count, finding_fingerprints, diff_summary, triggered_by
           ) values ($1,$2,'lockfile',$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb,$12)
           returning *`,
          [
            p.orgId,
            repo.id,
            body.data.lockfile_name,
            body.data.commit_sha ?? null,
            components.length,
            currFps.length,
            diff.added.length,
            diff.existing.length,
            diff.resolved.length,
            JSON.stringify(currFps),
            JSON.stringify({ added: diff.added.length, existing: diff.existing.length, resolved: diff.resolved.length }),
            p.userId,
          ],
        );
        await cl.query(
          `update security.repositories set last_scan_at=now(), last_scan_source='lockfile', updated_at=now()
            where organisation_id=$1 and id=$2`,
          [p.orgId, repo.id],
        );
        await writeAudit(cl, {
          orgId: p.orgId,
          actorId: p.userId,
          action: "repository.scan_lockfile",
          targetType: "repository",
          targetId: repo.id,
          result: "success",
          requestId: req.id,
          metadata: { lockfile: body.data.lockfile_name, components: components.length, added: diff.added.length, resolved: diff.resolved.length },
        });
        return reply.code(201).send({
          scan: scanIns.rows[0],
          components_extracted: components.length,
          diff: { new_findings: diff.added.length, existing_findings: diff.existing.length, resolved_findings: diff.resolved.length },
        });
      }),
  });

  app.route({
    method: "GET",
    url: `${O}/:orgId/repositories/:repoId/scans`,
    config: { access: "application.read" },
    handler: async (req) =>
      scoped(c, req, "application.read", async (cl, p) => {
        const repoId = uuid.safeParse((req.params as { repoId: string }).repoId);
        if (!repoId.success) throw notFound();
        const repo = (await cl.query<{ application_id: string }>("select application_id from security.repositories where organisation_id=$1 and id=$2", [p.orgId, repoId.data])).rows[0];
        if (!repo || !(await apps.hasAppAccess(cl, p, repo.application_id))) throw notFound();
        const rows = (
          await cl.query(
            `select id, scan_source, lockfile_name, commit_sha, components_count, total_findings,
                    new_findings_count, existing_findings_count, resolved_findings_count, diff_summary, created_at
               from security.repository_scans
              where organisation_id=$1 and repository_id=$2
              order by created_at desc limit 20`,
            [p.orgId, repoId.data],
          )
        ).rows;
        return { scans: rows };
      }),
  });

  app.route({
    method: "GET",
    url: `${O}/:orgId/remediation-prs`,
    config: { access: "application.read" },
    handler: async (req) =>
      scoped(c, req, "application.read", async (cl, p) => {
        const rows = (
          await cl.query(
            `select pr.*, r.name as repository_name, r.application_id
               from security.remediation_pr_proposals pr
               join security.repositories r on r.organisation_id=pr.organisation_id and r.id=pr.repository_id
              where pr.organisation_id=$1
              order by pr.created_at desc limit 50`,
            [p.orgId],
          )
        ).rows;
        const visible = [];
        for (const r of rows) if (await apps.hasAppAccess(cl, p, String(r.application_id))) visible.push(r);
        return { proposals: visible };
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/remediation-prs`,
    config: { access: "application.manage" },
    handler: async (req, reply) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const b = z
          .object({
            repository_id: uuid,
            finding_id: uuid.optional().nullable(),
            package_name: z.string().min(1).max(180),
            from_version: z.string().min(1).max(80),
            to_version: z.string().min(1).max(80),
            target_branch: z.string().min(1).max(80).default("main"),
            authorization_attested: z.literal(true),
          })
          .strict()
          .safeParse(req.body);
        if (!b.success) throw new AppError(400, "invalid_body", "Valid PR proposal and authorization_attested=true required");
        const repo = (await cl.query<{ application_id: string; name: string }>("select application_id, name from security.repositories where organisation_id=$1 and id=$2", [p.orgId, b.data.repository_id])).rows[0];
        if (!repo || !(await apps.hasAppAccess(cl, p, repo.application_id))) throw notFound();
        const safePkg = b.data.package_name.replace(/[^a-zA-Z0-9._-]/g, "-").slice(0, 40);
        const branchName = `sentinel/bump-${safePkg}-${b.data.to_version.replace(/[^a-zA-Z0-9._-]/g, "")}`;
        const title = `chore(deps): bump ${b.data.package_name} from ${b.data.from_version} to ${b.data.to_version}`;
        const patchPreview = `--- a/package.json\n+++ b/package.json\n@@ -1,3 +1,3 @@\n-  "${b.data.package_name}": "${b.data.from_version}"\n+  "${b.data.package_name}": "${b.data.to_version}"\n# Review manually before creating branch/PR. Auto-merge is disabled.`;
        const ins = await cl.query(
          `insert into security.remediation_pr_proposals (
             organisation_id, repository_id, finding_id, title, branch_name, target_branch,
             package_name, from_version, to_version, patch_preview, authorization_attested,
             auto_merge_allowed, status, proposer_id
           ) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,true,false,'pending_approval',$11)
           returning *`,
          [p.orgId, b.data.repository_id, b.data.finding_id ?? null, title, branchName, b.data.target_branch, b.data.package_name, b.data.from_version, b.data.to_version, patchPreview, p.userId],
        );
        await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "remediation_pr.propose", targetType: "repository", targetId: b.data.repository_id, result: "success", requestId: req.id, metadata: { package: b.data.package_name, to_version: b.data.to_version } });
        return reply.code(201).send(ins.rows[0]);
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/remediation-prs/:id/approve`,
    config: { access: "response.approve" },
    handler: async (req) =>
      scoped(c, req, "response.approve", async (cl, p, u) => {
        await sec.requireStepUp(cl, u.id, u.sessionId);
        const id = uuid.safeParse((req.params as { id: string }).id);
        const b = z.object({ decision_note: z.string().max(400).optional() }).strict().safeParse(req.body ?? {});
        if (!id.success || !b.success) throw notFound();
        const upd = await cl.query(
          `update security.remediation_pr_proposals
              set status='approved_ready', approver_id=$3, decision_note=$4, updated_at=now()
            where organisation_id=$1 and id=$2 and status='pending_approval'
            returning *`,
          [p.orgId, id.data, p.userId, b.data.decision_note ?? "Approved for manual branch/PR publication (auto-merge disabled)."],
        );
        if (!upd.rows[0]) throw notFound();
        await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "remediation_pr.approve", targetType: "remediation_pr", targetId: id.data, result: "success", requestId: req.id });
        return upd.rows[0];
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/remediation-prs/:id/reject`,
    config: { access: "response.approve" },
    handler: async (req) =>
      scoped(c, req, "response.approve", async (cl, p) => {
        const id = uuid.safeParse((req.params as { id: string }).id);
        const b = z.object({ decision_note: z.string().max(400).optional() }).strict().safeParse(req.body ?? {});
        if (!id.success || !b.success) throw notFound();
        const upd = await cl.query(
          `update security.remediation_pr_proposals
              set status='rejected', approver_id=$3, decision_note=$4, updated_at=now()
            where organisation_id=$1 and id=$2 and status='pending_approval'
            returning *`,
          [p.orgId, id.data, p.userId, b.data.decision_note ?? "Rejected by reviewer."],
        );
        if (!upd.rows[0]) throw notFound();
        await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "remediation_pr.reject", targetType: "remediation_pr", targetId: id.data, result: "success", requestId: req.id });
        return upd.rows[0];
      }),
  });
}
