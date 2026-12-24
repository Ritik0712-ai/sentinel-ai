import { createHash } from "node:crypto";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { AppError, notFound } from "../errors.js";
import { writeAudit } from "../audit.js";
import { sanitizeFindingText } from "./vulnerabilities.js";
import type { Ctx, ScopedFn } from "../org/routes.js";

const uuid = z.string().uuid();

export interface CloudFindingDraft {
  checkCode: string;
  resourceId: string;
  resourceType: string;
  title: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  evidence: string;
  remediation: string;
}

const awsSnapshotSchema = z.object({
  s3_buckets: z.array(z.object({
    name: z.string().min(1).max(120),
    public_access_blocked: z.boolean(),
    encrypted: z.boolean(),
  }).strict()).max(100).default([]),
  security_groups: z.array(z.object({
    id: z.string().min(1).max(80),
    open_world_ports: z.array(z.number().int().min(1).max(65535)).max(40).default([]),
  }).strict()).max(100).default([]),
  iam: z.object({
    root_mfa_enabled: z.boolean().optional(),
    stale_access_keys: z.number().int().min(0).max(500).default(0),
    wildcard_admin_policies: z.number().int().min(0).max(500).default(0),
  }).strict().default({ stale_access_keys: 0, wildcard_admin_policies: 0 }),
  unencrypted_volumes: z.array(z.string().max(100)).max(100).default([]),
  cloudtrail_enabled: z.boolean().optional(),
  backup_enabled: z.boolean().optional(),
  notes: z.string().max(500).optional(),
}).strict();

const azureSnapshotSchema = z.object({
  storage_accounts: z.array(z.object({
    name: z.string().min(1).max(120),
    allow_blob_public_access: z.boolean(),
  }).strict()).max(100).default([]),
  nsg_rules: z.array(z.object({
    id: z.string().min(1).max(100),
    open_inbound_ports: z.array(z.number().int().min(1).max(65535)).max(40).default([]),
  }).strict()).max(100).default([]),
  rbac_owner_count: z.number().int().min(0).max(500).default(0),
  key_vaults: z.array(z.object({
    name: z.string().min(1).max(120),
    soft_delete_enabled: z.boolean(),
    purge_protection_enabled: z.boolean(),
  }).strict()).max(100).default([]),
  activity_log_exported: z.boolean().optional(),
  notes: z.string().max(500).optional(),
}).strict();

export function evaluateAwsSnapshot(snap: z.infer<typeof awsSnapshotSchema>): { checks: number; findings: CloudFindingDraft[] } {
  const findings: CloudFindingDraft[] = [];
  let checks = 0;
  for (const b of snap.s3_buckets) {
    checks += 2;
    if (!b.public_access_blocked) {
      findings.push({
        checkCode: "AWS-S3-PUBLIC",
        resourceId: `s3://${b.name}`,
        resourceType: "s3_bucket",
        title: `S3 bucket ${b.name} lacks Block Public Access`,
        severity: "critical",
        evidence: "public_access_blocked=false (metadata only; no object contents read).",
        remediation: "Enable all four S3 Block Public Access settings unless explicitly serving public static assets.",
      });
    }
    if (!b.encrypted) {
      findings.push({
        checkCode: "AWS-S3-ENC",
        resourceId: `s3://${b.name}`,
        resourceType: "s3_bucket",
        title: `S3 bucket ${b.name} default encryption disabled`,
        severity: "high",
        evidence: "encrypted=false",
        remediation: "Enable SSE-S3 or SSE-KMS default bucket encryption.",
      });
    }
  }
  for (const sg of snap.security_groups) {
    checks += 1;
    const risky = sg.open_world_ports.filter((p) => [22, 3389, 5432, 3306, 6379, 27017].includes(p));
    if (risky.length > 0) {
      findings.push({
        checkCode: "AWS-SG-OPEN",
        resourceId: sg.id,
        resourceType: "security_group",
        title: `Security group ${sg.id} exposes admin/DB port(s) to 0.0.0.0/0`,
        severity: "critical",
        evidence: `Open world ports: ${risky.join(", ")}`,
        remediation: "Restrict ingress CIDR ranges to authorized IPs or VPN/bastion access.",
      });
    }
  }
  if (snap.iam.root_mfa_enabled === false) {
    checks += 1;
    findings.push({
      checkCode: "AWS-IAM-ROOT-MFA",
      resourceId: "iam:root",
      resourceType: "iam",
      title: "AWS root account MFA is disabled",
      severity: "critical",
      evidence: "root_mfa_enabled=false",
      remediation: "Enable phishing-resistant hardware/TOTP MFA on the AWS root user immediately.",
    });
  } else if (snap.iam.root_mfa_enabled === true) {
    checks += 1;
  }
  if (snap.iam.stale_access_keys > 0) {
    checks += 1;
    findings.push({
      checkCode: "AWS-IAM-STALE-KEYS",
      resourceId: "iam:access_keys",
      resourceType: "iam",
      title: `${snap.iam.stale_access_keys} stale IAM access key(s) (>90 days)`,
      severity: "high",
      evidence: `stale_access_keys=${snap.iam.stale_access_keys}`,
      remediation: "Rotate or deactivate unused IAM access keys and prefer temporary STS credentials.",
    });
  }
  if (snap.iam.wildcard_admin_policies > 0) {
    checks += 1;
    findings.push({
      checkCode: "AWS-IAM-WILDCARD",
      resourceId: "iam:policies",
      resourceType: "iam",
      title: `${snap.iam.wildcard_admin_policies} wildcard administrator IAM policy(ies)`,
      severity: "high",
      evidence: `wildcard_admin_policies=${snap.iam.wildcard_admin_policies}`,
      remediation: "Replace Action:* / Resource:* policies with least-privilege scoped statements.",
    });
  }
  for (const vol of snap.unencrypted_volumes) {
    checks += 1;
    findings.push({
      checkCode: "AWS-EBS-ENC",
      resourceId: vol,
      resourceType: "ebs_volume",
      title: `Storage volume/DB ${vol} is unencrypted`,
      severity: "high",
      evidence: "Storage encryption disabled (metadata check).",
      remediation: "Enable encryption at rest for new volumes and migrate unencrypted snapshots.",
    });
  }
  if (snap.cloudtrail_enabled === false) {
    checks += 1;
    findings.push({
      checkCode: "AWS-CLOUDTRAIL-OFF",
      resourceId: "cloudtrail:default",
      resourceType: "cloudtrail",
      title: "AWS CloudTrail multi-region logging is disabled",
      severity: "high",
      evidence: "cloudtrail_enabled=false",
      remediation: "Enable a multi-region CloudTrail trail to retain auditable control-plane events.",
    });
  } else if (snap.cloudtrail_enabled === true) {
    checks += 1;
  }
  if (snap.backup_enabled === false) {
    checks += 1;
    findings.push({
      checkCode: "AWS-BACKUP-OFF",
      resourceId: "backup:plan",
      resourceType: "backup",
      title: "Automated AWS Backup plan not configured",
      severity: "medium",
      evidence: "backup_enabled=false",
      remediation: "Configure scheduled backups with retention matching recovery objectives.",
    });
  } else if (snap.backup_enabled === true) {
    checks += 1;
  }
  return { checks: Math.max(checks, 1), findings };
}

export function evaluateAzureSnapshot(snap: z.infer<typeof azureSnapshotSchema>): { checks: number; findings: CloudFindingDraft[] } {
  const findings: CloudFindingDraft[] = [];
  let checks = 0;
  for (const sa of snap.storage_accounts) {
    checks += 1;
    if (sa.allow_blob_public_access) {
      findings.push({
        checkCode: "AZ-STORAGE-PUBLIC",
        resourceId: `storage://${sa.name}`,
        resourceType: "storage_account",
        title: `Azure Storage account ${sa.name} allows public blob access`,
        severity: "critical",
        evidence: "allow_blob_public_access=true",
        remediation: "Disable Allow Blob Public Access at the storage account level.",
      });
    }
  }
  for (const nsg of snap.nsg_rules) {
    checks += 1;
    const risky = nsg.open_inbound_ports.filter((p) => [22, 3389, 5432, 1433, 6379].includes(p));
    if (risky.length > 0) {
      findings.push({
        checkCode: "AZ-NSG-OPEN",
        resourceId: nsg.id,
        resourceType: "nsg",
        title: `NSG ${nsg.id} allows unrestricted inbound access on port(s) ${risky.join(", ")}`,
        severity: "critical",
        evidence: `Open inbound ports: ${risky.join(", ")}`,
        remediation: "Restrict NSG source IP prefixes or use Azure Bastion / private endpoints.",
      });
    }
  }
  if (snap.rbac_owner_count > 3) {
    checks += 1;
    findings.push({
      checkCode: "AZ-RBAC-OWNERS",
      resourceId: "rbac:subscription",
      resourceType: "rbac",
      title: `Excessive subscription Owner assignments (${snap.rbac_owner_count})`,
      severity: "high",
      evidence: `rbac_owner_count=${snap.rbac_owner_count} (recommended <= 3)`,
      remediation: "Reduce standing Owner assignments and use scoped least-privilege RBAC roles.",
    });
  }
  for (const kv of snap.key_vaults) {
    checks += 1;
    if (!kv.soft_delete_enabled || !kv.purge_protection_enabled) {
      findings.push({
        checkCode: "AZ-KV-PROTECT",
        resourceId: `keyvault://${kv.name}`,
        resourceType: "key_vault",
        title: `Key Vault ${kv.name} lacks soft-delete or purge protection`,
        severity: "high",
        evidence: `soft_delete=${kv.soft_delete_enabled}, purge_protection=${kv.purge_protection_enabled}`,
        remediation: "Enable both Soft Delete and Purge Protection on production Key Vaults.",
      });
    }
  }
  if (snap.activity_log_exported === false) {
    checks += 1;
    findings.push({
      checkCode: "AZ-ACTLOG-OFF",
      resourceId: "monitor:activity_log",
      resourceType: "monitor",
      title: "Azure Activity Log diagnostic export is disabled",
      severity: "medium",
      evidence: "activity_log_exported=false",
      remediation: "Configure diagnostic settings to retain Activity Logs beyond default retention.",
    });
  } else if (snap.activity_log_exported === true) {
    checks += 1;
  }
  return { checks: Math.max(checks, 1), findings };
}

export function registerCspmRoutes(app: FastifyInstance, c: Ctx, scoped: ScopedFn) {
  const O = "/api/v1/organisations";

  app.route({
    method: "GET",
    url: `${O}/:orgId/cloud/overview`,
    config: { access: "application.read" },
    handler: async (req) =>
      scoped(c, req, "application.read", async (cl, p) => {
        const accounts = (await cl.query(
          `select id, provider, account_identifier, display_name, default_region, last_assessment_at, last_score, created_at
             from security.cloud_accounts where organisation_id=$1 order by created_at desc`,
          [p.orgId],
        )).rows;
        const assessments = (await cl.query(
          `select ca.*, a.display_name as account_name
             from security.cloud_assessments ca
             join security.cloud_accounts a on a.organisation_id=ca.organisation_id and a.id=ca.account_id
            where ca.organisation_id=$1 order by ca.created_at desc limit 20`,
          [p.orgId],
        )).rows;
        const findings = (await cl.query(
          `select f.*, a.display_name as account_name
             from security.cloud_findings f
             join security.cloud_accounts a on a.organisation_id=f.organisation_id and a.id=f.account_id
            where f.organisation_id=$1
            order by case f.severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end, f.last_observed_at desc
            limit 100`,
          [p.orgId],
        )).rows;
        return {
          accounts,
          assessments,
          findings,
          summary: {
            accounts: accounts.length,
            open_findings: findings.filter((f) => f.status === "open").length,
            critical: findings.filter((f) => f.status === "open" && f.severity === "critical").length,
            drift_findings: findings.filter((f) => f.status === "open" && f.is_drift).length,
          },
        };
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/cloud/accounts`,
    config: { access: "application.manage" },
    handler: async (req, reply) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const b = z.object({
          provider: z.enum(["aws", "azure"]),
          account_identifier: z.string().min(3).max(80),
          display_name: z.string().min(2).max(120),
          default_region: z.string().min(2).max(40).default("us-east-1"),
          ownership_attested: z.literal(true),
          read_only_attested: z.literal(true),
        }).strict().safeParse(req.body);
        if (!b.success) throw new AppError(400, "invalid_body", "Valid account metadata with ownership_attested=true and read_only_attested=true required.");
        const ins = await cl.query(
          `insert into security.cloud_accounts (organisation_id, provider, account_identifier, display_name, default_region, ownership_attested, read_only_attested, created_by)
           values ($1,$2,$3,$4,$5,true,true,$6)
           on conflict (organisation_id, provider, account_identifier) do update set display_name=excluded.display_name, default_region=excluded.default_region, updated_at=now()
           returning *`,
          [p.orgId, b.data.provider, b.data.account_identifier.trim(), b.data.display_name.trim(), b.data.default_region.trim(), p.userId],
        );
        await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "cloud.account.register", targetType: "cloud_account", targetId: ins.rows[0].id, result: "success", requestId: req.id, metadata: { provider: b.data.provider } });
        return reply.code(201).send(ins.rows[0]);
      }),
  });

  app.route({
    method: "POST",
    url: `${O}/:orgId/cloud/accounts/:id/assessments`,
    config: { access: "application.manage" },
    handler: async (req, reply) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const acctId = uuid.safeParse((req.params as { id: string }).id);
        if (!acctId.success) throw notFound();
        const acct = (await cl.query<{ id: string; provider: "aws" | "azure" }>(
          "select id, provider from security.cloud_accounts where organisation_id=$1 and id=$2",
          [p.orgId, acctId.data],
        )).rows[0];
        if (!acct) throw notFound();

        let evalRes: { checks: number; findings: CloudFindingDraft[] };
        let apiCallsEst = 8;
        if (acct.provider === "aws") {
          const parsed = awsSnapshotSchema.safeParse(req.body);
          if (!parsed.success) throw new AppError(400, "invalid_snapshot", "Invalid AWS read-only metadata snapshot.");
          evalRes = evaluateAwsSnapshot(parsed.data);
          apiCallsEst = 6 + parsed.data.s3_buckets.length * 2 + parsed.data.security_groups.length;
        } else {
          const parsed = azureSnapshotSchema.safeParse(req.body);
          if (!parsed.success) throw new AppError(400, "invalid_snapshot", "Invalid Azure read-only metadata snapshot.");
          evalRes = evaluateAzureSnapshot(parsed.data);
          apiCallsEst = 5 + parsed.data.storage_accounts.length + parsed.data.key_vaults.length;
        }

        const prev = (await cl.query<{ finding_keys: string[] }>(
          `select finding_keys from security.cloud_assessments where organisation_id=$1 and account_id=$2 order by created_at desc limit 1`,
          [p.orgId, acct.id],
        )).rows[0];
        const prevKeys = new Set(Array.isArray(prev?.finding_keys) ? prev.finding_keys.map(String) : []);
        const currKeys = evalRes.findings.map((f) => `${f.checkCode}:${f.resourceId}`);
        const currSet = new Set(currKeys);
        const addedKeys = currKeys.filter((k) => !prevKeys.has(k));
        const resolvedKeys = [...prevKeys].filter((k) => !currSet.has(k));
        const snapshotHash = createHash("sha256").update(JSON.stringify([...currKeys].sort())).digest("hex").slice(0, 24);
        const score = Math.max(0, Math.min(100, Math.round(100 - (evalRes.findings.filter((f) => f.severity === "critical").length * 20 + evalRes.findings.filter((f) => f.severity === "high").length * 10 + evalRes.findings.filter((f) => f.severity === "medium").length * 5))));

        const aIns = await cl.query<{ id: string }>(
          `insert into security.cloud_assessments (
             organisation_id, account_id, provider, score, total_checks, failed_checks,
             drift_added_count, drift_resolved_count, snapshot_hash, finding_keys, api_calls_estimated, triggered_by
           ) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12) returning id`,
          [p.orgId, acct.id, acct.provider, score, evalRes.checks, evalRes.findings.length, addedKeys.length, resolvedKeys.length, snapshotHash, JSON.stringify(currKeys), apiCallsEst, p.userId],
        );
        const assessmentId = aIns.rows[0]!.id;

        for (const f of evalRes.findings) {
          const isDrift = prev !== undefined && !prevKeys.has(`${f.checkCode}:${f.resourceId}`);
          await cl.query(
            `insert into security.cloud_findings (
               organisation_id, account_id, assessment_id, provider, check_code, resource_id, resource_type,
               title, severity, status, evidence, remediation, is_drift, last_observed_at
             ) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,'open',$10,$11,$12,now())
             on conflict (organisation_id, account_id, check_code, resource_id) do update set
               assessment_id=excluded.assessment_id, title=excluded.title, severity=excluded.severity,
               evidence=excluded.evidence, remediation=excluded.remediation, is_drift=excluded.is_drift,
               status=case when security.cloud_findings.status='resolved' then 'open' else security.cloud_findings.status end,
               last_observed_at=now()`,
            [p.orgId, acct.id, assessmentId, acct.provider, f.checkCode, f.resourceId, f.resourceType, sanitizeFindingText(f.title, 280) ?? f.title, f.severity, sanitizeFindingText(f.evidence, 800), sanitizeFindingText(f.remediation, 800) ?? f.remediation, isDrift],
          );
        }

        if (resolvedKeys.length > 0) {
          for (const rk of resolvedKeys) {
            const sep = rk.indexOf(":");
            if (sep <= 0) continue;
            await cl.query(
              `update security.cloud_findings set status='resolved', is_drift=false, last_observed_at=now()
                where organisation_id=$1 and account_id=$2 and check_code=$3 and resource_id=$4`,
              [p.orgId, acct.id, rk.slice(0, sep), rk.slice(sep + 1)],
            );
          }
        }

        await cl.query(
          `update security.cloud_accounts set last_assessment_at=now(), last_score=$3, updated_at=now() where organisation_id=$1 and id=$2`,
          [p.orgId, acct.id, score],
        );
        await writeAudit(cl, { orgId: p.orgId, actorId: p.userId, action: "cloud.assessment.run", targetType: "cloud_account", targetId: acct.id, result: "success", requestId: req.id, metadata: { score, failed: evalRes.findings.length, drift_added: addedKeys.length } });

        return reply.code(201).send({
          assessment_id: assessmentId,
          provider: acct.provider,
          score,
          total_checks: evalRes.checks,
          failed_checks: evalRes.findings.length,
          drift: { added: addedKeys.length, resolved: resolvedKeys.length },
          api_calls_estimated: apiCallsEst,
          recommendation_only: true,
        });
      }),
  });

  app.route({
    method: "PATCH",
    url: `${O}/:orgId/cloud/findings/:id`,
    config: { access: "application.manage" },
    handler: async (req) =>
      scoped(c, req, "application.manage", async (cl, p) => {
        const id = uuid.safeParse((req.params as { id: string }).id);
        const b = z.object({ status: z.enum(["open", "acknowledged", "resolved", "accepted_risk"]) }).strict().safeParse(req.body);
        if (!id.success || !b.success) throw new AppError(400, "invalid_body", "Invalid finding update");
        const upd = await cl.query(
          `update security.cloud_findings set status=$3, last_observed_at=now() where organisation_id=$1 and id=$2 returning *`,
          [p.orgId, id.data, b.data.status],
        );
        if (!upd.rows[0]) throw notFound();
        return upd.rows[0];
      }),
  });
}
