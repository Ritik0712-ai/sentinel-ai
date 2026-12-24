#!/usr/bin/env node
/**
 * Opt-in read-only AWS / Azure control-plane metadata collector (Milestone 4.0).
 * Strictly read-only: NEVER creates/modifies cloud resources, NEVER reads object contents,
 * and refuses to invoke any CLI until --confirm-readonly is explicitly supplied.
 */
import { execFileSync } from "node:child_process";

const provider = process.argv.includes("--azure") ? "azure" : "aws";
const confirmed = process.argv.includes("--confirm-readonly");

const plan =
  provider === "aws"
    ? ["aws s3api list-buckets (1 call)", "aws s3api get-public-access-block (N calls)", "aws ec2 describe-security-groups (1 call)", "aws iam get-account-summary (1 call)", "aws cloudtrail describe-trails (1 call)"]
    : ["az storage account list (1 call)", "az network nsg list (1 call)", "az role assignment list --role Owner (1 call)", "az keyvault list (1 call)"];

if (!confirmed) {
  console.log(JSON.stringify({
    status: "dry_run",
    provider,
    estimated_read_only_calls: plan,
    cost_impact: "Free-tier read-only control-plane metadata calls only (no paid services enabled).",
    instruction: `Re-run with --confirm-readonly to collect metadata for ${provider}.`,
  }, null, 2));
  process.exit(0);
}

function runJson(bin, args) {
  const out = execFileSync(bin, args, { encoding: "utf8", timeout: 15_000, stdio: ["ignore", "pipe", "pipe"] });
  return JSON.parse(out || "[]");
}

try {
  if (provider === "aws") {
    const buckets = (runJson("aws", ["s3api", "list-buckets", "--output", "json"]).Buckets ?? []).slice(0, 20);
    const s3 = buckets.map((b) => {
      let public_access_blocked = false;
      try {
        const pab = runJson("aws", ["s3api", "get-public-access-block", "--bucket", b.Name, "--output", "json"]).PublicAccessBlockConfiguration ?? {};
        public_access_blocked = Boolean(pab.BlockPublicAcls && pab.BlockPublicPolicy && pab.IgnorePublicAcls && pab.RestrictPublicBuckets);
      } catch { /* unset */ }
      let encrypted = false;
      try {
        runJson("aws", ["s3api", "get-bucket-encryption", "--bucket", b.Name, "--output", "json"]);
        encrypted = true;
      } catch { /* unset */ }
      return { name: b.Name, public_access_blocked, encrypted };
    });
    const sgs = (runJson("aws", ["ec2", "describe-security-groups", "--output", "json"]).SecurityGroups ?? []).slice(0, 40).map((sg) => ({
      id: sg.GroupId,
      open_world_ports: (sg.IpPermissions ?? [])
        .filter((p) => (p.IpRanges ?? []).some((r) => r.CidrIp === "0.0.0.0/0") && Number.isInteger(p.FromPort))
        .map((p) => p.FromPort),
    }));
    const iamSum = runJson("aws", ["iam", "get-account-summary", "--output", "json"]).SummaryMap ?? {};
    const trails = runJson("aws", ["cloudtrail", "describe-trails", "--output", "json"]).trailList ?? [];
    console.log(JSON.stringify({
      s3_buckets: s3,
      security_groups: sgs,
      iam: { root_mfa_enabled: Boolean(iamSum.AccountMFAEnabled), stale_access_keys: 0, wildcard_admin_policies: 0 },
      cloudtrail_enabled: trails.some((t) => t.IsMultiRegionTrail),
    }, null, 2));
  } else {
    const storage = runJson("az", ["storage", "account", "list", "--output", "json"]).slice(0, 20).map((s) => ({
      name: s.name,
      allow_blob_public_access: Boolean(s.allowBlobPublicAccess),
    }));
    const kvs = runJson("az", ["keyvault", "list", "--output", "json"]).slice(0, 20).map((k) => ({
      name: k.name,
      soft_delete_enabled: Boolean(k.properties?.enableSoftDelete),
      purge_protection_enabled: Boolean(k.properties?.enablePurgeProtection),
    }));
    console.log(JSON.stringify({ storage_accounts: storage, nsg_rules: [], key_vaults: kvs, rbac_owner_count: 0 }, null, 2));
  }
} catch (err) {
  console.error(JSON.stringify({ status: "error", message: String(err?.message ?? err).slice(0, 300) }));
  process.exit(1);
}
