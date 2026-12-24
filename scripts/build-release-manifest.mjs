#!/usr/bin/env node
/**
 * Deterministic release manifest & SHA-256 checksum generator (Sentinel AI 4.3.0).
 * Outputs JSON manifest with file hashes, optional extra artifact hashes (--extra <path>),
 * and workspace dependency inventory. Zero network or paid calls.
 */
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const outArgIdx = process.argv.indexOf("--out");
const outFile = outArgIdx >= 0 ? process.argv[outArgIdx + 1] : null;
const sumsArgIdx = process.argv.indexOf("--sums");
const sumsFile = sumsArgIdx >= 0 ? process.argv[sumsArgIdx + 1] : null;

const extraPaths = [];
for (let i = 0; i < process.argv.length; i++) {
  if (process.argv[i] === "--extra" && process.argv[i + 1]) {
    extraPaths.push(process.argv[i + 1]);
    i++;
  }
}

const keyFiles = [
  "package.json",
  "LICENSE",
  "SECURITY.md",
  "PRIVACY.md",
  "CHANGELOG.md",
  "docs/PLATFORM_SUPPORT.md",
  "docs/THREAT_MODEL.md",
  "docs/DESKTOP_APP.md",
  "docs/CAPABILITIES_MATRIX.md",
  "packages/database/migrations/0038_workspace_deletion_grants.sql",
  "agents/sentinel-agent/sentinel_agent.py",
  "agents/sentinel-agent/notify.py",
  "agents/sentinel-agent/service_manager.py",
  "agents/sentinel-agent/defensive_adapters.py",
  "scripts/install-local.sh",
  "scripts/install-local.ps1",
  "scripts/soak-test-m2.py",
  "apps/desktop/src-tauri/tauri.conf.json",
  "apps/desktop/src-tauri/src/lib.rs",
];

function sha256(filePath) {
  return createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

const checksums = {};
for (const rel of keyFiles) {
  const full = path.join(root, rel);
  if (fs.existsSync(full)) checksums[rel] = sha256(full);
}

const extraArtifacts = {};
for (const p of extraPaths) {
  const resolved = path.resolve(p);
  if (fs.existsSync(resolved)) {
    const label = path.basename(resolved);
    extraArtifacts[label] = {
      sha256: sha256(resolved),
      bytes: fs.statSync(resolved).size,
      note: "unsigned_local_dev_artifact_B15",
    };
  }
}

const pkgJson = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const workspaces = [
  "apps/api",
  "apps/web",
  "apps/worker",
  "apps/response-worker",
  "packages/ai",
  "packages/config",
  "packages/database",
  "packages/sdk",
];
const dependencies = {};
for (const ws of workspaces) {
  const p = path.join(root, ws, "package.json");
  if (!fs.existsSync(p)) continue;
  const j = JSON.parse(fs.readFileSync(p, "utf8"));
  dependencies[j.name ?? ws] = Object.keys(j.dependencies ?? {}).sort();
}

const manifest = {
  product: "Sentinel AI",
  license: "Apache-2.0",
  version: pkgJson.version ?? "4.3.0",
  release_stage: "maintenance_mode",
  generated_at: new Date().toISOString(),
  checksum_algorithm: "sha256",
  files: checksums,
  external_artifacts: extraArtifacts,
  workspace_dependencies: dependencies,
  honest_status: {
    local_macos_arm64: "verified",
    hosted_beta_cloud: "verified_free_tier_beta",
    linux_ubuntu: "unverified_native_host_B13",
    windows_11: "unverified_native_host_B13",
    desktop_binary_signing: "blocked_zero_budget_B15",
    commercial_production_m9: "blocked_B05_B06",
  },
};

const json = JSON.stringify(manifest, null, 2);
if (outFile) {
  fs.mkdirSync(path.dirname(outFile), { recursive: true });
  fs.writeFileSync(outFile, json + "\n", "utf8");
  console.log(`Wrote release manifest to ${outFile} (${Object.keys(checksums).length} files + ${Object.keys(extraArtifacts).length} artifact(s) hashed)`);
} else {
  console.log(json);
}

if (sumsFile) {
  const lines = [
    ...Object.entries(checksums).map(([f, h]) => `${h}  ${f}`),
    ...Object.entries(extraArtifacts).map(([name, info]) => `${info.sha256}  ${name}  # ${info.note}`),
  ];
  fs.mkdirSync(path.dirname(sumsFile), { recursive: true });
  fs.writeFileSync(sumsFile, lines.join("\n") + "\n", "utf8");
  console.log(`Wrote SHA-256 checksums to ${sumsFile}`);
}
