#!/usr/bin/env node
/**
 * Deterministic release manifest & SHA-256 checksum generator (Milestone 3.7).
 * Outputs JSON manifest with file hashes and workspace dependency inventory.
 * Writes only to an explicit --out path (or stdout), zero network/paid calls.
 */
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const outArgIdx = process.argv.indexOf("--out");
const outFile = outArgIdx >= 0 ? process.argv[outArgIdx + 1] : null;

const keyFiles = [
  "package.json",
  "LICENSE",
  "SECURITY.md",
  "PRIVACY.md",
  "docs/PLATFORM_SUPPORT.md",
  "docs/THREAT_MODEL.md",
  "agents/sentinel-agent/sentinel_agent.py",
  "agents/sentinel-agent/notify.py",
  "agents/sentinel-agent/service_manager.py",
  "scripts/install-local.sh",
  "scripts/install-local.ps1",
  "apps/desktop/src-tauri/tauri.conf.json",
];

function sha256(filePath) {
  return createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

const checksums = {};
for (const rel of keyFiles) {
  const full = path.join(root, rel);
  if (fs.existsSync(full)) checksums[rel] = sha256(full);
}

const pkgJson = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const workspaces = ["apps/api", "apps/web", "apps/worker", "apps/response-worker", "packages/ai", "packages/config", "packages/database", "packages/sdk"];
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
  version: pkgJson.version ?? "3.7.0",
  generated_at: new Date().toISOString(),
  checksum_algorithm: "sha256",
  files: checksums,
  workspace_dependencies: dependencies,
  honest_status: {
    local_macos_arm64: "verified",
    linux_ubuntu: "unverified_native_host_B13",
    windows_11: "unverified_native_host_B13",
    desktop_binary_signing: "blocked_zero_budget_B15",
  },
};

const json = JSON.stringify(manifest, null, 2);
if (outFile) {
  fs.mkdirSync(path.dirname(outFile), { recursive: true });
  fs.writeFileSync(outFile, json + "\n", "utf8");
  console.log(`Wrote release manifest to ${outFile} (${Object.keys(checksums).length} files hashed)`);
} else {
  console.log(json);
}
