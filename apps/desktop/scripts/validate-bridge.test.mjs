import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const cargo = fs.readFileSync(path.join(root, "src-tauri/Cargo.toml"), "utf8");
const tauriConf = JSON.parse(fs.readFileSync(path.join(root, "src-tauri/tauri.conf.json"), "utf8"));
const cap = JSON.parse(fs.readFileSync(path.join(root, "src-tauri/capabilities/default.json"), "utf8"));
const libRs = fs.readFileSync(path.join(root, "src-tauri/src/lib.rs"), "utf8");
const uiHtml = fs.readFileSync(path.join(root, "ui/index.html"), "utf8");
const uiJs = fs.readFileSync(path.join(root, "ui/app.js"), "utf8");

// 1. No arbitrary shell plugin allowed (ignore comments)
const cargoCode = cargo.split("\n").filter((l) => !l.trim().startsWith("#")).join("\n");
assert.ok(!cargoCode.includes("tauri-plugin-shell"), "tauri-plugin-shell must never be included");
assert.ok(!JSON.stringify(cap.permissions).includes("shell:"), "shell capability must never be granted");

// 2. Strict CSP present
const csp = String(tauriConf.app?.security?.csp ?? "");
assert.ok(csp.includes("default-src 'self'"), "CSP must lock default-src 'self'");
assert.ok(csp.includes("object-src 'none'"), "CSP must deny object-src");
assert.ok(csp.includes("frame-ancestors 'none'"), "CSP must deny frame-ancestors");

// 3. Bundle targets & bundled Python agent resources declared
for (const target of ["app", "dmg"]) {
  assert.ok(tauriConf.bundle?.targets?.includes(target), `Missing bundle target: ${target}`);
}
assert.ok(tauriConf.bundle?.resources?.["resources/sentinel-agent"], "Bundled Python agent resources missing");
assert.ok(String(tauriConf.build?.beforeBuildCommand ?? "").includes("sync-agent-resources"), "beforeBuildCommand must sync agent resources");

// 4. Allowlisted IPC bridge & per-mode isolation invariants
assert.ok(libRs.includes("ALLOWLISTED_AGENT_SUBCOMMANDS"), "Agent subcommand allowlist missing");
assert.ok(libRs.includes("SENTINEL_ENROLL_TOKEN"), "Enrollment token must pass via env var, not argv");
assert.ok(libRs.includes("store_device_token_os_keychain"), "OS keychain handler missing");
assert.ok(libRs.includes("device-ingest-token-hosted"), "Hosted keychain isolation missing");
assert.ok(libRs.includes("device-ingest-token-local"), "Local keychain isolation missing");
assert.ok(libRs.includes("telemetry_consent"), "Hosted telemetry consent check missing");
assert.ok(libRs.includes("Local mode only permits loopback hosts"), "Loopback restriction missing");
assert.ok(libRs.includes("open_system_browser"), "open_full_dashboard must actually launch browser");

// 5. Mode A & Mode B disclosures + B15 honesty across redesigned UI
const combinedUi = `${uiHtml}\n${uiJs}`;
assert.ok(combinedUi.includes("Mode A: Hosted"), "Mode A disclosure missing");
assert.ok(combinedUi.includes("Mode B: Local"), "Mode B disclosure missing");
assert.ok(combinedUi.includes("not bundled"), "Must honestly disclose dependencies are not bundled");
assert.ok(combinedUi.includes("B15"), "Signing blocker disclosure missing");

// 6. All 7 sidebar views present
for (const tab of ["overview", "doctor", "network", "processes", "vulnerabilities", "monitoring", "settings"]) {
  assert.ok(uiHtml.includes(`data-tab="${tab}"`), `Missing sidebar tab: ${tab}`);
}

console.log("DESKTOP_BRIDGE_VALIDATION_PASS: all Tauri v2 security, bundling, and mode-isolation invariants verified");
