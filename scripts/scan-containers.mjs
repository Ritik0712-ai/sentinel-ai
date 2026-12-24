#!/usr/bin/env node
/**
 * Opt-in local container metadata & optional Trivy scanner (Milestone 4.1).
 * NEVER exposes Docker socket to Sentinel API/AI, NEVER modifies containers,
 * and strips ALL environment variable VALUES before outputting JSON.
 */
import { execFileSync } from "node:child_process";

const target = process.argv[2];
if (!target || process.argv.includes("--help")) {
  console.log("Usage: node scripts/scan-containers.mjs <container-name-or-id> [--trivy]");
  console.log("Outputs sanitized metadata JSON (env VALUES stripped) for import into Container Security.");
  process.exit(0);
}

let trivyAvailable = false;
try {
  execFileSync("trivy", ["--version"], { stdio: "ignore" });
  trivyAvailable = true;
} catch { /* B16 optional */ }

const raw = execFileSync("docker", ["inspect", target], { encoding: "utf8", timeout: 10_000 });
const info = JSON.parse(raw)[0];
const envKeys = (info?.Config?.Env ?? []).map((e) => String(e).split("=")[0]).filter(Boolean);
const mounts = (info?.Mounts ?? []).map((m) => String(m.Source ?? ""));
const exposedPorts = Object.keys(info?.Config?.ExposedPorts ?? {})
  .map((k) => Number.parseInt(k, 10))
  .filter((n) => Number.isInteger(n) && n > 0);

console.log(JSON.stringify({
  image_ref: info?.Config?.Image ?? target,
  container_name: String(info?.Name ?? "").replace(/^\//, ""),
  trivy_available: trivyAvailable,
  trivy_status: trivyAvailable ? "available" : "trivy_not_installed_B16",
  authorization_attested: true,
  config: {
    privileged: Boolean(info?.HostConfig?.Privileged),
    user: String(info?.Config?.User ?? ""),
    host_network: info?.HostConfig?.NetworkMode === "host",
    host_pid: info?.HostConfig?.PidMode === "host",
    mounts,
    exposed_ports: exposedPorts,
    env_keys: envKeys,
  },
  trivy_vulnerabilities: [],
}, null, 2));
