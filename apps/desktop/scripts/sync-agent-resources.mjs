import fs from "node:fs";
import path from "node:path";

const desktopRoot = path.resolve(import.meta.dirname, "..");
const repoRoot = path.resolve(desktopRoot, "..", "..");
const srcDir = path.join(repoRoot, "agents", "sentinel-agent");
const destDir = path.join(desktopRoot, "src-tauri", "resources", "sentinel-agent");

const RUNTIME_FILES = [
  "sentinel_agent.py",
  "queue_store.py",
  "notify.py",
  "service_manager.py",
  "defensive_adapters.py",
  "collectors/__init__.py",
  "collectors/macos.py",
  "collectors/linux.py",
  "collectors/windows.py",
  "collectors/fim.py",
];

fs.rmSync(destDir, { recursive: true, force: true });
for (const rel of RUNTIME_FILES) {
  const from = path.join(srcDir, rel);
  const to = path.join(destDir, rel);
  if (!fs.existsSync(from)) {
    throw new Error(`Missing runtime agent file: ${from}`);
  }
  fs.mkdirSync(path.dirname(to), { recursive: true });
  fs.copyFileSync(from, to);
}
console.log(`SYNC_AGENT_RESOURCES_OK: copied ${RUNTIME_FILES.length} runtime files to ${path.relative(repoRoot, destDir)}`);
