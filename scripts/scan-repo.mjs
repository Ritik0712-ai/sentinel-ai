#!/usr/bin/env node
/**
 * Sentinel AI 2.0 — Local / CI Repository Security & SBOM Scanner Bridge
 *
 * Parses local lockfiles (package.json, pom.xml, requirements.txt) or outputs from
 * open-source scanners (OSV-Scanner JSON, CycloneDX SBOM JSON, Gitleaks JSON, Semgrep JSON),
 * redacts raw secret values BEFORE leaving the machine, and outputs a JSON payload compatible
 * with POST /api/v1/organisations/:orgId/repositories/:repoId/ingest-findings.
 *
 * Usage:
 *   node scripts/scan-repo.mjs --dir . [--osv osv.json] [--gitleaks gitleaks.json] [--semgrep semgrep.json] [--cyclonedx sbom.json] [--out findings.json]
 */
import fs from "node:fs";
import path from "node:path";

const RAW_SECRET_PATTERNS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\bsnt_live_[A-Za-z0-9_-]{16,}\b/g,
  /\bnapi_[A-Za-z0-9]{16,}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@[^\s]+/gi,
];

function redact(text) {
  if (!text) return null;
  let out = String(text);
  for (const re of RAW_SECRET_PATTERNS) out = out.replace(re, "[REDACTED_SECRET]");
  return out.slice(0, 1200);
}

function arg(name) {
  const idx = process.argv.indexOf(name);
  return idx >= 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : null;
}

const dir = path.resolve(arg("--dir") || ".");
const sbom = [];
const findings = [];

// 1. Parse package.json dependencies (Node.js / Express / Next.js)
const pkgPath = path.join(dir, "package.json");
if (fs.existsSync(pkgPath)) {
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  for (const section of ["dependencies", "devDependencies"]) {
    for (const [name, ver] of Object.entries(pkg[section] || {})) {
      const clean = String(ver).replace(/^[\^~>=<]+/, "");
      if (clean && !clean.startsWith("workspace:") && !clean.startsWith("file:")) {
        sbom.push({ name, version: clean, ecosystem: "npm", purl: `pkg:npm/${encodeURIComponent(name)}@${clean}` });
      }
    }
  }
}

// 2. Parse requirements.txt (Python FastAPI / Django)
const reqPath = path.join(dir, "requirements.txt");
if (fs.existsSync(reqPath)) {
  for (const line of fs.readFileSync(reqPath, "utf8").split(/\r?\n/)) {
    const m = line.trim().match(/^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.-]+)/);
    if (m) sbom.push({ name: m[1], version: m[2], ecosystem: "PyPI", purl: `pkg:pypi/${m[1]}@${m[2]}` });
  }
}

// 3. Parse CycloneDX JSON if supplied
const cdxPath = arg("--cyclonedx");
if (cdxPath && fs.existsSync(cdxPath)) {
  const cdx = JSON.parse(fs.readFileSync(cdxPath, "utf8"));
  for (const c of cdx.components || []) {
    if (c.name && c.version) {
      sbom.push({
        name: c.name,
        version: c.version,
        ecosystem: c.purl?.startsWith("pkg:maven/") ? "Maven" : c.purl?.startsWith("pkg:pypi/") ? "PyPI" : "npm",
        purl: c.purl || null,
        license: c.licenses?.[0]?.license?.id || null,
      });
    }
  }
}

// 4. Parse OSV-Scanner JSON if supplied
const osvPath = arg("--osv");
if (osvPath && fs.existsSync(osvPath)) {
  const osv = JSON.parse(fs.readFileSync(osvPath, "utf8"));
  for (const res of osv.results || []) {
    for (const pkg of res.packages || []) {
      for (const v of pkg.vulnerabilities || []) {
        const sev = String(v.database_specific?.severity || "medium").toLowerCase();
        findings.push({
          advisory_id: v.aliases?.find((a) => a.startsWith("CVE-")) || v.id,
          title: redact(v.summary || `${v.id} in ${pkg.package?.name}`),
          severity: ["low", "medium", "high", "critical"].includes(sev) ? sev : "medium",
          source: "osv",
          component_name: pkg.package?.name || null,
          installed_version: pkg.package?.version || null,
          evidence: redact(`Detected via OSV-Scanner in ${res.source?.path || "lockfile"}`),
          remediation: "Upgrade affected dependency to a patched version.",
        });
      }
    }
  }
}

// 5. Parse Gitleaks JSON if supplied (ALWAYS strip raw Secret field!)
const glPath = arg("--gitleaks");
if (glPath && fs.existsSync(glPath)) {
  const leaks = JSON.parse(fs.readFileSync(glPath, "utf8"));
  for (const l of Array.isArray(leaks) ? leaks : []) {
    findings.push({
      advisory_id: l.RuleID || "gitleaks-secret",
      title: `Potential hardcoded secret (${l.RuleID || "generic"}) in ${l.File || "repository"}`,
      severity: "high",
      source: "gitleaks",
      file_path: l.File ? `${l.File}:${l.StartLine || 1}` : null,
      evidence: redact(`Secret pattern matched rule ${l.RuleID} at line ${l.StartLine || 1}. Raw secret value intentionally omitted.`),
      remediation: "Revoke/rotate the exposed credential immediately and remove it from source control history.",
    });
  }
}

// 6. Parse Semgrep JSON if supplied
const sgPath = arg("--semgrep");
if (sgPath && fs.existsSync(sgPath)) {
  const sg = JSON.parse(fs.readFileSync(sgPath, "utf8"));
  for (const r of sg.results || []) {
    const rawSev = String(r.extra?.severity || "WARNING").toUpperCase();
    const severity = rawSev === "ERROR" ? "high" : rawSev === "WARNING" ? "medium" : "low";
    findings.push({
      advisory_id: r.check_id || null,
      title: redact(r.extra?.message || r.check_id || "Static analysis finding"),
      severity,
      source: "semgrep",
      file_path: r.path ? `${r.path}:${r.start?.line || 1}` : null,
      evidence: redact(`Semgrep rule ${r.check_id} triggered at ${r.path}:${r.start?.line || 1}`),
      remediation: "Review the flagged code path and apply secure coding remediation.",
    });
  }
}

const payload = {
  scan_source: osvPath ? "osv" : glPath ? "gitleaks" : sgPath ? "semgrep" : cdxPath ? "cyclonedx" : "manual",
  mark_missing_resolved: false,
  sbom_components: sbom.slice(0, 500),
  findings: findings.slice(0, 300),
};

const outPath = arg("--out");
if (outPath) {
  fs.writeFileSync(outPath, JSON.stringify(payload, null, 2));
  console.log(`Wrote ${payload.sbom_components.length} SBOM components and ${payload.findings.length} sanitised findings to ${outPath}`);
} else {
  process.stdout.write(JSON.stringify(payload, null, 2) + "\n");
}
