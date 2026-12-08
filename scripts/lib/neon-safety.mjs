/**
 * Pure, side-effect-light safety helpers for scripts/provision-neon.mjs (unit-tested in neon-safety.test.mjs).
 * Every function fails closed.
 */
import { randomBytes } from "node:crypto";
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, writeSync } from "node:fs";
import { dirname } from "node:path";

export const PROJECT_NAME = "sentinel-ai-beta";
export const RUNTIME_ROLES = ["sentinel_app", "sentinel_response"];
const PRIVILEGED_ROLE_MEMBERSHIPS = new Set(["neon_superuser", "pg_write_server_files", "pg_execute_server_program", "pg_read_server_files"]);

/**
 * The provisioner may only READ from Neon, plus create exactly one NEW project.
 * It can never modify, rename, reset, suspend or delete any existing project/branch/role/database (e.g. Voxora's).
 */
export function assertAllowedNeonCall(method, path) {
  const p = path.split("?")[0];
  if (method === "GET") return;
  if (method === "POST" && p === "/projects") return;
  throw new Error(`Refusing Neon API call ${method} ${p}: provisioner is limited to GET and POST /projects`);
}

export function isFreePlan(plan) {
  return typeof plan === "string" && /^free(_|$)/i.test(plan.trim());
}

/** Picks the organisation to create the project in; it MUST be verifiably on a Free plan. */
export function selectFreeOrganisation(organisations, requestedOrgId) {
  const orgs = Array.isArray(organisations) ? organisations : [];
  if (orgs.length === 0) {
    throw new Error("No Neon organisations visible to this API key (a personal API key is required to verify the plan).");
  }
  let org;
  if (requestedOrgId) {
    org = orgs.find((o) => o.id === requestedOrgId);
    if (!org) throw new Error(`NEON_ORG_ID ${requestedOrgId} is not visible to this API key.`);
  } else if (orgs.length === 1) {
    org = orgs[0];
  } else {
    throw new Error(
      `Multiple Neon organisations are visible (${orgs.map((o) => `${o.name ?? "?"}=${o.id}`).join(", ")}). Set NEON_ORG_ID explicitly.`,
    );
  }
  if (org.plan === undefined || org.plan === null) {
    throw new Error(`Cannot verify the plan of organisation ${org.id}; refusing to proceed (fail closed).`);
  }
  if (!isFreePlan(org.plan)) {
    throw new Error(`Organisation ${org.id} is on plan '${org.plan}', not Free. Refusing: this project must cost ₹0.`);
  }
  return org;
}

/** Runtime roles must be plain LOGIN roles with no admin attributes, no privileged memberships, and own nothing. */
export function assertRolesRestricted(attrRows, membershipRows, ownedObjectCount) {
  const seen = new Set(attrRows.map((r) => r.rolname));
  for (const r of RUNTIME_ROLES) if (!seen.has(r)) throw new Error(`Runtime role ${r} does not exist`);
  for (const r of attrRows) {
    const bad = ["rolsuper", "rolbypassrls", "rolcreatedb", "rolcreaterole", "rolreplication"].filter((k) => r[k]);
    if (bad.length) throw new Error(`Role ${r.rolname} has forbidden attributes: ${bad.join(", ")}`);
    if (!r.rolcanlogin) throw new Error(`Role ${r.rolname} cannot log in`);
  }
  const memberships = membershipRows.filter((m) => RUNTIME_ROLES.includes(m.member));
  if (memberships.length) {
    throw new Error(`Runtime roles must not inherit any role memberships: ${memberships.map((m) => `${m.member}->${m.role}`).join(", ")}`);
  }
  for (const m of membershipRows) {
    if (PRIVILEGED_ROLE_MEMBERSHIPS.has(m.role) && RUNTIME_ROLES.includes(m.member)) {
      throw new Error(`Role ${m.member} is a member of privileged role ${m.role}`);
    }
  }
  if (ownedObjectCount !== 0) throw new Error(`Runtime roles own ${ownedObjectCount} database object(s); they must own none`);
}

/**
 * Guards against pointing migrations at somebody else's database (e.g. Voxora).
 * Allowed targets: completely empty (no user tables) OR an existing Sentinel AI database (core.organisations present).
 */
export function assertDatabaseIsEmptyOrSentinel(userTables) {
  const names = new Set(userTables.map((t) => `${t.table_schema}.${t.table_name}`));
  const meaningful = new Set([...names].filter((n) => n !== "public._migrations"));
  if (meaningful.size === 0) return "empty";
  if (names.has("core.organisations") && names.has("public._migrations")) return "sentinel";
  const sample = [...meaningful].slice(0, 5).join(", ");
  throw new Error(
    `Target database already contains non-Sentinel tables (${sample}${meaningful.size > 5 ? ", …" : ""}). ` +
      "Refusing to migrate: this may be another application's database such as Voxora.",
  );
}

/** URL-safe 192-bit password; satisfies Neon's complexity rules and never equals a dev password. */
export function generatePassword() {
  return randomBytes(24).toString("base64url");
}

/**
 * Writes secrets to a new file with mode 0600 inside a 0700 directory. Never overwrites, never prints values.
 * `isIgnored(path)` must confirm git ignores the path before anything is written.
 */
export function writeSecretFile(path, entries, isIgnored) {
  if (!isIgnored(path)) throw new Error(`Refusing to write secrets: ${path} is not git-ignored`);
  if (existsSync(path)) throw new Error(`Refusing to overwrite existing secret file ${path}`);
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  const body =
    "# Sentinel AI Neon secrets — generated file, mode 0600, git-ignored. NEVER COMMIT OR PASTE INTO CHAT/LOGS.\n" +
    Object.entries(entries)
      .map(([k, v]) => `${k}=${v}`)
      .join("\n") +
    "\n";
  const fd = openSync(path, "wx", 0o600);
  try {
    writeSync(fd, body);
  } finally {
    closeSync(fd);
  }
  chmodSync(path, 0o600);
}

/** Removes anything that looks like a credential from text destined for logs. */
export function redact(text) {
  return String(text)
    .replace(/postgres(?:ql)?:\/\/[^\s'"]+/gi, "postgres://[redacted]")
    .replace(/napi_[A-Za-z0-9]+/g, "napi_[redacted]");
}
