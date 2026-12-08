#!/usr/bin/env node
/**
 * Sentinel AI — Neon Free PostgreSQL provisioner (hardened).
 *
 * Safety properties (enforced in code, unit-tested in scripts/lib/neon-safety.test.mjs):
 *  1. Neon API is READ-ONLY except one POST /projects creating a brand-new 'sentinel-ai-beta' project.
 *     No PATCH/PUT/DELETE is permitted, so no existing project/database/role (e.g. Voxora's) can be altered.
 *  2. The target organisation must be verifiably on a Free plan; otherwise the script aborts before any write.
 *  3. Runtime roles (sentinel_app, sentinel_response) are created with plain SQL — NOT via the Neon API, which would
 *     make them members of neon_superuser. They are verified to have no admin attributes, no role memberships and to
 *     own no objects. Strong random passwords are generated BEFORE migrations, so migrations 0002/0010 never create
 *     the roles with their dev-only passwords.
 *  4. Migration-owner credentials go ONLY to a separate 0600 file and are never needed by the running API
 *     (hosted_beta config rejects DATABASE_URL entirely).
 *  5. Connection secrets are never printed; they are written to git-ignored 0600 files under .secrets/.
 *  6. Migrations refuse to run against a non-empty, non-Sentinel database (guards against Voxora's DB).
 *
 * Usage (from repo root):
 *   node --env-file=.env.neon.local scripts/provision-neon.mjs --dry-run   # read-only checks; changes nothing
 *   node --env-file=.env.neon.local scripts/provision-neon.mjs             # provision
 * Optional: NEON_ORG_ID=org-xxx (required when the key can see several organisations).
 * Resume after a mid-way failure: just re-run; the saved owner credential file is reused (no Neon API writes).
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { rootCertificates } from "node:tls";
import pg from "../apps/api/node_modules/pg/lib/index.js";
import {
  PROJECT_NAME,
  RUNTIME_ROLES,
  assertAllowedNeonCall,
  assertDatabaseIsEmptyOrSentinel,
  assertRolesRestricted,
  generatePassword,
  redact,
  selectFreeOrganisation,
  writeSecretFile,
} from "./lib/neon-safety.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const MIGRATIONS_DIR = join(ROOT, "packages", "database", "migrations");
const NEON_API = "https://console.neon.tech/api/v2";
const RUNTIME_SECRET_FILE = join(ROOT, ".secrets", "neon-runtime.env");
const OWNER_SECRET_FILE = join(ROOT, ".secrets", "neon-owner-migration.env");
const REGION = "aws-ap-southeast-1";
const DRY_RUN = process.argv.includes("--dry-run");
const enc = encodeURIComponent;

const isGitIgnored = (p) => spawnSync("git", ["check-ignore", "-q", p], { cwd: ROOT }).status === 0;

function readEnvFile(path) {
  const out = {};
  if (!existsSync(path)) return out;
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const m = line.match(/^([A-Z0-9_]+)=(.*)$/);
    if (m) out[m[1]] = m[2];
  }
  return out;
}

async function neonApi(apiKey, method, path, body) {
  assertAllowedNeonCall(method, path);
  const res = await fetch(`${NEON_API}${path}`, {
    method,
    headers: {
      authorization: `Bearer ${apiKey}`,
      accept: "application/json",
      ...(body ? { "content-type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`Neon API ${method} ${path.split("?")[0]} failed (${res.status}): ${data.message ?? "see Neon console"}`);
  return data;
}

async function preflight(apiKey) {
  console.log("[neon] Checking organisation plan (read-only)...");
  const orgsRes = await neonApi(apiKey, "GET", "/users/me/organizations");
  const org = selectFreeOrganisation(orgsRes.organizations, process.env.NEON_ORG_ID?.trim() || undefined);
  console.log(`[neon] OK: organisation '${org.name ?? org.id}' (${org.id}) is on the Free plan (${org.plan}).`);

  const list = await neonApi(apiKey, "GET", `/projects?org_id=${enc(org.id)}&limit=400`);
  const projects = list.projects ?? [];
  if (projects.some((p) => p.name === PROJECT_NAME)) {
    throw new Error(`A project named '${PROJECT_NAME}' already exists. Nothing was changed. Re-run after saving its owner URL to .secrets/neon-owner-migration.env (resume mode).`);
  }
  console.log(`[neon] OK: ${projects.length} existing project(s) in this organisation; none will be connected to, modified or deleted.`);
  return org;
}

async function createProject(apiKey, org) {
  console.log(`[neon] Creating NEW Free project '${PROJECT_NAME}' (PG 17, ${REGION}) in organisation ${org.id}...`);
  const created = await neonApi(apiKey, "POST", "/projects", {
    project: { name: PROJECT_NAME, pg_version: 17, region_id: REGION, org_id: org.id },
  });
  const ownerRole = created.roles?.[0];
  const endpointHost = created.endpoints?.[0]?.host;
  const dbName = created.databases?.[0]?.name ?? "neondb";
  if (!ownerRole?.password || !endpointHost) throw new Error("Neon did not return owner endpoint/credentials for the new project.");
  const ownerUrl = `postgresql://${enc(ownerRole.name)}:${enc(ownerRole.password)}@${endpointHost}/${enc(dbName)}?sslmode=require`;
  // Persist the owner credential immediately (0600) so a later failure is resumable without ever printing it.
  writeSecretFile(OWNER_SECRET_FILE, { NEON_PROJECT_ID: created.project.id, NEON_OWNER_DATABASE_URL: ownerUrl }, isGitIgnored);
  console.log(`[neon] Created project ${created.project.id}. Owner (migration-only) credential saved to ${OWNER_SECRET_FILE} (0600).`);
  return ownerUrl;
}

/**
 * Strict TLS (never relaxed): verify-full against Mozilla's public roots. An explicit CA list is required because the
 * host's SSL_CERT_FILE may replace the system store. sslmode is stripped from the URL because pg lets a URL override `ssl`.
 */
function pgConfig(url, extra = {}) {
  const u = new URL(url);
  u.searchParams.delete("sslmode");
  return { connectionString: u.toString(), ssl: { ca: rootCertificates, rejectUnauthorized: true }, connectionTimeoutMillis: 20000, ...extra };
}

function poolerUrl(ownerUrl, role, password) {
  const u = new URL(ownerUrl);
  u.username = role;
  u.password = password;
  u.hostname = u.hostname.replace(/^([^.]+)(\..+)$/, (m, a, b) => (a.endsWith("-pooler") ? m : `${a}-pooler${b}`));
  u.searchParams.set("sslmode", "require");
  return u.toString();
}

async function withRetry(label, fn, attempts = 5) {
  let last;
  for (let i = 1; i <= attempts; i++) {
    try {
      return await fn();
    } catch (e) {
      last = e;
      if (i < attempts) await new Promise((r) => setTimeout(r, 2500 * i));
    }
  }
  throw new Error(`${label} failed after ${attempts} attempts: ${redact(last?.message ?? last)}`);
}

/** Loads strong runtime passwords from the protected file, or generates + saves them BEFORE any role is created. */
function loadOrCreateRuntimeSecrets(ownerUrl) {
  if (existsSync(RUNTIME_SECRET_FILE)) {
    const saved = readEnvFile(RUNTIME_SECRET_FILE);
    const app = saved.APP_DATABASE_URL && new URL(saved.APP_DATABASE_URL).password;
    const resp = saved.RESPONSE_DATABASE_URL && new URL(saved.RESPONSE_DATABASE_URL).password;
    if (app && resp) return { app: decodeURIComponent(app), response: decodeURIComponent(resp) };
    throw new Error(`${RUNTIME_SECRET_FILE} exists but is incomplete; fix or remove it manually.`);
  }
  const app = generatePassword();
  const response = generatePassword();
  writeSecretFile(
    RUNTIME_SECRET_FILE,
    {
      APP_DATABASE_URL: poolerUrl(ownerUrl, "sentinel_app", app),
      RESPONSE_DATABASE_URL: poolerUrl(ownerUrl, "sentinel_response", response),
    },
    isGitIgnored,
  );
  console.log(`[neon] Runtime role credentials saved to ${RUNTIME_SECRET_FILE} (0600). They are not printed.`);
  return { app, response };
}

async function migrateAndHarden(ownerUrl, passwords) {
  let client;
  await withRetry(
    "Owner connection",
    async () => {
      const c = new pg.Client(pgConfig(ownerUrl));
      await c.connect();
      client = c;
    },
    6,
  );
  try {
    const tables = (
      await client.query(
        `SELECT table_schema, table_name FROM information_schema.tables
         WHERE table_type='BASE TABLE' AND table_schema NOT IN ('pg_catalog','information_schema','neon','pg_toast')`,
      )
    ).rows;
    console.log(`[neon] Target database check: ${assertDatabaseIsEmptyOrSentinel(tables)}.`);

    await client.query("CREATE EXTENSION IF NOT EXISTS pgcrypto");
    await client.query("CREATE EXTENSION IF NOT EXISTS vector");

    // Create runtime roles via SQL (no neon_superuser membership) with strong passwords BEFORE migrations 0002/0010 run.
    for (const [role, pw] of [
      ["sentinel_app", passwords.app],
      ["sentinel_response", passwords.response],
    ]) {
      if (!/^[A-Za-z0-9_-]{20,}$/.test(pw)) throw new Error("Unexpected password format");
      const exists = await client.query("SELECT 1 FROM pg_roles WHERE rolname=$1", [role]);
      const attrs = "LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT";
      // Existing roles only get a password rotation: Neon's owner cannot alter privileged attributes, and the
      // catalog assertion below proves the attributes regardless of how the role came to exist.
      await client.query(
        exists.rowCount
          ? `ALTER ROLE ${role} WITH PASSWORD '${pw}'`
          : `CREATE ROLE ${role} WITH LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT PASSWORD '${pw}'`,
      );
    }

    await client.query("CREATE TABLE IF NOT EXISTS public._migrations (name text primary key, applied_at timestamptz not null default now())");
    for (const f of readdirSync(MIGRATIONS_DIR).filter((x) => x.endsWith(".sql")).sort()) {
      if ((await client.query("SELECT 1 FROM public._migrations WHERE name=$1", [f])).rowCount) continue;
      await client.query("BEGIN");
      try {
        await client.query(readFileSync(join(MIGRATIONS_DIR, f), "utf8"));
        await client.query("INSERT INTO public._migrations (name) VALUES ($1)", [f]);
        await client.query("COMMIT");
        console.log("[neon] applied migration:", f);
      } catch (e) {
        await client.query("ROLLBACK");
        throw e;
      }
    }

    // Prove the restrictions from the catalog (fail closed). No attribute re-assertion needed: roles were created restricted.
    const attrRows = (
      await client.query(
        "SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication, rolcanlogin FROM pg_roles WHERE rolname = ANY($1)",
        [RUNTIME_ROLES],
      )
    ).rows;
    const memberRows = (
      await client.query(
        `SELECT u.rolname AS member, r.rolname AS role FROM pg_auth_members m
         JOIN pg_roles r ON r.oid=m.roleid JOIN pg_roles u ON u.oid=m.member WHERE u.rolname = ANY($1)`,
        [RUNTIME_ROLES],
      )
    ).rows;
    const owned = (
      await client.query(
        `SELECT (SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid=c.relowner WHERE r.rolname=ANY($1))
              + (SELECT count(*) FROM pg_namespace n JOIN pg_roles r ON r.oid=n.nspowner WHERE r.rolname=ANY($1))
              + (SELECT count(*) FROM pg_database d JOIN pg_roles r ON r.oid=d.datdba WHERE r.rolname=ANY($1)) AS n`,
        [RUNTIME_ROLES],
      )
    ).rows[0];
    assertRolesRestricted(attrRows, memberRows, Number(owned.n));
    console.log("[neon] VERIFIED (catalog): runtime roles have no admin attributes, no role memberships (incl. neon_superuser) and own no objects.");
  } finally {
    await client.end();
  }
}

async function expectDenied(pool, stmt, role, { transactional = true } = {}) {
  const c = await pool.connect();
  try {
    if (transactional) await c.query("BEGIN");
    try {
      await c.query(stmt);
    } catch (e) {
      if (e.code === "42501" || /permission denied|not allowed|must be superuser/i.test(String(e.message ?? ""))) return;
      throw e;
    }
    throw new Error(`${role} unexpectedly executed: ${stmt}`);
  } finally {
    if (transactional) await c.query("ROLLBACK").catch(() => {});
    c.release();
  }
}

async function verifyRuntime(ownerUrl, passwords) {
  for (const [role, pw] of [
    ["sentinel_app", passwords.app],
    ["sentinel_response", passwords.response],
  ]) {
    const url = poolerUrl(ownerUrl, role, pw);
    await withRetry(`Pooled login as ${role}`, async () => {
      const pool = new pg.Pool(pgConfig(url, { max: 2 }));
      try {
        const me = (
          await pool.query(
            `SELECT current_user AS u, pg_has_role(current_user,'neon_superuser','member') AS ns,
                    (SELECT rolbypassrls OR rolsuper OR rolinherit FROM pg_roles WHERE rolname=current_user) AS bypass`,
          )
        ).rows[0];
        if (me.u !== role || me.ns || me.bypass) throw new Error(`${role} identity/privilege check failed`);
        await expectDenied(pool, "CREATE ROLE sentinel_should_fail", role);
        await expectDenied(pool, "CREATE DATABASE sentinel_should_fail", role, { transactional: false });
        await expectDenied(pool, "SET ROLE neon_superuser", role);
        if (role === "sentinel_app") {
          // In PostgreSQL, SET row_security=off is PGC_USERSET and causes any RLS-subject query to fail with 42501 unless role has BYPASSRLS!
          await expectDenied(pool, "SET LOCAL row_security = off; SELECT count(*) FROM core.organisations", role);
        }

        if (role === "sentinel_app") {
          const forced = (
            await pool.query(
              `SELECT count(*)::int AS n FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
               WHERE c.relkind='r' AND n.nspname IN ('core','telemetry','incidents','intelligence','governance','operations')
                 AND c.relrowsecurity AND c.relforcerowsecurity`,
            )
          ).rows[0].n;
          if (forced < 1) throw new Error("No FORCE ROW LEVEL SECURITY tables visible to sentinel_app");
          const c = await pool.connect();
          try {
            await c.query("BEGIN");
            await c.query("SELECT set_config('app.organisation_id','00000000-0000-0000-0000-000000000001',true)");
            await c.query("COMMIT");
            const leaked = (await c.query("SELECT current_setting('app.organisation_id',true) AS v")).rows[0].v;
            if (leaked) throw new Error("set_config leaked outside its transaction through the pooler");
          } finally {
            c.release();
          }
          console.log(`[neon] VERIFIED (pooled, TLS): sentinel_app OK; forced-RLS tables=${forced}; tenant context does not leak across pooled transactions.`);
        } else {
          console.log("[neon] VERIFIED (pooled, TLS): sentinel_response login OK, cannot create roles/databases.");
        }
      } finally {
        await pool.end();
      }
    });
  }
}

async function main() {
  const apiKey = process.env.NEON_API_KEY?.trim();
  const resumeOwner = process.env.NEON_OWNER_DATABASE_URL?.trim() || readEnvFile(OWNER_SECRET_FILE).NEON_OWNER_DATABASE_URL;

  if (DRY_RUN) {
    if (!apiKey) throw new Error("--dry-run needs NEON_API_KEY (read-only plan check).");
    await preflight(apiKey);
    for (const p of [RUNTIME_SECRET_FILE, OWNER_SECRET_FILE]) {
      if (!isGitIgnored(p)) throw new Error(`${p} is NOT git-ignored — refusing.`);
      if (existsSync(p)) console.log(`[neon] NOTE: ${p} already exists (reused, never overwritten).`);
    }
    console.log("\n[dry-run] SAFE TO EXECUTE. No Neon resources were created or changed. Re-run without --dry-run to provision.");
    return;
  }

  let ownerUrl;
  if (resumeOwner) {
    console.log("[neon] Resume mode: using the saved owner credential (no Neon API writes).");
    ownerUrl = resumeOwner;
  } else if (apiKey) {
    const org = await preflight(apiKey);
    ownerUrl = await createProject(apiKey, org);
  } else {
    throw new Error("Provide NEON_API_KEY (new project) or NEON_OWNER_DATABASE_URL / .secrets/neon-owner-migration.env (resume).");
  }

  const passwords = loadOrCreateRuntimeSecrets(ownerUrl);
  await migrateAndHarden(ownerUrl, passwords);
  await verifyRuntime(ownerUrl, passwords);

  console.log(
    `\n=== Neon provisioning complete ===\n` +
      `Render secret to set:  APP_DATABASE_URL (value in ${RUNTIME_SECRET_FILE}, mode 0600)\n` +
      `Do NOT set on Render:  DATABASE_URL, RESPONSE_DATABASE_URL (the API rejects DATABASE_URL in hosted_beta)\n` +
      `Owner credential (migrations only; keep off Render): ${OWNER_SECRET_FILE}\n`,
  );
}

main().catch((e) => {
  console.error("[neon] ABORTED:", redact(e?.message ?? e));
  process.exit(1);
});
