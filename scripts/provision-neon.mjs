#!/usr/bin/env node
/**
 * Sentinel AI — Neon Free PostgreSQL Provisioner, Migration Runner & RLS/Pooler Verifier.
 *
 * Mode A (Automated via Neon API v2):
 *   NEON_API_KEY="..." node scripts/provision-neon.mjs
 *   Creates a dedicated Neon Free project ('sentinel-ai-beta', pg 17, aws-ap-southeast-1) separate from Voxora,
 *   creates restricted control-plane roles 'sentinel_app' and 'sentinel_response' with fresh unique passwords,
 *   applies all migrations 0001..0017, and verifies NOBYPASSRLS + transaction-scoped RLS over Neon's -pooler endpoint.
 *
 * Mode B (Verify & Migrate Pre-Created Neon URLs):
 *   NEON_OWNER_DATABASE_URL="postgres://neondb_owner:...@ep-xxx.aws.neon.tech/neondb?sslmode=require" \
 *   NEON_APP_DATABASE_URL="postgres://sentinel_app:...@ep-xxx-pooler.aws.neon.tech/neondb?sslmode=require" \
 *   node scripts/provision-neon.mjs
 */
import { readdirSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "../apps/api/node_modules/pg/lib/index.js";

const MIGRATIONS_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "packages", "database", "migrations");
const NEON_API = "https://console.neon.tech/api/v2";

async function neonApi(apiKey, method, path, body) {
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
  if (!res.ok) {
    throw new Error(`Neon API ${method} ${path} failed (${res.status}): ${data.message ?? JSON.stringify(data)}`);
  }
  return data;
}

async function provisionViaNeonApi(apiKey) {
  console.log("[neon] Inspecting existing Neon projects to ensure Voxora database is untouched...");
  const list = await neonApi(apiKey, "GET", "/projects");
  const existing = (list.projects ?? []).find((p) => p.name === "sentinel-ai-beta");
  if (existing) {
    throw new Error(
      `Project 'sentinel-ai-beta' (${existing.id}) already exists. Use NEON_OWNER_DATABASE_URL and NEON_APP_DATABASE_URL to run idempotent migrations/verification against it.`,
    );
  }

  console.log("[neon] Creating isolated Neon Free project 'sentinel-ai-beta' (PG 17, aws-ap-southeast-1)...");
  const created = await neonApi(apiKey, "POST", "/projects", {
    project: {
      name: "sentinel-ai-beta",
      pg_version: 17,
      region_id: "aws-ap-southeast-1",
    },
  });

  const projectId = created.project.id;
  const branchId = created.branch.id;
  const dbName = created.databases?.[0]?.name ?? "neondb";
  const endpointHost = created.endpoints?.[0]?.host;
  const poolerHost = endpointHost.replace(/^([^.]+)(\..+)$/, "$1-pooler$2");
  const ownerRole = created.roles?.[0];

  if (!ownerRole?.password || !endpointHost) {
    throw new Error("Neon project creation did not return initial owner endpoint/credentials.");
  }

  console.log("[neon] Creating restricted control-plane roles 'sentinel_app' and 'sentinel_response'...");
  const appRoleRes = await neonApi(apiKey, "POST", `/projects/${projectId}/branches/${branchId}/roles`, {
    role: { name: "sentinel_app" },
  });
  const respRoleRes = await neonApi(apiKey, "POST", `/projects/${projectId}/branches/${branchId}/roles`, {
    role: { name: "sentinel_response" },
  });

  const enc = encodeURIComponent;
  const ownerUrl = `postgresql://${enc(ownerRole.name)}:${enc(ownerRole.password)}@${endpointHost}/${enc(dbName)}?sslmode=require`;
  const appPooledUrl = `postgresql://sentinel_app:${enc(appRoleRes.role.password)}@${poolerHost}/${enc(dbName)}?sslmode=require`;
  const responseUrl = `postgresql://sentinel_response:${enc(respRoleRes.role.password)}@${poolerHost}/${enc(dbName)}?sslmode=require`;

  return { projectId, ownerUrl, appPooledUrl, responseUrl };
}

async function applyMigrationsAndHardenRoles(ownerUrl) {
  const client = new pg.Client({ connectionString: ownerUrl });
  await client.connect();
  try {
    // Ensure Neon-created roles are strictly non-superuser & subject to FORCE ROW LEVEL SECURITY before running migrations.
    await client.query("CREATE EXTENSION IF NOT EXISTS pgcrypto");
    await client.query("CREATE EXTENSION IF NOT EXISTS vector");
    for (const r of ["sentinel_app", "sentinel_response"]) {
      const exists = await client.query("SELECT 1 FROM pg_roles WHERE rolname = $1", [r]);
      if (exists.rowCount) {
        await client.query(`ALTER ROLE ${r} NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE`);
      }
    }

    await client.query(
      "CREATE TABLE IF NOT EXISTS public._migrations (name text primary key, applied_at timestamptz not null default now())",
    );
    const files = readdirSync(MIGRATIONS_DIR).filter((x) => x.endsWith(".sql")).sort();
    for (const f of files) {
      const done = await client.query("SELECT 1 FROM public._migrations WHERE name = $1", [f]);
      if (done.rowCount) continue;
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

    // Re-assert NOBYPASSRLS on runtime roles post-migration.
    await client.query("ALTER ROLE sentinel_app NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE");
    await client.query("ALTER ROLE sentinel_response NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE");
  } finally {
    await client.end();
  }
}

async function verifyRuntimeRlsAndPooling(appPooledUrl) {
  const u = new URL(appPooledUrl);
  if (u.password === "sentinel_app_dev_only") {
    throw new Error("Refusing development password 'sentinel_app_dev_only' on hosted Neon verification!");
  }
  if (u.searchParams.get("sslmode") !== "require" && u.searchParams.get("sslmode") !== "verify-full") {
    throw new Error("APP_DATABASE_URL must enforce TLS (?sslmode=require)!");
  }

  const pool = new pg.Pool({ connectionString: appPooledUrl, max: 3 });
  try {
    const idCheck = (
      await pool.query(
        "SELECT current_user, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = current_user",
      )
    ).rows[0];
    if (!idCheck || idCheck.current_user !== "sentinel_app" || idCheck.rolsuper || idCheck.rolbypassrls) {
      throw new Error("Runtime role security check failed: " + JSON.stringify(idCheck));
    }

    const rlsTables = (
      await pool.query(
        `SELECT count(*)::int AS forced_tables
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind = 'r' AND n.nspname IN ('core','telemetry','incidents','intelligence','governance','operations')
           AND c.relrowsecurity = true AND c.relforcerowsecurity = true`,
      )
    ).rows[0];

    // Verify transaction-scoped SET LOCAL works cleanly through Neon PgBouncer (-pooler) and resets on release.
    const cl = await pool.connect();
    try {
      await cl.query("BEGIN");
      await cl.query("SELECT set_config('app.organisation_id', '00000000-0000-0000-0000-000000000001', true)");
      const inside = (await cl.query("SELECT current_setting('app.organisation_id', true) AS v")).rows[0].v;
      await cl.query("COMMIT");
      if (inside !== "00000000-0000-0000-0000-000000000001") {
        throw new Error("Transaction-scoped set_config failed on pooled connection!");
      }
      const leaked = (await cl.query("SELECT current_setting('app.organisation_id', true) AS v")).rows[0].v;
      if (leaked && leaked !== "") {
        throw new Error("CRITICAL: set_config leaked outside transaction on pooled connection!");
      }
    } finally {
      cl.release();
    }

    console.log(
      `[neon] VERIFIED: role=sentinel_app (rolsuper=false, rolbypassrls=false), forced_rls_tables=${rlsTables.forced_tables}, pooled SET LOCAL isolation=OK`,
    );
  } finally {
    await pool.end();
  }
}

const apiKey = process.env.NEON_API_KEY?.trim();
const preOwner = process.env.NEON_OWNER_DATABASE_URL?.trim();
const preApp = process.env.NEON_APP_DATABASE_URL?.trim();

if (apiKey) {
  const out = await provisionViaNeonApi(apiKey);
  await applyMigrationsAndHardenRoles(out.ownerUrl);
  await verifyRuntimeRlsAndPooling(out.appPooledUrl);
  console.log("\n=== Neon Provisioning Complete (Save in Render Secrets — Never Commit) ===");
  console.log(`Neon Project ID: ${out.projectId}`);
  console.log(`DATABASE_URL=${out.ownerUrl}`);
  console.log(`APP_DATABASE_URL=${out.appPooledUrl}`);
  console.log(`RESPONSE_DATABASE_URL=${out.responseUrl}\n`);
} else if (preOwner && preApp) {
  await applyMigrationsAndHardenRoles(preOwner);
  await verifyRuntimeRlsAndPooling(preApp);
  console.log("[neon] Migration & RLS verification complete on existing Neon project.");
} else {
  console.error(
    "Provide either NEON_API_KEY (for full automated Neon project + role creation) OR NEON_OWNER_DATABASE_URL + NEON_APP_DATABASE_URL.",
  );
  process.exit(1);
}
