import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, statSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  assertAllowedNeonCall,
  assertDatabaseIsEmptyOrSentinel,
  assertRolesRestricted,
  generatePassword,
  isFreePlan,
  redact,
  selectFreeOrganisation,
  writeSecretFile,
} from "./neon-safety.mjs";

const okAttrs = ["sentinel_app", "sentinel_response"].map((rolname) => ({
  rolname, rolsuper: false, rolbypassrls: false, rolcreatedb: false, rolcreaterole: false, rolreplication: false, rolcanlogin: true,
}));

test("Neon API calls are limited to GET and POST /projects (existing projects such as Voxora can never be modified)", () => {
  assert.doesNotThrow(() => assertAllowedNeonCall("GET", "/projects?org_id=x"));
  assert.doesNotThrow(() => assertAllowedNeonCall("POST", "/projects"));
  for (const [m, p] of [["DELETE", "/projects/abc"], ["PATCH", "/projects/abc"], ["PUT", "/projects/abc"], ["POST", "/projects/abc/branches/b/roles"], ["POST", "/projects/abc/branches/b/roles/r/reset_password"], ["POST", "/projects/abc/suspend"]]) {
    assert.throws(() => assertAllowedNeonCall(m, p), /Refusing/);
  }
});

test("only Free plans are accepted; unknown or paid plans fail closed", () => {
  for (const p of ["free", "free_v2", "free_v3", "Free"]) assert.equal(isFreePlan(p), true);
  for (const p of ["launch", "scale", "business", "agent", "freemium", "", undefined, null]) assert.equal(isFreePlan(p), false);
  const free = { id: "org-1", name: "Personal", plan: "free_v3" };
  assert.equal(selectFreeOrganisation([free]).id, "org-1");
  assert.throws(() => selectFreeOrganisation([{ id: "org-2", plan: "launch" }]), /not Free/);
  assert.throws(() => selectFreeOrganisation([{ id: "org-3" }]), /Cannot verify/);
  assert.throws(() => selectFreeOrganisation([]), /No Neon organisations/);
  assert.throws(() => selectFreeOrganisation([free, { id: "org-4", plan: "free" }]), /Set NEON_ORG_ID/);
  assert.equal(selectFreeOrganisation([free, { id: "org-4", plan: "launch" }], "org-1").id, "org-1");
  assert.throws(() => selectFreeOrganisation([free, { id: "org-4", plan: "launch" }], "org-4"), /not Free/);
  assert.throws(() => selectFreeOrganisation([free], "org-zzz"), /not visible/);
});

test("runtime roles must have no admin attributes, memberships (incl. neon_superuser) or owned objects", () => {
  assert.doesNotThrow(() => assertRolesRestricted(okAttrs, [{ member: "neondb_owner", role: "sentinel_app" }], 0));
  for (const k of ["rolsuper", "rolbypassrls", "rolcreatedb", "rolcreaterole", "rolreplication"]) {
    const bad = okAttrs.map((r, i) => (i === 0 ? { ...r, [k]: true } : r));
    assert.throws(() => assertRolesRestricted(bad, [], 0), /forbidden attributes/);
  }
  assert.throws(() => assertRolesRestricted(okAttrs, [{ member: "sentinel_app", role: "neon_superuser" }], 0), /must not inherit/);
  assert.throws(() => assertRolesRestricted(okAttrs, [{ member: "sentinel_response", role: "pg_read_all_data" }], 0), /must not inherit/);
  assert.throws(() => assertRolesRestricted(okAttrs, [], 3), /own 3/);
  assert.throws(() => assertRolesRestricted(okAttrs.slice(0, 1), [], 0), /does not exist/);
  assert.throws(() => assertRolesRestricted(okAttrs.map((r) => ({ ...r, rolcanlogin: false })), [], 0), /cannot log in/);
});

test("migrations refuse to run against a foreign (e.g. Voxora) database", () => {
  assert.equal(assertDatabaseIsEmptyOrSentinel([]), "empty");
  assert.equal(assertDatabaseIsEmptyOrSentinel([{ table_schema: "public", table_name: "_migrations" }]), "empty");
  assert.equal(
    assertDatabaseIsEmptyOrSentinel([
      { table_schema: "public", table_name: "_migrations" },
      { table_schema: "core", table_name: "organisations" },
    ]),
    "sentinel",
  );
  assert.throws(
    () => assertDatabaseIsEmptyOrSentinel([{ table_schema: "public", table_name: "users" }, { table_schema: "public", table_name: "tts_jobs" }]),
    /non-Sentinel tables/,
  );
  assert.throws(() => assertDatabaseIsEmptyOrSentinel([{ table_schema: "core", table_name: "organisations" }]), /non-Sentinel tables/);
});

test("secret files are created 0600 in a 0700 dir, never overwritten, and refused when not git-ignored", () => {
  const dir = mkdtempSync(join(tmpdir(), "sentinel-secrets-"));
  const file = join(dir, "sub", "neon.env");
  assert.throws(() => writeSecretFile(file, { A: "1" }, () => false), /not git-ignored/);
  assert.equal(existsSync(file), false);
  writeSecretFile(file, { APP_DATABASE_URL: "postgresql://x:y@h/db", B: "2" }, () => true);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.equal(statSync(join(dir, "sub")).mode & 0o777, 0o700);
  assert.match(readFileSync(file, "utf8"), /APP_DATABASE_URL=postgresql:\/\/x:y@h\/db/);
  assert.throws(() => writeSecretFile(file, { A: "9" }, () => true), /overwrite/);
});

test("generated passwords are strong, unique, URL-safe and never the dev passwords", () => {
  const a = generatePassword();
  const b = generatePassword();
  assert.notEqual(a, b);
  assert.match(a, /^[A-Za-z0-9_-]{32}$/);
  assert.notEqual(a, "sentinel_app_dev_only");
});

test("redact strips connection strings and Neon API keys from log text", () => {
  const t = redact("connect postgresql://neondb_owner:S3cr3t@ep-x.neon.tech/db?sslmode=require failed; key napi_abc123XYZ");
  assert.doesNotMatch(t, /S3cr3t|napi_abc123XYZ|neondb_owner/);
});
