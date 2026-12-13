import { readdirSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { rootCertificates } from "node:tls";
import pg from "pg";
import { loadEnv } from "@sentinel/config";

const dir = join(dirname(fileURLToPath(import.meta.url)), "..", "migrations");
const ownerUrl = loadEnv().DATABASE_URL;
if (!ownerUrl) throw new Error("DATABASE_URL (migration owner) is required to run migrations");
const needsTls = /[?&]sslmode=(require|verify-ca|verify-full)/i.test(ownerUrl);
const client = new pg.Client(
  needsTls
    ? { connectionString: ownerUrl.replace(/([?&])sslmode=[^&]+&?/gi, "$1").replace(/[?&]$/, ""), ssl: { rejectUnauthorized: true, ca: [...rootCertificates] } }
    : { connectionString: ownerUrl },
);
await client.connect();
try {
  await client.query("create table if not exists public._migrations (name text primary key, applied_at timestamptz not null default now())");
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".sql")).sort()) {
    const done = await client.query("select 1 from public._migrations where name=$1", [f]);
    if (done.rowCount) continue;
    await client.query("begin");
    try {
      await client.query(readFileSync(join(dir, f), "utf8"));
      await client.query("insert into public._migrations(name) values ($1)", [f]);
      await client.query("commit");
      console.log("applied", f);
    } catch (e) { await client.query("rollback"); throw e; }
  }
} finally { await client.end(); }
