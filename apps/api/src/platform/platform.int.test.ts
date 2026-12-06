import { describe, it, expect, beforeAll, afterAll } from "vitest";
import pg from "pg";
import { makeApp, signUpVerified, enrolTotp, Client } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());

describe("M7/M8 platform operator isolation", () => {
  let orgOwner: Client, op: Client;

  beforeAll(async () => {
    orgOwner = await signUpVerified(t.app, "nonOp");
    op = await signUpVerified(t.app, "platOp");
    await enrolTotp(orgOwner);
    await enrolTotp(op);
    const p = new pg.Pool({ connectionString: process.env.DATABASE_URL });
    const u = (await p.query('select id from identity."user" where lower(email)=$1', [op.email.toLowerCase()])).rows[0];
    await p.query("insert into operations.platform_operators (user_id, granted_by) values ($1, 'bootstrap') on conflict do nothing", [u.id]);
    await p.end();
  });

  it("denies normal org owners from /api/v1/platform/* and allows verified platform operator", async () => {
    expect((await orgOwner.req("GET", "/api/v1/platform/health")).status).toBe(403);
    expect((await orgOwner.req("GET", "/api/v1/platform/flags")).status).toBe(403);

    const h = await op.req("GET", "/api/v1/platform/health");
    expect(h.status).toBe(200);
    const fl = await op.req("GET", "/api/v1/platform/flags");
    expect(fl.status).toBe(200);
    expect(fl.json.flags.length).toBeGreaterThanOrEqual(2);
    const upd = await op.req("POST", "/api/v1/platform/flags/ai_auto_investigate", { enabled: false });
    expect(upd.status).toBe(200);
    expect(upd.json.enabled).toBe(false);
    await op.req("POST", "/api/v1/platform/flags/ai_auto_investigate", { enabled: true });
  });
});
