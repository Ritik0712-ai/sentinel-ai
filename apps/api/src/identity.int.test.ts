import { describe, it, expect, beforeAll, afterAll } from "vitest";
import pg from "pg";
import { makeApp, signUpVerified, enrolTotp, Client, ORIGIN, GOOD_PW, mailTo, linkIn } from "./test-helpers.js";

const t = makeApp();
afterAll(() => t.close());
const slug = () => "org-" + Math.random().toString(36).slice(2, 10);

describe("authentication (real Better Auth + Postgres + Mailpit)", () => {
  it("rejects unverified sign-in and weak/common passwords", async () => {
    const c = new Client(t.app, `u-${Date.now()}@example.test`);
    expect((await c.req("POST", "/api/auth/sign-up/email", { name: "x", email: c.email, password: "short" })).status).toBe(400);
    expect((await c.req("POST", "/api/auth/sign-up/email", { name: "x", email: c.email, password: "passwordpassword" })).status).toBe(400);
    expect((await c.req("POST", "/api/auth/sign-up/email", { name: "x", email: c.email, password: GOOD_PW })).status).toBe(200);
    expect((await c.req("POST", "/api/auth/sign-in/email", { email: c.email, password: GOOD_PW })).status).toBe(403);
    expect((await c.req("GET", "/api/v1/organisations")).status).toBe(401);
  });

  it("password reset: single-use token, sessions revoked, replay denied", async () => {
    const a = await signUpVerified(t.app, "reset");
    const fresh = new Client(t.app, a.email);
    await fresh.req("POST", "/api/auth/request-password-reset", { email: a.email, redirectTo: `${ORIGIN}/reset` });
    const link = new URL(linkIn(await mailTo(a.email, "Reset")));
    const token = link.pathname.split("/").pop()!;
    const NEW = "another long passphrase 99 ok";
    expect((await fresh.req("POST", "/api/auth/reset-password", { newPassword: NEW, token })).status).toBe(200);
    expect((await fresh.req("POST", "/api/auth/reset-password", { newPassword: "replay attempt passphrase 11", token })).status).not.toBe(200);
    // old session revoked
    expect((await a.req("GET", "/api/v1/organisations")).status).toBe(401);
    expect((await fresh.req("POST", "/api/auth/sign-in/email", { email: a.email, password: NEW })).status).toBe(200);
  });
});


describe("sessions and invitation lifecycle", () => {
  it("sign-out revokes the session server-side", async () => {
    const u = await signUpVerified(t.app, "signout");
    expect((await u.req("GET", "/api/v1/organisations")).status).toBe(200);
    const saved = u.cookie;
    expect((await u.req("POST", "/api/auth/sign-out", {})).status).toBe(200);
    const replay = new Client(t.app, u.email); replay.cookie = saved;
    expect((await replay.req("GET", "/api/v1/organisations")).status).toBe(401);
  });
  it("wrong TOTP code rejected; revoked and expired invitations cannot be accepted", async () => {
    const o = await signUpVerified(t.app, "invowner");
    const org = (await o.req("POST", "/api/v1/organisations", { name: "Inv Org", slug: slug() })).json.id;
    await enrolTotp(o);
    expect((await o.req("POST", "/api/auth/two-factor/verify-totp", { code: "000000" })).status).not.toBe(200);
    const g = await signUpVerified(t.app, "guest");
    await o.req("POST", `/api/v1/organisations/${org}/invitations`, { email: g.email, role: "viewer" });
    const token = linkIn(await mailTo(g.email, "invited")).split("/").pop()!;
    const id = (await o.req("GET", `/api/v1/organisations/${org}/invitations`)).json.invitations[0].id;
    expect((await o.req("POST", `/api/v1/organisations/${org}/invitations/${id}/revoke`, {})).status).toBe(204);
    expect((await g.req("POST", "/api/v1/invitations/accept", { token })).status).toBe(410);
    // expiry (owner-role connection used only to age the row in test)
    const p = new pg.Pool({ connectionString: process.env.DATABASE_URL });
    const g2 = await signUpVerified(t.app, "guest2");
    await o.req("POST", `/api/v1/organisations/${org}/invitations`, { email: g2.email, role: "viewer" });
    const token2 = linkIn(await mailTo(g2.email, "invited")).split("/").pop()!;
    await p.query("update core.invitations set expires_at = now() - interval '1 minute' where organisation_id=$1 and status='pending'", [org]);
    await p.end();
    expect((await g2.req("POST", "/api/v1/invitations/accept", { token: token2 })).status).toBe(410);
  });
});

describe("tenancy, RBAC, MFA, audit", () => {
  let owner: Client, owner2: Client, orgA: string, orgB: string;
  beforeAll(async () => {
    owner = await signUpVerified(t.app, "ownerA");
    owner2 = await signUpVerified(t.app, "ownerB");
    orgA = (await owner.req("POST", "/api/v1/organisations", { name: "Org A", slug: slug() })).json.id;
    orgB = (await owner2.req("POST", "/api/v1/organisations", { name: "Org B", slug: slug() })).json.id;
  });

  it("two-tenant isolation: uniform 404 across orgs, lists scoped", async () => {
    expect((await owner.req("GET", `/api/v1/organisations/${orgB}`)).status).toBe(404);
    expect((await owner.req("GET", `/api/v1/organisations/${orgB}/members`)).status).toBe(404);
    expect((await owner.req("GET", `/api/v1/organisations/${crypto.randomUUID()}`)).status).toBe(404);
    const l = await owner.req("GET", "/api/v1/organisations");
    expect(l.json.organisations.map((o: { id: string }) => o.id)).toEqual([orgA]);
  });

  it("owner without TOTP is denied privileged capabilities; allowed after enrolment", async () => {
    const d = await owner.req("GET", `/api/v1/organisations/${orgA}/audit`);
    expect(d.status).toBe(403); expect(d.json.error.code).toBe("mfa_required");
    expect((await owner.req("GET", `/api/v1/organisations/${orgA}`)).status).toBe(200);
    await enrolTotp(owner);
    expect((await owner.req("GET", `/api/v1/organisations/${orgA}/audit`)).status).toBe(200);
  });

  it("CSRF: cross-origin mutation rejected", async () => {
    const r = await owner.req("POST", "/api/v1/organisations", { name: "Evil", slug: slug() }, { origin: "http://evil.test" });
    expect(r.status).toBe(403);
  });

  it("RLS at DB layer: no context => no rows; wrong org context => no rows; cannot write other tenant", async () => {
    const p = new pg.Pool({ connectionString: process.env.APP_DATABASE_URL });
    expect((await p.query("select * from core.memberships")).rowCount).toBe(0);
    expect((await p.query("select * from core.audit_records")).rowCount).toBe(0);
    const c = await p.connect();
    await c.query("begin"); await c.query("select set_config('app.organisation_id',$1,true)", [orgA]);
    const rows = (await c.query("select distinct organisation_id from core.memberships")).rows;
    expect(rows.map((r) => r.organisation_id)).toEqual([orgA]);
    await expect(c.query("insert into core.memberships (organisation_id,user_id,role) values ($1,'x','viewer')", [orgB])).rejects.toThrow();
    await c.query("rollback");
    const c2 = await p.connect();
    await expect(c2.query("update core.audit_records set action='x'")).rejects.toThrow();
    c2.release(); c.release(); await p.end();
  });

  it("invitation: recipient-bound, role limits, idempotent accept, revoke, removal is immediate", async () => {
    const dev = await signUpVerified(t.app, "dev");
    const other = await signUpVerified(t.app, "other");
    expect((await owner.req("POST", `/api/v1/organisations/${orgA}/invitations`, { email: dev.email, role: "owner" })).status).toBe(403);
    const inv = await owner.req("POST", `/api/v1/organisations/${orgA}/invitations`, { email: dev.email, role: "developer" });
    expect(inv.status).toBe(201);
    expect((await owner.req("POST", `/api/v1/organisations/${orgA}/invitations`, { email: dev.email, role: "developer" })).status).toBe(409);
    const token = linkIn(await mailTo(dev.email, "invited")).split("/").pop()!;
    expect((await other.req("POST", "/api/v1/invitations/accept", { token })).status).toBe(404); // wrong recipient
    const acc = await dev.req("POST", "/api/v1/invitations/accept", { token });
    expect(acc.status).toBe(200);
    expect((await dev.req("POST", "/api/v1/invitations/accept", { token })).status).toBe(200); // idempotent
    const members = (await owner.req("GET", `/api/v1/organisations/${orgA}/members`)).json.members;
    expect(members.filter((m: { email: string }) => m.email === dev.email.toLowerCase())).toHaveLength(1);
    // developer: can read org, cannot manage members or read audit (no MFA required for developer)
    expect((await dev.req("GET", `/api/v1/organisations/${orgA}`)).status).toBe(200);
    const denied = await dev.req("GET", `/api/v1/organisations/${orgA}/members`);
    expect(denied.status).toBe(200); // organisation.read allows member list
    expect((await dev.req("POST", `/api/v1/organisations/${orgA}/invitations`, { email: "x@example.test", role: "viewer" })).status).toBe(403);
    expect((await dev.req("GET", `/api/v1/organisations/${orgA}/audit`)).status).toBe(403);
    // removal immediate
    const mid = members.find((m: { email: string }) => m.email === dev.email.toLowerCase()).id;
    expect((await owner.req("DELETE", `/api/v1/organisations/${orgA}/members/${mid}`)).status).toBe(204);
    expect((await dev.req("GET", `/api/v1/organisations/${orgA}`)).status).toBe(404);
  });

  it("last owner cannot be removed or demoted, including concurrently", async () => {
    const members = (await owner.req("GET", `/api/v1/organisations/${orgA}/members`)).json.members;
    const me = members.find((m: { email: string }) => m.email === owner.email.toLowerCase());
    const r = await owner.req("DELETE", `/api/v1/organisations/${orgA}/members/${me.id}`);
    expect(r.status).toBe(409); expect(r.json.error.code).toBe("last_owner");
    const demote = await owner.req("PATCH", `/api/v1/organisations/${orgA}/members/${me.id}`, { role: "admin", version: me.version });
    expect([403, 409]).toContain(demote.status);
    // DB-level race: two owners demote each other concurrently; at least one owner must remain.
    const p = new pg.Pool({ connectionString: process.env.DATABASE_URL });
    const orgRace = (await p.query("insert into core.organisations (name,slug,created_by) select 'Race', $1, id from identity.\"user\" limit 1 returning id", [slug()])).rows[0].id;
    const us = (await p.query("select id from identity.\"user\" limit 2")).rows.map((r) => r.id);
    await p.query("insert into core.memberships (organisation_id,user_id,role) values ($1,$2,'owner'),($1,$3,'owner')", [orgRace, us[0], us[1]]);
    const demote1 = () => p.query("update core.memberships set role='viewer' where organisation_id=$1 and user_id=$2", [orgRace, us[0]]);
    const demote2 = () => p.query("update core.memberships set role='viewer' where organisation_id=$1 and user_id=$2", [orgRace, us[1]]);
    const res = await Promise.allSettled([demote1(), demote2()]);
    expect(res.filter((x) => x.status === "fulfilled")).toHaveLength(1);
    expect((await p.query("select count(*)::int n from core.memberships where organisation_id=$1 and role='owner'", [orgRace])).rows[0].n).toBe(1);
    await p.end();
  });

  it("audit trail is hash-chained and records denials", async () => {
    const recs = (await owner.req("GET", `/api/v1/organisations/${orgA}/audit`)).json.records;
    const actions = recs.map((r: { action: string }) => r.action);
    expect(actions).toContain("organisation.create");
    expect(actions).toContain("invitation.create");
    expect(recs.some((r: { result: string }) => r.result === "denied")).toBe(true);
    const p = new pg.Pool({ connectionString: process.env.DATABASE_URL });
    const rows = (await p.query("select seq, prev_hash, hash from core.audit_records where organisation_id=$1 order by seq", [orgA])).rows;
    for (let i = 1; i < rows.length; i++) expect(rows[i].prev_hash).toBe(rows[i - 1].hash);
    await p.end();
  });

  it("every private route is classified (default-deny contract)", () => {
    expect(t.app.unclassifiedRoutes).toEqual([]);
  });
});
