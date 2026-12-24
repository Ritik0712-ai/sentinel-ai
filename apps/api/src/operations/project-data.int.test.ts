import { randomUUID } from "node:crypto";
import { writeFile } from "node:fs/promises";
import pg from "pg";
import { afterAll, describe, expect, it } from "vitest";
import { maintainWorkspace } from "./maintenance.js";
import { startEmbeddedWorker } from "../embedded-worker.js";
import { Client, enrolTotp, GOOD_PW, linkIn, mailTo, makeApp, ORIGIN, signUpVerified, totp } from "../test-helpers.js";

const t = makeApp();
afterAll(() => t.close());

async function createProject(owner: Client, base: string, name: string) {
  const app = await owner.req("POST", `${base}/applications`, { name, criticality: "medium" });
  expect(app.status).toBe(201);
  const env = await owner.req("POST", `${base}/applications/${app.json.id}/environments`, { name: "prod", type: "production" });
  expect(env.status).toBe(201);
  const incident = await owner.req("POST", `${base}/incidents`, {
    application_id: app.json.id, environment_id: env.json.id, title: `${name} incident`, severity: "medium",
  });
  expect(incident.status).toBe(201);
  const report = await owner.req("POST", `${base}/incidents/${incident.json.id}/reports`, {});
  expect(report.status).toBe(201);
  return { id: app.json.id, env: env.json.id, incident: incident.json.id, report: report.json.id, name };
}

describe("project data boundaries", () => {
  it("keeps project reports scoped, exports JSON/PDF, and deletes only the confirmed data", async () => {
    const owner = await signUpVerified(t.app, "dataOwner");
    const analyst = await signUpVerified(t.app, "dataAnalyst");
    const { secret } = await enrolTotp(owner);
    const org = await owner.req("POST", "/api/v1/organisations", { name: "Data workspace", slug: `data-${randomUUID().slice(0, 8)}` });
    expect(org.status).toBe(201);
    const base = `/api/v1/organisations/${org.json.id}`;
    const a = await createProject(owner, base, "North project");
    const b = await createProject(owner, base, "South project");

    expect((await owner.req("POST", `${base}/invitations`, { email: analyst.email, role: "analyst" })).status).toBe(201);
    const token = linkIn(await mailTo(analyst.email, "invited")).split("/").pop();
    expect((await analyst.req("POST", "/api/v1/invitations/accept", { token })).status).toBe(200);
    const member = (await owner.req("GET", `${base}/members`)).json.members.find((m: { email: string }) => m.email === analyst.email);
    expect((await owner.req("PUT", `${base}/applications/${a.id}/grants`, { membershipId: member.id, grant: true })).status).toBe(200);

    const visible = await analyst.req("GET", `${base}/incidents`);
    expect(visible.status).toBe(200);
    expect(visible.json.incidents.map((i: { id: string }) => i.id)).toEqual([a.incident]);
    expect((await analyst.req("GET", `${base}/incidents/${b.incident}`)).status).toBe(404);
    expect((await analyst.req("POST", `${base}/incidents/${b.incident}/comments`, { body: "Fixture note" })).status).toBe(404);
    expect((await analyst.req("POST", `${base}/incidents/${a.incident}/comments`, { body: "Fixture note" })).status).toBe(201);
    expect((await analyst.req("GET", `${base}/reports/${b.report}/download`)).status).toBe(404);
    expect((await analyst.req("GET", `${base}/reports/${b.report}/pdf`)).status).toBe(404);
    expect((await analyst.req("GET", `${base}/reports/${a.report}/pdf`)).status).toBe(200);
    expect((await analyst.req("POST", `${base}/data-export/download`, { project_id: a.id })).status).toBe(403);

    expect((await owner.req("POST", `${base}/permanent-deletion`, { project_id: a.id, confirmation: a.name })).status).toBe(403);
    expect((await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(secret) })).status).toBe(200);
    const archive = await owner.req("POST", `${base}/data-export/download`, { project_id: a.id });
    expect(archive.status).toBe(200);
    expect(archive.headers["cache-control"]).toContain("no-store");
    expect(archive.json.records["incidents.incidents"].map((i: { id: string }) => i.id)).toEqual([a.incident]);
    expect(JSON.stringify(archive.json)).not.toContain(b.incident);
    const pdf = await t.app.inject({ method: "POST", url: `${base}/data-export/download`,
      headers: { origin: ORIGIN, cookie: owner.cookie, "x-forwarded-for": owner.ip },
      payload: { project_id: a.id, format: "pdf" } });
    expect(pdf.statusCode).toBe(200);
    expect(pdf.headers["content-type"]).toContain("application/pdf");
    expect(String(pdf.headers["cache-control"])).toContain("no-store");
    expect(String(pdf.headers["x-content-type-options"])).toBe("nosniff");
    expect(String(pdf.headers["content-disposition"])).toMatch(/^attachment; filename="Sentinel-AI_.*Security-Assessment_.*\.pdf"$/);
    expect(pdf.rawPayload.subarray(0, 5).toString()).toBe("%PDF-");
    if (process.env.TEST_PROJECT_PDF) await writeFile(process.env.TEST_PROJECT_PDF, pdf.rawPayload);

    const epPdf = await t.app.inject({ method: "GET", url: `${base}/reports/endpoint/pdf`,
      headers: { origin: ORIGIN, cookie: owner.cookie, "x-forwarded-for": owner.ip } });
    expect(epPdf.statusCode).toBe(200);
    expect(epPdf.headers["content-type"]).toContain("application/pdf");
    expect(String(epPdf.headers["content-disposition"])).toContain("Endpoints");
    expect(epPdf.rawPayload.subarray(0, 5).toString()).toBe("%PDF-");

    expect((await owner.req("POST", `${base}/permanent-deletion`, { project_id: a.id, confirmation: b.name })).status).toBe(400);
    expect((await owner.req("POST", `${base}/permanent-deletion`, { project_id: a.id, confirmation: a.name })).status).toBe(200);
    expect((await owner.req("GET", `${base}/incidents/${a.incident}`)).status).toBe(404);
    expect((await owner.req("GET", `${base}/reports/${a.report}/download`)).status).toBe(404);
    expect((await owner.req("GET", `${base}/incidents/${b.incident}`)).status).toBe(200);

    // Populate Sentinel 4.3 modules before full workspace deletion (regression for FK order + immutable audit ledger)
    const repo = await owner.req("POST", `${base}/repositories`, { application_id: b.id, name: "south-repo", provider: "github", repo_url: `https://github.com/example/${randomUUID().slice(0, 8)}`, ownership_attested: true });
    expect(repo.status).toBe(201);
    expect((await owner.req("POST", `${base}/repositories/${repo.json.id}/scan-lockfile`, { lockfile_name: "package-lock.json", content: JSON.stringify({ packages: { "node_modules/lodash": { version: "4.17.20" } } }) })).status).toBe(201);
    expect((await owner.req("POST", `${base}/remediation-prs`, { repository_id: repo.json.id, package_name: "lodash", from_version: "4.17.20", to_version: "4.17.21", authorization_attested: true })).status).toBe(201);
    const dev = await owner.req("POST", `${base}/endpoint/devices`, { hostname: `del-${randomUUID().slice(0, 6)}.local`, display_name: "Delete Host", os_family: "macos", ownership_attested: true });
    expect(dev.status).toBe(201);
    expect((await owner.req("POST", `${base}/doctor/run`, { device_id: dev.json.id })).status).toBe(201);
    const grp = await owner.req("POST", `${base}/fleet/groups`, { name: "Del Group" });
    expect(grp.status).toBe(201);
    expect((await owner.req("POST", `${base}/fleet/groups/${grp.json.id}/devices`, { device_id: dev.json.id })).status).toBe(201);
    const cAcct = await owner.req("POST", `${base}/cloud/accounts`, { provider: "aws", account_identifier: "999988887777", display_name: "Del AWS", ownership_attested: true, read_only_attested: true });
    expect(cAcct.status).toBe(201);
    expect((await owner.req("POST", `${base}/cloud/accounts/${cAcct.json.id}/assessments`, { s3_buckets: [], security_groups: [], iam: { root_mfa_enabled: true } })).status).toBe(201);
    expect((await owner.req("POST", `${base}/containers/scans`, { image_ref: "del:1", authorization_attested: true, config: { privileged: false, user: "1000" } })).status).toBe(201);
    expect((await owner.req("POST", `${base}/defensive/ingest`, { source: "yara", events: [{ host_label: "del-host", event_code: "Y1", title: "benign test", severity: "low" }] })).status).toBe(202);

    // Unauthorized analyst denied; wrong confirmation leaves workspace completely intact
    expect((await analyst.req("POST", `${base}/permanent-deletion`, { confirmation: "Data workspace" })).status).toBe(403);
    expect((await owner.req("POST", `${base}/permanent-deletion`, { confirmation: "WRONG NAME" })).status).toBe(400);
    expect((await owner.req("GET", `${base}/incidents/${b.incident}`)).status).toBe(200);

    // Full workspace deletion succeeds cleanly while keeping core.audit_records immutable & retained
    expect((await owner.req("POST", `${base}/permanent-deletion`, { confirmation: "Data workspace" })).status).toBe(200);
    expect((await owner.req("GET", base)).status).toBe(404);
    expect((await owner.req("GET", "/api/auth/get-session")).status).toBe(200);

    const auditPool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
    try {
      const retained = await auditPool.query<{ n: number }>("select count(*)::int as n from core.audit_records where organisation_id=$1", [org.json.id]);
      expect(retained.rows[0]!.n).toBeGreaterThan(0);
      await expect(auditPool.query("delete from core.audit_records where organisation_id=$1", [org.json.id])).rejects.toThrow(/append-only/);
    } finally {
      await auditPool.end();
    }
  });

  it("expires saved reports and processed telemetry and alerts on silent integrations", async () => {
    const owner = await signUpVerified(t.app, "maintenanceOwner");
    await enrolTotp(owner);
    const org = await owner.req("POST", "/api/v1/organisations", { name: "Maintenance workspace", slug: `maint-${randomUUID().slice(0, 8)}` });
    const orgId = org.json.id as string;
    const base = `/api/v1/organisations/${orgId}`;
    const project = await createProject(owner, base, "Maintenance project");
    expect((await owner.req("PUT", `${base}/retention`, { telemetry_days: 2, report_days: 7 })).status).toBe(200);
    const integration = await owner.req("POST", `${base}/integrations`, {
      application_id: project.id, environment_id: project.env, name: "Silent input", source_type: "typescript_sdk",
    });
    expect(integration.status).toBe(201);
    const setup = new pg.Pool({ connectionString: process.env.DATABASE_URL });
    try {
      await setup.query("update core.integrations set created_at=now()-interval '25 hours' where id=$1", [integration.json.id]);
      await setup.query("update operations.reports set expires_at=now()-interval '1 minute' where id=$1", [project.report]);
      const fixture = await setup.query<{ id: string; external_event_id: string }>(
        `insert into telemetry.security_events (organisation_id, application_id, environment_id, integration_id,
           external_event_id,schema_version,occurred_at,received_at,event_type,outcome)
         select $1,$2,$3,$4,'retention-' || age::text,'1.0',now()-make_interval(days=>age),
           now()-make_interval(days=>age),'authentication.success','success' from (values (3),(0)) fixture(age) returning id,external_event_id`,
        [orgId, project.id, project.env, integration.json.id],
      );
      const oldEvent = fixture.rows.find((event) => event.external_event_id === "retention-3")!;
      const newEvent = fixture.rows.find((event) => event.external_event_id === "retention-0")!;
      await setup.query("insert into telemetry.event_processing_state (organisation_id,event_id,state) values ($1,$2,'processed')",
        [orgId, oldEvent.id]);
      expect(await maintainWorkspace(t.pool, orgId)).toBe(true);
      expect((await setup.query("select id from operations.reports where id=$1", [project.report])).rowCount).toBe(0);
      expect((await setup.query("select id from telemetry.security_events where id=$1", [oldEvent.id])).rowCount).toBe(0);
      expect((await setup.query("select id from telemetry.security_events where id=$1", [newEvent.id])).rowCount).toBe(1);
      const health = await owner.req("GET", `${base}/integrations/${integration.json.id}/health`);
      expect(health.json.state).toBe("stale");
      expect(await maintainWorkspace(t.pool, orgId)).toBe(false);
    } finally {
      await setup.end();
    }
  });

  it("wakes for a delayed notification without a new request", async () => {
    const database = new pg.Pool({ connectionString: process.env.DATABASE_URL });
    const email = `deferred-${randomUUID()}@example.test`;
    const worker = startEmbeddedWorker(t.pool, t.mailer, { maxBackoffMs: 50 });
    try {
      await database.query(
        `insert into operations.email_deliveries
         (recipient_email, category, subject, template_payload, provider, status, available_at)
         values ($1,'security_notification','Deferred test','{"eventTitle":"Deferred test","summary":"Local verification"}','mailpit','queued',
         now() + interval '600 milliseconds')`, [email],
      );
      expect(await mailTo(email, "Deferred test")).toContain("Local verification");
    } finally {
      await worker.stop();
      await database.end();
    }
  });

  it("caps concurrent account creation while preserving open signup", async () => {
    const database = new pg.Pool({ connectionString: process.env.DATABASE_URL });
    try {
      const { rows } = await database.query<{ n: number }>('select count(*)::int as n from identity."user"');
      const before = rows[0]!.n;
      await t.pool.query("select identity.configure_hosted_signup_capacity($1)", [before + 2]);
      const responses = await Promise.all(Array.from({ length: 5 }, (_, index) => {
        const client = new Client(t.app, `capacity-${randomUUID()}@example.test`);
        return client.req("POST", "/api/auth/sign-up/email", { email: client.email, name: `Capacity ${index}`, password: GOOD_PW });
      }));
      expect(responses.filter((response) => response.status === 200)).toHaveLength(2);
      const final = await database.query<{ n: number }>('select count(*)::int as n from identity."user"');
      expect(final.rows[0]!.n).toBe(before + 2);
    } finally {
      await database.query("update identity.hosted_signup_capacity set account_limit=null");
      await database.end();
    }
  });
});
