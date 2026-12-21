import { randomBytes, randomUUID } from "node:crypto";
import { describe, it, expect } from "vitest";
import { loadEnv, runtimeDatabaseUrl } from "@sentinel/config";
import { createPool } from "@sentinel/database";
import { RESTRICTED_HISTORICAL_CONTENT } from "@sentinel/ai";
import { buildApp } from "../app.js";
import { authPool, createAuth } from "../auth/auth.js";
import { smtpMailer } from "../auth/mailer.js";
import { startEmbeddedWorker } from "../embedded-worker.js";
import {
  makeApp,
  signUpVerified,
  enrolTotp,
  totp,
  Client,
  ORIGIN,
  GOOD_PW,
  mailTo,
  linkIn,
} from "../test-helpers.js";

describe("Cloud Hosted Security Gate (Historical Copilot revocation, embedding isolation, invite-only beta, embedded worker)", () => {
  it("withholds historical Copilot narrative and blocks prompt re-entry after application grant revocation", async () => {
    const t = makeApp();
    try {
      const owner = await signUpVerified(t.app, "GateOwner");
      const ownerMfa = await enrolTotp(owner);
      const analyst = await signUpVerified(t.app, "GateAnalyst");

      const slug = `gate-sec-${randomBytes(3).toString("hex")}`;
      const org = (await owner.req("POST", "/api/v1/organisations", { name: "Cloud Gate Org", slug })).json;

      // Invite analyst
      await owner.req("POST", `/api/v1/organisations/${org.id}/invitations`, { email: analyst.email, role: "analyst" });
      const invToken = linkIn(await mailTo(analyst.email, "invited")).split("/").pop()!;
      await analyst.req("POST", "/api/v1/invitations/accept", { token: invToken });

      const members = (await owner.req("GET", `/api/v1/organisations/${org.id}/members`)).json.members as Array<{ id: string; email: string }>;
      const analystMember = members.find((m) => m.email === analyst.email.toLowerCase())!;

      // Create App A and App B, grant analyst access to BOTH
      const appA = (await owner.req("POST", `/api/v1/organisations/${org.id}/applications`, { name: "AlphaPortal", criticality: "medium" })).json;
      const appB = (await owner.req("POST", `/api/v1/organisations/${org.id}/applications`, { name: "SecretVaultApp", criticality: "critical" })).json;

      await owner.req("PUT", `/api/v1/organisations/${org.id}/applications/${appA.id}/grants`, { membershipId: analystMember.id, grant: true });
      await owner.req("PUT", `/api/v1/organisations/${org.id}/applications/${appB.id}/grants`, { membershipId: analystMember.id, grant: true });

      // Analyst starts an org-scoped Copilot conversation while authorised for both App A and App B
      const th = await analyst.req("POST", `/api/v1/organisations/${org.id}/copilot/threads`, {
        title: "Org review",
        scope_kind: "organisation",
      });
      expect(th.status).toBe(201);

      const m1 = await analyst.req("POST", `/api/v1/organisations/${org.id}/copilot/threads/${th.json.id}/messages`, {
        question: "Summarise applications in scope.",
        stream: false,
      });
      expect(m1.status, JSON.stringify(m1.json)).toBe(201);
      expect(m1.json.assistant_message.content).toContain("[APP-1]");

      // Now Owner REVOKES analyst's grant to App B (SecretVaultApp)
      const rev = await owner.req("PUT", `/api/v1/organisations/${org.id}/applications/${appB.id}/grants`, {
        membershipId: analystMember.id,
        grant: false,
      });
      expect(rev.status).toBe(200);

      // Reopening the org-scoped thread must withhold the entire historical assistant message (NOT merely filter citation links!)
      const reopened = await analyst.req("GET", `/api/v1/organisations/${org.id}/copilot/threads/${th.json.id}`);
      expect(reopened.status).toBe(200);
      const assistantTurn = reopened.json.messages.find((x: { role: string }) => x.role === "assistant");
      expect(assistantTurn.restricted).toBe(true);
      expect(assistantTurn.content).toBe(RESTRICTED_HISTORICAL_CONTENT);
      expect(assistantTurn.citations).toEqual([]);

      // Subsequent multi-turn message succeeds using ONLY App A and does not re-inject revoked turn
      const m2 = await analyst.req("POST", `/api/v1/organisations/${org.id}/copilot/threads/${th.json.id}/messages`, {
        question: "What applications do I currently have?",
        stream: false,
      });
      expect(m2.status).toBe(201);
      expect(JSON.stringify(m2.json.assistant_message.citations)).not.toContain(appB.id);

      // Test Knowledge RAG embedding provenance & /knowledge/reindex
      const doc = await owner.req("POST", `/api/v1/organisations/${org.id}/knowledge/documents`, {
        title: "Voxora Incident Runbook",
        source_type: "runbook",
        content: "When repeated authentication failures occur on Voxora API endpoints, inspect IP baselines and session tokens.",
      });
      expect(doc.status).toBe(201);
      await owner.req("POST", `/api/v1/organisations/${org.id}/knowledge/documents/${doc.json.id}/approve`);

      // Simulate provider migration by marking chunks with legacy ollama provider, then running /knowledge/reindex
      const adminDb = createPool(process.env.DATABASE_URL!);
      try {
        await adminDb.query(
          "update intelligence.knowledge_chunks set embedding_provider='ollama', embedding_model='all-minilm' where document_id=$1",
          [doc.json.id],
        );
      } finally {
        await adminDb.end();
      }
      const reidx = await owner.req("POST", `/api/v1/organisations/${org.id}/knowledge/reindex`, {});
      expect(reidx.status).toBe(200);
      expect(reidx.json.reindexed).toBeGreaterThanOrEqual(1);
      expect(reidx.json.provider).toBe("test-deterministic");
      void ownerMfa;
    } finally {
      await t.close();
    }
  });

  it("enforces invite-only beta signup, disables hosted response execution, and drains events via adaptive embedded worker", async () => {
    const env = loadEnv({
      APP_ENV: "development",
      PUBLIC_BASE_URL: ORIGIN,
      DATABASE_URL: process.env.DATABASE_URL,
      APP_DATABASE_URL: process.env.APP_DATABASE_URL ?? process.env.DATABASE_URL,
      AUTH_SECRET: "k".repeat(32),
      REGISTRATION_MODE: "invite_only",
      REGISTRATION_ALLOWED_EMAILS: "",
      RESPONSE_EXECUTION_ENABLED: "false",
      EMBEDDED_WORKER_ENABLED: "true",
      MAIL_PROVIDER: "mailpit",
      SMTP_HOST: "127.0.0.1",
      SMTP_PORT: process.env.MAILPIT_SMTP_PORT ?? "1025",
      SMTP_SECURE: "false",
    });

    // Seed allowlist for the initial owner only
    const ownerSeedEmail = `beta-owner-${randomBytes(4).toString("hex")}@example.test`;
    const envWithOwner = loadEnv({
      APP_ENV: "development",
      PUBLIC_BASE_URL: ORIGIN,
      DATABASE_URL: env.DATABASE_URL,
      APP_DATABASE_URL: env.APP_DATABASE_URL,
      AUTH_SECRET: "k".repeat(32),
      REGISTRATION_MODE: "invite_only",
      REGISTRATION_ALLOWED_EMAILS: ownerSeedEmail,
      RESPONSE_EXECUTION_ENABLED: "false",
      EMBEDDED_WORKER_ENABLED: "true",
      MAIL_PROVIDER: "mailpit",
      SMTP_HOST: "127.0.0.1",
      SMTP_PORT: process.env.MAILPIT_SMTP_PORT ?? "1025",
      SMTP_SECURE: "false",
    });

    const url = runtimeDatabaseUrl(envWithOwner);
    const pool = createPool(url, { max: 4 });
    const aPool = authPool(url, 3);
    const mailer = smtpMailer(envWithOwner, { pool });
    const auth = createAuth(envWithOwner, aPool, mailer);
    const worker = startEmbeddedWorker(pool, mailer, { concurrency: 1, maxBackoffMs: 5000 });
    const app = buildApp({
      dbPing: async () => true,
      identity: {
        pool,
        auth,
        mailer,
        baseUrl: ORIGIN,
        env: envWithOwner,
        onWorkQueued: () => worker.nudge(),
        getWorkerStatus: () => worker.status(),
      },
    });

    try {
      // 1. Uninvited stranger is rejected at sign-up (403)
      const strangerEmail = `stranger-${randomBytes(4).toString("hex")}@example.test`;
      const stranger = new Client(app, strangerEmail);
      const blockedSu = await stranger.req("POST", "/api/auth/sign-up/email", {
        name: "Uninvited",
        email: strangerEmail,
        password: GOOD_PW,
      });
      expect(blockedSu.status).toBe(403);

      // 2. Pre-approved owner signs up, verifies, enrols MFA, creates org, and invites colleague
      const owner = new Client(app, ownerSeedEmail);
      expect((await owner.req("POST", "/api/auth/sign-up/email", { name: "BetaOwner", email: ownerSeedEmail, password: GOOD_PW })).status).toBe(200);
      const vUrl = new URL(linkIn(await mailTo(ownerSeedEmail, "Verify")));
      await owner.req("GET", vUrl.pathname + vUrl.search);
      expect((await owner.req("POST", "/api/auth/sign-in/email", { email: ownerSeedEmail, password: GOOD_PW })).status).toBe(200);
      const ownerMfa = await enrolTotp(owner);

      const org = (await owner.req("POST", "/api/v1/organisations", { name: "Beta Org", slug: `beta-${randomBytes(3).toString("hex")}` })).json;
      await owner.req("POST", `/api/v1/organisations/${org.id}/invitations`, { email: strangerEmail, role: "analyst" });
      const invTok = linkIn(await mailTo(strangerEmail, "invited")).split("/").pop()!;

      // 3. Now that strangerEmail holds a pending invitation, sign-up succeeds under invite_only!
      expect((await stranger.req("POST", "/api/auth/sign-up/email", { name: "InvitedAnalyst", email: strangerEmail, password: GOOD_PW })).status).toBe(200);
      const svUrl = new URL(linkIn(await mailTo(strangerEmail, "Verify")));
      await stranger.req("GET", svUrl.pathname + svUrl.search);
      await stranger.req("POST", "/api/auth/sign-in/email", { email: strangerEmail, password: GOOD_PW });
      await stranger.req("POST", "/api/v1/invitations/accept", { token: invTok });

      // 4. Ingest an event -> adaptive embedded worker wakes automatically and processes receipt + incident!
      const voxApp = (await owner.req("POST", `/api/v1/organisations/${org.id}/applications`, { name: "Voxora", criticality: "high" })).json;
      const membersForGrant = (await owner.req("GET", `/api/v1/organisations/${org.id}/members`)).json.members as Array<{ id: string; email: string }>;
      const memberForGrant = membersForGrant.find((m) => m.email === stranger.email)!;
      expect((await owner.req("PUT", `/api/v1/organisations/${org.id}/applications/${voxApp.id}/grants`, { membershipId: memberForGrant.id, grant: true })).status).toBe(200);
      const voxEnv = (await owner.req("POST", `/api/v1/organisations/${org.id}/applications/${voxApp.id}/environments`, { name: "dev", type: "development" })).json;
      const voxInt = (await owner.req("POST", `/api/v1/organisations/${org.id}/integrations`, {
        application_id: voxApp.id,
        environment_id: voxEnv.id,
        name: "voxora-sdk",
        source_type: "express",
      })).json;

      await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(ownerMfa.secret) });
      const cred = (await owner.req("POST", `/api/v1/organisations/${org.id}/integrations/${voxInt.id}/credentials`, {})).json;

      const ing = await owner.req(
        "POST",
        "/api/v1/ingest/events",
        {
          events: [
            {
              schema_version: "1.0",
              event_id: randomUUID(),
              occurred_at: new Date().toISOString(),
              type: "resource.bulk_export",
              outcome: "success",
              actor: { id: "synthetic-actor", type: "user" },
              resource: { type: "dataset", id: "synthetic-batch" },
              attributes: { rows: 100 },
            },
          ],
        },
        { authorization: `Bearer ${cred.token}` },
      );
      expect(ing.status).toBe(202);
      const rcptId = ing.json.receipts[0].id as string;

      let processed = false;
      for (let i = 0; i < 20; i++) {
        const rc = await owner.req("GET", `/api/v1/ingest/receipts/${rcptId}`, undefined, { authorization: `Bearer ${cred.token}` });
        if (rc.json?.status === "processed") {
          processed = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 100));
      }
      expect(processed).toBe(true);

      // 5. Response proposal succeeds, but execution approval fails closed (409 response_execution_disabled_hosted)
      await owner.req("POST", `/api/v1/organisations/${org.id}/policies`, { name: "Beta Policy", allowed_actions: ["session.revoke"] });
      const incs = (await owner.req("GET", `/api/v1/organisations/${org.id}/incidents`)).json.incidents;
      expect(incs.length).toBeGreaterThanOrEqual(1);

      const prop = await stranger.req("POST", `/api/v1/organisations/${org.id}/responses`, {
        incident_id: incs[0].id,
        action: "session.revoke",
        target_type: "demo_session",
        target_id: "sess-beta-1",
      });
      expect(prop.status).toBe(201);

      await owner.req("POST", "/api/v1/account/step-up", { method: "totp", code: totp(ownerMfa.secret) });
      const appAttempt = await owner.req("POST", `/api/v1/organisations/${org.id}/responses/${prop.json.id}/approve`, {
        digest: prop.json.digest,
        version: prop.json.version,
      });
      expect(appAttempt.status).toBe(409);
      expect(appAttempt.json?.error?.code).toBe("response_execution_disabled_hosted");
    } finally {
      await worker.stop();
      await app.close();
      await pool.end();
      await aPool.end();
    }
  });
});
