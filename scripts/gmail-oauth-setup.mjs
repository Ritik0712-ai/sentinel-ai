#!/usr/bin/env node
/**
 * Local loopback OAuth 2.0 helper for obtaining a minimum-scope Gmail API refresh token.
 * Requests ONLY: https://www.googleapis.com/auth/gmail.send (no inbox read/modify/delete access).
 *
 * Usage:
 *   GMAIL_OAUTH_CLIENT_ID="..." GMAIL_OAUTH_CLIENT_SECRET="..." node scripts/gmail-oauth-setup.mjs
 */
import http from "node:http";
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, unlinkSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { writeSecretFile } from "./lib/neon-safety.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const GMAIL_SECRET_FILE = join(ROOT, ".secrets", "gmail-oauth.env");
const isGitIgnored = (p) => spawnSync("git", ["check-ignore", "-q", p], { cwd: ROOT }).status === 0;

function readEnvFile(path) {
  const out = {};
  if (!existsSync(path)) return out;
  for (const line of readFileSync(path, "utf8").split("\n")) {
    const m = line.match(/^([A-Z0-9_]+)=(.*)$/);
    if (m) out[m[1]] = m[2].trim().replace(/^["']|["']$/g, "");
  }
  return out;
}

const saved = readEnvFile(GMAIL_SECRET_FILE);
const CLIENT_ID = (process.env.GMAIL_OAUTH_CLIENT_ID ?? saved.GMAIL_OAUTH_CLIENT_ID ?? "").trim();
const CLIENT_SECRET = (process.env.GMAIL_OAUTH_CLIENT_SECRET ?? saved.GMAIL_OAUTH_CLIENT_SECRET ?? "").trim();
const SENDER_EMAIL = (process.env.GMAIL_SENDER_EMAIL ?? saved.GMAIL_SENDER_EMAIL ?? "sentinelai.notification@gmail.com").trim();
const PORT = Number(process.env.OAUTH_LOOPBACK_PORT ?? 53682);
const REDIRECT_URI = `http://127.0.0.1:${PORT}/oauth2callback`;
const REQUIRED_SCOPE = "https://www.googleapis.com/auth/gmail.send";

if (!CLIENT_ID || !CLIENT_SECRET) {
  console.error(
    "Missing GMAIL_OAUTH_CLIENT_ID or GMAIL_OAUTH_CLIENT_SECRET.\n" +
      "Create a Desktop App OAuth Client ID in Google Cloud Console (APIs & Services -> Credentials),\n" +
      "then run:\n  GMAIL_OAUTH_CLIENT_ID=... GMAIL_OAUTH_CLIENT_SECRET=... node scripts/gmail-oauth-setup.mjs",
  );
  process.exit(1);
}

const state = randomBytes(16).toString("hex");
const authUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
authUrl.searchParams.set("client_id", CLIENT_ID);
authUrl.searchParams.set("redirect_uri", REDIRECT_URI);
authUrl.searchParams.set("response_type", "code");
authUrl.searchParams.set("scope", REQUIRED_SCOPE);
authUrl.searchParams.set("access_type", "offline");
authUrl.searchParams.set("prompt", "consent");
authUrl.searchParams.set("login_hint", SENDER_EMAIL);
authUrl.searchParams.set("state", state);

console.log("\n=== Sentinel AI — Gmail REST API Minimum-Scope OAuth Setup ===");
console.log("Scope requested (send-only):", REQUIRED_SCOPE);
console.log("Target sender account      :", SENDER_EMAIL);
console.log("Waiting for loopback callback on " + REDIRECT_URI + " ...\n");
console.log("CONSENT_URL=" + authUrl.toString() + "\n");

if (process.platform === "darwin" && process.env.NO_AUTO_OPEN !== "1") {
  spawnSync("open", [authUrl.toString()], { stdio: "ignore" });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", `http://127.0.0.1:${PORT}`);
  if (url.pathname !== "/oauth2callback") {
    res.writeHead(404).end("Not found");
    return;
  }
  if (url.searchParams.get("state") !== state) {
    res.writeHead(400).end("State mismatch");
    return;
  }
  const code = url.searchParams.get("code");
  if (!code) {
    res.writeHead(400).end("Authorisation cancelled or missing code.");
    server.close();
    return;
  }

  try {
    const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        redirect_uri: REDIRECT_URI,
        grant_type: "authorization_code",
      }).toString(),
    });
    const data = await tokenRes.json();
    if (!tokenRes.ok || !data.refresh_token) {
      res.writeHead(500).end("Token exchange failed; check terminal output.");
      console.error("OAuth token exchange failed (status " + tokenRes.status + "). Ensure prompt=consent was completed.");
      server.close();
      process.exit(1);
    }

    if (!String(data.scope ?? "").includes("gmail.send")) {
      res.writeHead(400, { "content-type": "text/plain; charset=utf-8", connection: "close" });
      res.end("Missing required gmail.send scope; please re-run and tick 'Send email on your behalf'.");
      console.error("OAuth grant did not include https://www.googleapis.com/auth/gmail.send (received: " + (data.scope ?? "none") + ")");
      server.closeAllConnections?.();
      server.close(() => process.exit(1));
      return;
    }

    if (existsSync(GMAIL_SECRET_FILE)) unlinkSync(GMAIL_SECRET_FILE);
    writeSecretFile(
      GMAIL_SECRET_FILE,
      {
        MAIL_PROVIDER: "gmail_api",
        GMAIL_OAUTH_CLIENT_ID: CLIENT_ID,
        GMAIL_OAUTH_CLIENT_SECRET: CLIENT_SECRET,
        GMAIL_OAUTH_REFRESH_TOKEN: data.refresh_token,
        GMAIL_SENDER_EMAIL: SENDER_EMAIL,
        MAIL_FROM: `Sentinel AI <${SENDER_EMAIL}>`,
      },
      isGitIgnored,
    );
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8", connection: "close" });
    res.end("Gmail API OAuth authorisation complete! Return to Antigravity; you may close this browser tab.");
    console.log("SUCCESS! Granted scope:", data.scope);
    console.log(`Saved Gmail OAuth credentials (mode 0600, git-ignored; not printed to terminal logs): ${GMAIL_SECRET_FILE}\n`);
    server.closeAllConnections?.();
    server.close(() => process.exit(0));
  } catch (e) {
    res.writeHead(500).end("Unexpected error.");
    console.error("Token exchange network error:", e instanceof Error ? e.message : "unknown");
    server.close();
    process.exit(1);
  }
});

server.listen(PORT, "127.0.0.1");
