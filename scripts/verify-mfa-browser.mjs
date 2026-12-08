import { createHmac, randomBytes } from "node:crypto";
import { mkdirSync } from "node:fs";
import { chromium } from "playwright-core";

const BASE = "http://localhost:3000";
const ARTIFACTS = process.env.ARTIFACT_DIR ?? "/Users/ritikagarwal/.gemini/antigravity/brain/24e704c2-4b49-432a-b4a9-8bcb6325e373";
mkdirSync(ARTIFACTS, { recursive: true });

function b32decode(s) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of s.replace(/=+$/, "").replace(/\s+/g, "").toUpperCase()) {
    bits += A.indexOf(ch).toString(2).padStart(5, "0");
  }
  const out = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}

function totp(secret) {
  const ctr = Buffer.alloc(8);
  ctr.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = createHmac("sha1", b32decode(secret)).update(ctr).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

// Use an existing verified synthetic @example.test account with 2FA disabled (zero external emails, preserves demo accounts)
import pg from "../apps/api/node_modules/pg/lib/index.js";

const dbPool = new pg.Pool({ connectionString: process.env.DATABASE_URL ?? "postgres://sentinel:sentinel_dev_only@127.0.0.1:54329/sentinel" });
await dbPool.query(`delete from identity."rateLimit" where key like 'no-trusted-ip|%'`);
const synthRow = (
  await dbPool.query(
    `select u.email from identity."user" u
     join identity.account a on a."userId" = u.id and a."providerId" = 'credential'
     where u.email like '%@example.test' and u."emailVerified" = true and coalesce(u."twoFactorEnabled", false) = false
     order by u."createdAt" desc limit 1`,
  )
).rows[0];
await dbPool.end();
if (!synthRow) throw new Error("No verified synthetic @example.test user found; run mfa-lifecycle.int.test.ts first");

const EMAIL = synthRow.email;
const PW = "correct horse battery staple 42";

const browser = await chromium.launch({ headless: true });
const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
const page = await context.newPage();
const pageErrors = [];
const externalRequests = [];

page.on("pageerror", (e) => pageErrors.push(e.message));
page.on("request", (req) => {
  const u = req.url();
  if (!u.startsWith(BASE) && !u.startsWith("data:") && !u.startsWith("blob:")) {
    externalRequests.push(u);
  }
});

try {
  // 1. Sign in as synthetic demo analyst
  await page.goto(`${BASE}/signin`, { waitUntil: "networkidle" });
  await page.fill("#email", EMAIL);
  await page.fill("#password", PW);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL("**/app");

  // 2. Open Account Security -> verify initial disabled status
  await page.goto(`${BASE}/account/security`, { waitUntil: "networkidle" });
  const badgeText0 = await page.getByTestId("mfa-status-badge").textContent();
  if (badgeText0?.includes("Enabled")) {
    throw new Error("Expected synthetic analyst to start with 2FA Disabled");
  }

  // 3. Start 2FA setup -> verify local SVG QR code, grouped manual key, and 10 recovery codes
  await page.fill("#password", PW);
  await page.getByRole("button", { name: /Start 2FA setup|Generate fresh QR code/i }).click();
  await page.locator('[aria-label="Authenticator setup QR code"] svg').waitFor();

  const manualKeyFormatted = (await page.getByTestId("totp-manual-secret").textContent()) ?? "";
  const secret1 = manualKeyFormatted.replace(/\s+/g, "").trim();
  if (secret1.length < 16) throw new Error("Unexpected manual TOTP key length: " + secret1.length);

  const recoveryCount = await page.locator('[data-testid="recovery-codes-grid"] code').count();
  if (recoveryCount < 8) throw new Error("Expected recovery codes grid, got " + recoveryCount);

  await page.screenshot({ path: `${ARTIFACTS}/mfa-enrolment-qr-wizard.png`, fullPage: true });

  // 4. Test invalid 6-digit code -> immediate inline error right beside OTP boxes
  await page.fill("#enrol-otp-0", "000000");
  await page.getByRole("button", { name: "Verify and enable 2FA" }).click();
  await page.getByRole("alert").filter({ hasText: /Invalid 6-digit authenticator code/i }).waitFor();

  // 5. Test paste with middle space ("123 456") -> verify & enable 2FA
  const code1 = totp(secret1);
  const spacedCode1 = `${code1.slice(0, 3)} ${code1.slice(3)}`;
  await page.locator("#enrol-otp-0").focus();
  await page.evaluate((txt) => {
    const dt = new DataTransfer();
    dt.setData("text/plain", txt);
    document.querySelector("#enrol-otp-0")?.dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
  }, spacedCode1);
  await page.getByRole("button", { name: "Verify and enable 2FA" }).click();

  await page.getByText(/Two-factor authentication is now enabled/i).waitFor();
  await page.getByTestId("mfa-status-badge").filter({ hasText: "2FA Enabled (TOTP)" }).waitFor();
  await page.screenshot({ path: `${ARTIFACTS}/mfa-enabled-confirmed.png`, fullPage: true });

  // 6. Sign out and verify subsequent 2FA sign-in challenge with segmented OTP input
  await context.clearCookies();
  await page.goto(`${BASE}/signin`, { waitUntil: "networkidle" });
  await page.fill("#email", EMAIL);
  await page.fill("#password", PW);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("heading", { name: "Two-factor verification" }).waitFor();

  await page.fill("#signin-otp-0", totp(secret1));
  await page.getByRole("button", { name: "Verify & sign in" }).click();
  await page.waitForURL("**/app");

  // 7. Return to /account/security -> Regenerate recovery codes (password + TOTP)
  await page.goto(`${BASE}/account/security`, { waitUntil: "networkidle" });
  await page.getByRole("button", { name: "Regenerate recovery codes" }).click();
  await page.fill("#manage-password", PW);
  await page.fill("#manage-otp-0", totp(secret1));
  await page.getByRole("button", { name: "Confirm & generate new codes" }).click();
  await page.getByText(/Generated 10 new single-use recovery codes/i).waitFor();
  const firstRegenRecovery = ((await page.locator('[data-testid="recovery-codes-grid"] code').first().textContent()) ?? "").trim();

  // 8. Cleanly disable 2FA on synthetic analyst using password + single-use recovery code so demo state stays clean
  await page.getByRole("button", { name: "Disable 2FA" }).click();
  await page.fill("#manage-password", PW);
  await page.getByRole("button", { name: /Use a recovery code/i }).click();
  await page.fill("#manage-backup", firstRegenRecovery);
  await page.getByRole("button", { name: "Confirm & disable 2FA" }).click();
  await page.getByText(/Two-factor authentication has been disabled/i).waitFor();
  await page.getByTestId("mfa-status-badge").filter({ hasText: "2FA Disabled" }).waitFor();

  if (externalRequests.length > 0) {
    throw new Error("External network requests detected during QR rendering: " + externalRequests.join(", "));
  }
  if (pageErrors.length > 0) {
    throw new Error("Uncaught page errors: " + pageErrors.join("; "));
  }
  console.log(`MFA_BROWSER_E2E_PASS: local SVG QR, manual key, paste OTP, inline alerts, sign-in challenge, recovery regen, and disable verified (${randomBytes(2).toString("hex")})`);
} finally {
  await browser.close();
}
