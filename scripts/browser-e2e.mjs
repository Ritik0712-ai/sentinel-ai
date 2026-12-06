import { createHmac, randomBytes } from "node:crypto";
import { chromium } from "playwright-core";

const BASE = "http://localhost:3000";
const MAILPIT = "http://localhost:8025";
const PW = "correct horse battery staple 42";

function b32decode(s) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = "";
  for (const ch of s.replace(/=+$/, "").toUpperCase()) bits += A.indexOf(ch).toString(2).padStart(5, "0");
  const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
function totp(secret) {
  const ctr = Buffer.alloc(8); ctr.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = createHmac("sha1", b32decode(secret)).update(ctr).digest();
  const o = h[h.length - 1] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000)).padStart(6, "0");
}
async function mailTo(email, subjectPart) {
  for (let i = 0; i < 40; i++) {
    const r = await fetch(`${MAILPIT}/api/v1/search?query=${encodeURIComponent(`to:${email} subject:"${subjectPart}"`)}`);
    const j = await r.json();
    if (j.messages?.[0]) {
      const m = await (await fetch(`${MAILPIT}/api/v1/message/${j.messages[0].ID}`)).json();
      return m.Text;
    }
    await new Promise((x) => setTimeout(x, 150));
  }
  throw new Error(`No mail to ${email}`);
}

const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const pageErrors = [];
page.on("pageerror", (e) => pageErrors.push(e.message));

try {
  // 1. Home
  await page.goto(BASE);
  await page.getByRole("heading", { name: "Sentinel AI" }).waitFor();

  // 2. Signup
  const email = `e2e-${randomBytes(4).toString("hex")}@example.test`;
  await page.getByRole("link", { name: "Create account" }).click();
  await page.fill("#name", "Browser E2E");
  await page.fill("#email", email);
  await page.fill("#password", PW);
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByText(/verification link has been sent/i).waitFor();

  // 3. Verify via Mailpit link
  const text = await mailTo(email, "Verify");
  const verifyUrl = text.match(/https?:\/\/\S+/)[0];
  await page.goto(verifyUrl);

  // 4. Sign in
  await page.goto(`${BASE}/signin`);
  await page.fill("#email", email);
  await page.fill("#password", PW);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL("**/app");

  // 5. Create workspace -> MFA banner visible
  const slug = `e2e-${randomBytes(3).toString("hex")}`;
  await page.fill("#name", "E2E Workspace");
  await page.fill("#slug", slug);
  await page.getByRole("button", { name: "Create" }).click();
  await page.waitForURL("**/app/*");
  await page.getByText(/requires two-factor authentication/i).waitFor();

  // 6. Enrol TOTP & check active sessions
  await page.getByRole("link", { name: "Enrol TOTP" }).click();
  await page.waitForURL("**/account/security");
  await page.fill("#password", PW);
  await page.getByRole("button", { name: "Start enrolment" }).click();
  const secret = (await page.locator("code").first().textContent()).trim();
  await page.fill("#code", totp(secret));
  await page.getByRole("button", { name: "Verify and enable" }).click();
  await page.getByText(/Two-factor authentication is enabled/i).waitFor();
  await page.getByText("(current)").waitFor();

  // 7. Return to workspace -> create application & env, verify audit log
  await page.getByRole("link", { name: /Workspaces/i }).click();
  await page.waitForURL("**/app");
  await page.getByRole("link", { name: "E2E Workspace" }).click();
  await page.waitForURL("**/app/*");
  await page.fill("#appname", "Browser App");
  await page.getByRole("button", { name: "Add app" }).click();
  await page.getByRole("cell", { name: "Browser App" }).waitFor();
  await page.getByRole("cell", { name: "application.create" }).first().waitFor();

  // 8. Sign out
  await page.getByRole("link", { name: /Workspaces/i }).click();
  await page.waitForURL("**/app");
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.waitForURL("**/signin");

  if (pageErrors.length) throw new Error("Page errors: " + pageErrors.join("; "));
  console.log("BROWSER_E2E_PASS: all 8 real-browser steps verified with 0 page errors");
} finally {
  await browser.close();
}
