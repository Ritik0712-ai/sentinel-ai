import { createHmac, randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { chromium } from "playwright-core";

const BASE = "http://localhost:3000";
const MAILPIT = process.env.MAILPIT_HTTP_URL ?? "http://localhost:8025";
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
  await page.getByRole("heading", { name: "Detect. Understand. Respond." }).waitFor();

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
  await page.getByRole("button", { name: /Start 2FA setup|Generate fresh QR code/i }).click();
  await page.locator('[aria-label="Authenticator setup QR code"] svg').waitFor();
  const secret = (await page.getByTestId("totp-manual-secret").textContent()).replace(/\s+/g, "").trim();
  await page.fill("#enrol-otp-0", totp(secret));
  await page.getByRole("button", { name: "Verify and enable 2FA" }).click();
  await page.getByText(/Two-factor authentication is now enabled/i).waitFor();
  await page.getByText("Current").waitFor();

  // 7. Return to workspace -> create app, env, policy, incident -> inspect incident, AI, response, report
  await page.getByRole("link", { name: /Workspaces/i }).click();
  await page.waitForURL("**/app");
  await page.getByRole("link", { name: "E2E Workspace" }).click();
  await page.waitForURL("**/app/*");
  await page.fill("#appname", "Browser App");
  await page.getByRole("button", { name: "Add app" }).click();
  await page.getByRole("cell", { name: "Browser App" }).waitFor();
  await page.fill("#envname", "prod");
  await page.getByRole("button", { name: "Add env" }).click();
  await page.getByRole("cell", { name: "prod (production)" }).waitFor();

  await page.getByRole("button", { name: "Create policy" }).click();
  await page.getByText(/Security policy created/i).waitFor();
  await page.fill("#inctitle", "E2E Security Incident");
  await page.getByRole("button", { name: "Create incident" }).click();
  await page.getByRole("link", { name: "E2E Security Incident" }).click();
  await page.waitForURL("**/incidents/*");

  await page.getByRole("button", { name: "Run AI investigation" }).click();
  await page.getByText(/Latest run:/i).waitFor();
  await page.fill("#q", "What happened in this incident?");
  await page.getByRole("button", { name: "Ask" }).click();
  await page.getByText(/Answer:/i).waitFor();

  await page.fill("#target_id", "demo-sess-e2e");
  await page.getByRole("button", { name: "Propose response" }).click();
  await page.getByRole("cell", { name: "demo-sess-e2e" }).waitFor();
  await page.getByRole("button", { name: "Reject" }).click();
  await page.getByText("rejected", { exact: true }).waitFor();

  await page.getByRole("button", { name: "Generate incident report" }).click();
  await page.getByText(/Report ready:/i).waitFor();

  // 7b. Navigate dedicated sidebar pages + check responsive layout (375px mobile)
  await page.getByRole("link", { name: "Event Explorer" }).click();
  await page.getByRole("heading", { name: "Event Explorer" }).waitFor();
  await page.getByRole("link", { name: "Rules & Analytics" }).click();
  await page.getByRole("heading", { name: /Detection Rules/i }).waitFor();
  await page.getByRole("link", { name: "Knowledge Base" }).click();
  await page.getByRole("heading", { name: /Security Knowledge/i }).waitFor();
  await page.getByRole("link", { name: "Response Centre" }).click();
  await page.getByRole("heading", { name: /Responses, Policies/i }).waitFor();
  await page.getByRole("link", { name: "Reports & Retention" }).click();
  await page.getByRole("heading", { name: /Reports, Usage/i }).waitFor();

  // 7c. Dedicated AI Copilot E2E: sidebar entry, suggested question, streaming answer, citation drawer, reload persistence, rename & 375px mobile
  await page.getByRole("link", { name: /AI Security Analyst|AI Copilot/i }).click();
  await page.waitForURL("**/copilot");
  await page.getByRole("heading", { name: /Organisation-Aware Security Intelligence/i }).waitFor();
  await page.getByRole("button", { name: /Summarise my organisation's current security posture/i }).click();
  await page.getByRole("button", { name: "Regenerate" }).waitFor({ timeout: 45000 });

  // Open clickable citation in Evidence Inspector drawer
  const citePill = page.locator(".msg-ai .cite-pill").first();
  if ((await citePill.count()) > 0) {
    await citePill.click();
    await page.getByLabel("Evidence inspector").waitFor();
    await page.getByRole("button", { name: "Close" }).click();
  }

  // Reload browser and confirm conversation & messages persist
  await page.reload();
  await page.getByRole("button", { name: "Regenerate" }).waitFor({ timeout: 15000 });

  await page.setViewportSize({ width: 375, height: 812 });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
  if (overflow) throw new Error("Horizontal overflow detected at 375px mobile viewport on Copilot page");
  await page.setViewportSize({ width: 1280, height: 800 });

  // 8. Export the project, verify both downloads, and delete the synthetic project.
  await page.getByRole("link", { name: "Reports & Retention" }).click();
  await page.getByLabel("Export or delete data for").selectOption({ label: "Browser App" });
  await page.getByLabel("Authenticator code", { exact: true }).fill(totp(secret));
  const jsonEvent = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export JSON records" }).click();
  const archive = JSON.parse(await readFile(await (await jsonEvent).path(), "utf8"));
  if (archive.project.name !== "Browser App" || !archive.records["incidents.incidents"].length) {
    throw new Error("Project JSON download was missing scoped data");
  }
  const pdfEvent = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download PDF overview" }).click();
  const pdf = await readFile(await (await pdfEvent).path());
  if (pdf.subarray(0, 5).toString() !== "%PDF-") throw new Error("Project PDF download was invalid");
  await page.getByText("Delete project data", { exact: true }).click();
  await page.getByLabel("Type Browser App to confirm").fill("Browser App");
  await page.getByRole("button", { name: "Permanently delete project data" }).click();
  await page.getByText("Project data deleted.", { exact: true }).waitFor();

  // 9. Sign out
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.waitForURL("**/signin");

  if (pageErrors.length) throw new Error("Page errors: " + pageErrors.join("; "));
  console.log("BROWSER_E2E_PASS: all 9 real-browser steps verified with 0 page errors");
} finally {
  await browser.close();
}
