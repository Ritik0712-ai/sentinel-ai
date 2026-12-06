import { chromium } from "playwright-core";
import { mkdirSync } from "node:fs";

const BASE = "http://localhost:3000";
const ARTIFACTS = process.env.ARTIFACT_DIR ?? "/Users/ritikagarwal/.gemini/antigravity/brain/24e704c2-4b49-432a-b4a9-8bcb6325e373";
mkdirSync(ARTIFACTS, { recursive: true });

const browser = await chromium.launch({ headless: true });
const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
const errors = [];
page.on("pageerror", (e) => errors.push(e.message));

try {
  await page.goto(BASE, { waitUntil: "networkidle" });
  await page.getByRole("heading", { name: "Detect. Understand. Respond." }).waitFor();

  // Force dark theme first for hero & section screenshots
  await page.evaluate(() => {
    document.documentElement.setAttribute("data-theme", "dark");
  });
  await page.waitForTimeout(250);
  const navCheck = await page.evaluate(() => {
    const nav = document.querySelector(".lp-nav-inner");
    const mob = document.querySelector(".lp-mobile-toggle");
    return {
      navHeight: nav ? nav.getBoundingClientRect().height : 0,
      mobileVisible: mob ? getComputedStyle(mob).display !== "none" : false,
    };
  });
  if (navCheck.mobileVisible) throw new Error("Mobile toggle unexpectedly visible on 1440px desktop");
  if (navCheck.navHeight > 74) throw new Error(`Navbar wrapped onto multiple lines on desktop (height=${navCheck.navHeight})`);
  await page.screenshot({ path: `${ARTIFACTS}/landing-desktop-hero-dark.png` });

  // Test Product dropdown
  await page.getByRole("button", { name: /Product/i }).click();
  await page.getByRole("menu").waitFor();
  await page.keyboard.press("Escape");

  // Test 11-stage interactive workflow
  const stage7 = page.getByRole("tab", { name: /AI Investigation/i });
  await stage7.scrollIntoViewIfNeeded();
  await stage7.click();
  await page.getByText("Bounded Agentic AI + Hybrid RAG").waitFor();
  await page.screenshot({ path: `${ARTIFACTS}/landing-desktop-workflow-dark.png` });

  // Test Dedicated AI Copilot showcase
  const copHeading = page.getByRole("heading", { name: /Meet Sentinel AI Copilot/i });
  await copHeading.scrollIntoViewIfNeeded();
  await page.getByRole("button", { name: /Could this incident be a false positive\?/i }).click();
  await page.getByText(/remote analyst who forgot their passphrase/i).waitFor();
  await page.screenshot({ path: `${ARTIFACTS}/landing-desktop-copilot-dark.png` });

  // Test 10-tab Product Walkthrough & SDK tabs & FAQ accordion
  const walkTab = page.getByRole("tab", { name: "Responses & Policies" });
  await walkTab.scrollIntoViewIfNeeded();
  await walkTab.click();
  await page.getByText("Default Response Policy").waitFor();

  const sdkTab = page.getByRole("button", { name: "3. Express & Next.js Adapters" });
  await sdkTab.scrollIntoViewIfNeeded();
  await sdkTab.click();
  await page.getByText(/expressSecurityMiddleware/).waitFor();

  const faqBtn = page.getByRole("button", { name: "Can Sentinel AI automatically block users or execute destructive actions?" });
  await faqBtn.scrollIntoViewIfNeeded();
  await faqBtn.click();
  await page.getByText(/never executed autonomously by AI/i).waitFor();

  // Verify light theme rendering at desktop
  await page.evaluate(() => {
    window.scrollTo({ top: 0, behavior: "instant" });
    document.documentElement.setAttribute("data-theme", "light");
  });
  await page.waitForTimeout(250);
  await page.screenshot({ path: `${ARTIFACTS}/landing-desktop-hero-light.png` });

  // Switch back to dark and test responsive viewports (1280px, 768px, 375px)
  await page.evaluate(() => document.documentElement.setAttribute("data-theme", "dark"));
  for (const [w, h] of [[1280, 800], [768, 1024], [375, 812]]) {
    await page.setViewportSize({ width: w, height: h });
    await page.waitForTimeout(150);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
    if (overflow) throw new Error(`Horizontal overflow at ${w}x${h}`);
    if (w === 1280) {
      const h1280 = await page.evaluate(() => document.querySelector(".lp-nav-inner")?.getBoundingClientRect().height ?? 0);
      if (h1280 > 74) throw new Error(`Navbar wrapped at 1280px (height=${h1280})`);
    }
  }

  // Test mobile navigation menu & capture mobile screenshot
  await page.evaluate(() => window.scrollTo({ top: 0, behavior: "instant" }));
  await page.waitForTimeout(150);
  await page.screenshot({ path: `${ARTIFACTS}/landing-mobile-375.png` });
  await page.getByRole("button", { name: "Open navigation menu" }).click();
  await page.getByLabel("Mobile navigation").waitFor();
  await page.getByRole("button", { name: "Close navigation menu" }).click();

  // Verify /docs public route works without auth
  await page.setViewportSize({ width: 1280, height: 800 });
  const docsRes = await page.goto(`${BASE}/docs`, { waitUntil: "networkidle" });
  if (!docsRes || docsRes.status() !== 200) throw new Error(`/docs returned ${docsRes?.status()}`);
  await page.getByRole("heading", { name: "Sentinel AI Documentation" }).waitFor();

  if (errors.length > 0) throw new Error("Page errors: " + errors.join("; "));
  console.log("LANDING_VERIFIED_PASS: desktop 1440/1280, tablet 768, mobile 375, dark/light themes, interactive sections, /docs, 0 errors");
} finally {
  await browser.close();
}
