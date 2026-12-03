// Captures the running UI into ../docs/screenshots. Run with: node scripts/screenshots.mjs
// Requires the UI on P31_BASE_URL (default http://127.0.0.1:5231) and Chromium from Playwright.
import { chromium } from "@playwright/test";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const base = process.env.P31_BASE_URL || "http://127.0.0.1:5231";
const out = resolve(dirname(fileURLToPath(import.meta.url)), "../../docs/screenshots");

const browser = await chromium.launch();
const shots = [];
const page = await browser.newPage({ viewport: { width: 1440, height: 1100 }, reducedMotion: "reduce" });
await page.goto(base);

async function shot(name, fullPage = true) {
  await page.waitForTimeout(400);
  await page.screenshot({ path: `${out}/${name}.png`, fullPage });
  shots.push(name);
}

await page.getByRole("heading", { name: "Trust boundary diagram" }).waitFor();
await page.locator("svg.dfd").waitFor();
await shot("trust-boundaries");

await page.getByRole("button", { name: /C3 Orchestrator/ }).click();
await shot("trust-boundaries-node");

await page.getByRole("button", { name: "Threat Register" }).click();
await page.getByRole("heading", { name: "Threat register" }).waitFor();
await page.getByRole("button", { name: "T-T-01" }).click();
await page.getByText("tests/adversarial/test_injection_and_tampering.py").first().waitFor();
await shot("threat-register");

await page.getByRole("button", { name: "Coverage" }).click();
await page.getByRole("heading", { name: "Coverage" }).waitFor();
await shot("coverage");

await page.getByRole("button", { name: "Assess Design" }).click();
await page.getByLabel("Fixture design").selectOption("partial-gateway");
await page.getByRole("button", { name: /Run assessment/ }).click();
await page.getByText("Needs work").waitFor({ timeout: 10000 });
await shot("assess-design");

await page.getByRole("button", { name: "Validator" }).click();
await page.getByRole("heading", { name: "Model validator" }).waitFor();
await shot("validator");

await page.getByRole("button", { name: "Audit" }).click();
await page.getByRole("heading", { name: "Audit trail" }).waitFor();
await page.getByText("assessment.create").first().waitFor({ timeout: 10000 });
await shot("audit");

await page.getByRole("button", { name: "About this Project" }).click();
await page.getByRole("heading", { name: "About this Project" }).waitFor();
await shot("about-project");

await page.getByRole("button", { name: "Code Explained" }).click();
await page.getByText("Read the code that is actually running").waitFor();
await page.getByRole("tab", { name: "assessment.py" }).click();
await page.waitForTimeout(500);
await shot("code-explained");

await page.getByRole("button", { name: "Tools & Frameworks" }).click();
await page.getByRole("heading", { name: "Tools & Frameworks" }).waitFor();
await shot("tools-frameworks");

await page.getByRole("button", { name: "Term Glossary" }).click();
await page.getByRole("heading", { name: "Term Glossary" }).waitFor();
await shot("glossary");

await page.getByRole("button", { name: "API Explorer" }).click();
await page.getByRole("table", { name: "API operations" }).waitFor();
await shot("api-explorer");

await page.getByRole("button", { name: "Check My Understanding" }).click();
await page.getByRole("heading", { name: "Check My Understanding" }).waitFor();
await shot("check-my-understanding");

const phone = await browser.newPage({ viewport: { width: 390, height: 844 }, reducedMotion: "reduce", isMobile: true, hasTouch: true });
await phone.goto(base);
await phone.getByRole("heading", { name: "Trust boundary diagram" }).waitFor();
await phone.waitForTimeout(400);
await phone.screenshot({ path: `${out}/mobile-trust-boundaries.png`, fullPage: false });
shots.push("mobile-trust-boundaries");

await browser.close();
console.log(`captured ${shots.length} screenshots into ${out}`);
