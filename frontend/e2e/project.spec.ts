import { expect, test } from "@playwright/test";
import { execFileSync } from "node:child_process";

test.afterAll(() => {
  execFileSync(process.execPath, ["scripts/screenshots.mjs"], { stdio: "pipe", env: process.env });
});

test("the trust-boundary diagram shows threat badges and lists a node's threats", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Trust boundary diagram" })).toBeVisible();
  await expect(page.locator("svg.dfd")).toBeVisible();
  await page.getByRole("button", { name: /C3 Orchestrator/ }).click();
  await expect(page.getByRole("heading", { name: "Orchestrator" })).toBeVisible();
  await expect(page.getByText(/T-T-01/).first()).toBeVisible();
});

test("the threat register filters by STRIDE and shows test-backed mitigations", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Threat Register" }).click();
  await page.getByLabel("STRIDE").selectOption("elevation-of-privilege");
  await expect(page.getByRole("table", { name: "Threats" }).getByText("T-E-01")).toBeVisible();
  await page.getByRole("button", { name: "T-E-01" }).click();
  await expect(page.getByText("tests/unit/test_policy.py::test_write_tool_requires_human_approval")).toBeVisible();
});

test("an analyst assessment of the baseline design needs work and is recorded in the audit trail", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Assess Design" }).click();
  await page.getByLabel("Fixture design").selectOption("baseline-agent");
  await page.getByRole("button", { name: /Run assessment/ }).click();
  await expect(page.getByText("Needs work")).toBeVisible({ timeout: 10_000 });
  await expect(page.getByLabel("Findings").getByText("EXCESSIVE_AGENCY")).toBeVisible();
  await page.getByRole("button", { name: "Audit" }).click();
  await expect(page.getByRole("table", { name: "Audit events" }).getByText("assessment.create").first()).toBeVisible();
});

test("a viewer is refused the write and the refusal is shown", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Fixture identity").selectOption("viewer-acme");
  await page.getByRole("button", { name: "Assess Design" }).click();
  await page.getByRole("button", { name: /Run assessment/ }).click();
  await expect(page.getByRole("alert").filter({ hasText: "FORBIDDEN" })).toBeVisible({ timeout: 10_000 });
});

test("the knowledge base lists pages in order and the quiz sits at the bottom of the menu", async ({ page }) => {
  await page.goto("/");
  const labels = (await page.locator(".sidebar .nav-item").allInnerTexts()).map((label) => label.trim());
  const kb = labels.indexOf("About this Project");
  expect(labels.slice(kb, kb + 6)).toEqual(["About this Project", "From the Book", "Code Explained", "Tools & Frameworks", "Term Glossary", "API Explorer"]);
  expect(labels[labels.length - 1]).toBe("Check My Understanding");
});

test("check my understanding grades a track", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Check My Understanding" }).click();
  await expect(page.getByRole("heading", { name: "Check My Understanding" })).toBeVisible();
  const questions = page.locator("article.question");
  await expect(questions).toHaveCount(7);
  for (let index = 0; index < 7; index += 1) {
    await questions.nth(index).getByRole("button").first().click();
  }
  await page.getByRole("button", { name: "Check all 7 answers" }).click();
  await expect(page.locator(".quiz-score[role='status']")).toContainText("/ 7 correct");
});

test("the API explorer lists the live operations", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "API Explorer" }).click();
  await expect(page.getByRole("table", { name: "API operations" }).getByText("/api/v1/assessments", { exact: true }).first()).toBeVisible();
});
