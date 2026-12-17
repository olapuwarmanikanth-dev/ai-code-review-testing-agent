import { expect, test, type Page } from "@playwright/test";
import { mkdir, readFile } from "node:fs/promises";
import path from "node:path";

const TOKEN = process.env.E2E_API_TOKEN ?? "";
const SHOPCART = process.env.E2E_SHOPCART ?? "";

const shots = path.resolve(import.meta.dirname, "../../docs/screenshots");

async function snap(page: Page, name: string) {
  await mkdir(shots, { recursive: true });
  await page.screenshot({ path: path.join(shots, name), fullPage: true });
}

async function signIn(page: Page) {
  await page.goto("/");
  await page.getByLabel("Token").fill(TOKEN);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "Scans" })).toBeVisible();
}

async function startScan(page: Page) {
  await page.getByLabel(/Repository path/).fill(SHOPCART);
  await page.getByRole("checkbox", { name: "pytest" }).uncheck();
  await page.getByLabel("AI review").selectOption("mock");
  await page.getByRole("button", { name: "Start scan" }).click();
  await expect(page.getByRole("heading", { name: /Scan #\d+ · shopcart/ })).toBeVisible();
}

test("a wrong token is rejected", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Token").fill("wrong-token");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "API token" })).toBeVisible();
});

test("scan the sample repository, review findings, export the report", async ({ page }) => {
  await signIn(page);
  await startScan(page);

  const tools = page.getByRole("region", { name: /^Tool findings/ });
  await expect(tools.getByText("shopcart/storage.py:15", { exact: false })).toBeVisible();
  const ai = page.getByRole("region", { name: /^AI suggestions \(2\)/ });
  await expect(ai.getByText("Suggestions require human review", { exact: false })).toBeVisible();
  await expect(ai.getByRole("article", { name: "apply_coupon never marks the coupon as used" })).toContainText(
    "shopcart/pricing.py:23-27",
  );
  await expect(page.getByText(/discarded by the validator/)).toContainText("1 file not in scan");
  // pytest is not offered to run outside Docker; the API would skip it anyway
  await expect(page.getByRole("region", { name: /^Confirmed failures \(0\)/ })).toBeVisible();
  await snap(page, "01-scan-report.png");
  await ai.screenshot({ path: path.join(shots, "02-ai-suggestions.png") });

  const card = ai.getByRole("article", { name: /Free-shipping boundary/ });
  await card.getByRole("button", { name: "Dismiss" }).click();
  await expect(card.getByText("dismissed")).toBeVisible();
  await card.screenshot({ path: path.join(shots, "03-review-decision.png") });

  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export MD" }).click();
  const file = await (await download).path();
  const md = await readFile(file, "utf-8");
  expect(md).toContain("# Review report — scan");
  expect(md).toContain("decision: dismissed");

  await page.getByRole("link", { name: "← Scans" }).click();
  await expect(page.getByRole("link", { name: /^#\d+$/ }).first()).toBeVisible();
  await snap(page, "04-scans.png");
});

test("the report is usable on a phone @mobile", async ({ page }) => {
  await signIn(page);
  await startScan(page);
  await expect(page.getByRole("region", { name: /^AI suggestions/ })).toBeVisible();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(overflow).toBeLessThanOrEqual(1);
  await snap(page, "05-mobile-report.png");
});
