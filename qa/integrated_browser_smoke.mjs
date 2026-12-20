import assert from "node:assert/strict";
import { chromium } from "../app/node_modules/playwright/index.mjs";

const baseURL = process.env.APP_URL ?? "http://127.0.0.1:13001";
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined,
});
let passed = 0;
let failed = 0;

async function inspect(page, path, heading) {
  await page.goto(baseURL);
  await page.getByLabel("Suspicious URL").fill(`https://example.com/${path}`);
  await page.getByRole("button", { name: "Inspect remotely" }).click();
  await page.getByRole("heading", { name: heading, exact: true }).waitFor();
  await page.locator(".composition-warning").waitFor();
}

async function check(name, body) {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1050 } });
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: baseURL });
  const page = await context.newPage();
  try {
    await body(page);
    passed += 1;
    console.log(`PASS ${name}`);
  } catch (error) {
    failed += 1;
    console.error(`FAIL ${name}: ${error.message}`);
  } finally {
    await context.close();
  }
}

try {
  await check("actual captured service, controlled label, copy, and reset", async (page) => {
    await inspect(page, "captured", "Evidence captured");
    await page.getByText("Controlled demonstration — not live provider evidence.", { exact: true }).waitFor();
    await page.getByText("Controlled demo sampled exit—not same-session confirmation", { exact: true }).waitFor();
    await page.getByText("type=password", { exact: true }).waitFor();
    await page.getByText("autocomplete=one-time-code", { exact: true }).waitFor();
    await page.getByText("autocomplete=cc-number", { exact: true }).waitFor();
    await page.getByRole("button", { name: "Copy inspection summary" }).click();
    const copied = await page.evaluate(() => navigator.clipboard.readText());
    assert.match(copied, /Controlled demonstration; not live provider evidence/);
    assert.match(copied, /https:\/\/example\.com\/captured/);
    assert.match(copied, /not a safety, authenticity, or fraud verdict/);
    await page.getByRole("button", { name: "Inspect another link" }).click();
    await page.getByLabel("Suspicious URL").waitFor();
    await page.waitForFunction(() => document.activeElement?.id === "url-input");
  });

  await check("actual partial service preserves fields and unconfirmed location", async (page) => {
    await inspect(page, "partial", "Partial evidence");
    await page.getByText("type=password", { exact: true }).waitFor();
    await page.getByRole("heading", { name: "Location unconfirmed", exact: true }).waitFor();
    await page.locator("code").filter({ hasText: /^location$/ }).waitFor();
    await page.getByRole("button", { name: "Open a larger view of the returned screenshot" }).waitFor();
  });

  await check("actual unavailable service does not invent evidence", async (page) => {
    await inspect(page, "unavailable", "Inspection unavailable");
    await page.getByText("Form extraction not performed", { exact: true }).waitFor();
    await page.getByText("No usable screenshot", { exact: true }).waitFor();
    await page.locator("code").filter({ hasText: /^controlled_demo_capture_unavailable$/ }).waitFor();
    assert.equal(await page.locator(".field-row").count(), 0);
  });

  await check("actual captured service reflows at 320 CSS pixels", async (page) => {
    await page.setViewportSize({ width: 320, height: 900 });
    await inspect(page, "captured", "Evidence captured");
    const dimensions = await page.evaluate(() => ({
      documentWidth: document.documentElement.scrollWidth,
      viewportWidth: window.innerWidth,
    }));
    assert.ok(
      dimensions.documentWidth <= dimensions.viewportWidth,
      `horizontal overflow: ${JSON.stringify(dimensions)}`,
    );
  });

  await check("capture dialog contains and restores keyboard focus", async (page) => {
    await inspect(page, "captured", "Evidence captured");
    const opener = page.getByRole("button", { name: "Open a larger view of the returned screenshot" });
    await opener.click();
    const dialog = page.getByRole("dialog", { name: "Returned inspection screenshot" });
    await dialog.waitFor();
    await page.keyboard.press("Tab");
    const trapped = await page.evaluate(() => {
      const active = document.activeElement;
      const currentDialog = document.querySelector('[role="dialog"]');
      return Boolean(active && currentDialog && currentDialog.contains(active));
    });
    await page.keyboard.press("Escape");
    await dialog.waitFor({ state: "hidden" });
    const restored = await page.evaluate(() => document.activeElement?.getAttribute("aria-label") === "Open a larger view of the returned screenshot");
    assert.deepEqual({ trapped, restored }, { trapped: true, restored: true });
  });
} finally {
  await browser.close();
}

console.log(`Integrated browser smoke: ${passed} passed, ${failed} failed, 0 skipped`);
process.exitCode = failed ? 1 : 0;
