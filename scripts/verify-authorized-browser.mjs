import { chromium } from "../app/node_modules/playwright/index.mjs";
import assert from "node:assert/strict";

const origin = process.env.BYT_WEB_ORIGIN ?? "http://127.0.0.1:15173";
const runId = "01MA9Z395GVFFH073RDBY6KAHV";
const browser = await chromium.launch({ headless: true, ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH } : {}) });
const page = await browser.newPage({ viewport: { width: 1440, height: 1050 } });
const calls = [];
page.on("request", request => {
  if (request.url().includes("/api/inspect") || request.url().includes("/api/compose")) {
    calls.push(`${request.method()} ${new URL(request.url()).pathname}`);
  }
});

try {
  await page.goto(origin, { waitUntil: "networkidle" });
  await page.getByLabel("Suspicious URL").fill("http://www.telstra-mail-kyc-suite.weebly.com/");
  await page.getByRole("button", { name: "Inspect URL" }).click();
  await page.locator(".capture-image").waitFor({ state: "visible", timeout: 90_000 });
  await page.waitForFunction(() => !document.body.innerText.includes("Generated layout unavailable"), undefined, { timeout: 30_000 });
  await page.locator("details.record-details summary").click();
  const body = await page.locator("body").innerText();
  assert.match(body, /This page asks for sensitive details/);
  assert.doesNotMatch(body, /Controlled demonstration — not live provider evidence/);
  assert.match(body, /Password/);
  assert.match(body, /OTP/);
  assert.ok(body.includes(runId), "actual Monid run ID must be present in the evidence record");
  assert.ok(!body.includes("type=typed-renderer-test-double"));
  assert.equal(await page.locator(".generated-workspace").count(), 1);
  assert.equal(await page.locator(".capture-image").evaluate(image => image.complete && image.naturalWidth > 1), true);
  assert.deepEqual(calls, ["POST /api/inspect", "POST /api/compose"]);
  await page.screenshot({ path: "/tmp/byt-authorized-live.png", fullPage: true });
  console.log(JSON.stringify({ result: "PASS", workflow: "authorized Monid replay + real OpenUI", runId, calls }, null, 2));
} finally {
  await browser.close();
}
