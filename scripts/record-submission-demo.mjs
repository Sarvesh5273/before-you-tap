import { chromium } from "../app/node_modules/playwright/index.mjs";
import fs from "node:fs/promises";
import assert from "node:assert/strict";

const origin = process.env.BYT_WEB_ORIGIN ?? "http://127.0.0.1:15173";
const outputDir = new URL("../artifacts/submission/", import.meta.url).pathname;
await fs.mkdir(outputDir, { recursive: true });
const browser = await chromium.launch({
  headless: true,
  ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
    ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH }
    : {}),
});
const context = await browser.newContext({
  viewport: { width: 1280, height: 720 },
  recordVideo: { dir: outputDir, size: { width: 1280, height: 720 } },
  permissions: ["clipboard-read", "clipboard-write"],
});
const page = await context.newPage();
const sleep = ms => page.waitForTimeout(ms);
const title = async (heading, detail) => {
  await page.setContent(`<!doctype html><html><head><style>
    @font-face{font-family:Archivo;src:url('${origin}/fonts/archivo-black-latin.woff2')}
    @font-face{font-family:Space;src:url('${origin}/fonts/space-grotesk-latin-variable.woff2')}
    *{box-sizing:border-box}body{margin:0;background:#141411;color:#f4f2ec;font-family:Space,Arial,sans-serif;display:flex;min-height:100vh;align-items:center;padding:8vw}
    main{border-left:16px solid #f75b37;padding-left:36px}h1{font-family:Archivo,Arial Black,sans-serif;font-size:72px;line-height:1.02;letter-spacing:-.045em;max-width:850px;margin:0 0 30px}p{font-size:26px;line-height:1.45;max-width:700px;color:#ddd9cf}small{display:block;font-family:monospace;font-size:18px;color:#f75b37;margin-bottom:24px;text-transform:uppercase;letter-spacing:.09em}
  </style></head><body><main><small>Before You Tap · OpenUI + Monid</small><h1>${heading}</h1><p>${detail}</p></main></body></html>`, { waitUntil: "networkidle" });
};
const resultReady = async runId => {
  await page.locator(".capture-image").waitFor({ state: "visible", timeout: 90_000 });
  await page.waitForFunction(() => !document.body.innerText.includes("Generated layout unavailable"), undefined, { timeout: 30_000 });
  await page.locator("details.record-details summary").click();
  assert.ok((await page.locator("body").innerText()).includes(runId));
  assert.equal(await page.locator(".capture-image").evaluate(image => image.complete && image.naturalWidth > 1), true);
};

try {
  await title("DON'T TAP BLIND.", "A real suspicious link. A real Monid capture. An interface composed live by OpenUI.");
  await sleep(5000);
  await page.goto(origin, { waitUntil: "networkidle" });
  await sleep(3000);
  await page.getByLabel("Suspicious URL").fill("http://www.telstra-mail-kyc-suite.weebly.com/");
  await sleep(2500);
  await page.getByRole("button", { name: "Inspect URL" }).click();
  await resultReady("01MA9Z395GVFFH073RDBY6KAHV");
  await page.evaluate(() => document.querySelector("details.record-details")?.removeAttribute("open"));
  await sleep(4000);
  await page.evaluate(() => window.scrollTo({ top: 480, behavior: "instant" }));
  await sleep(4000);
  await page.getByRole("button", { name: "Enlarge screenshot" }).click();
  await sleep(3000);
  await page.getByRole("button", { name: "Close", exact: true }).click();
  await page.locator(".capture-modal").waitFor({ state: "hidden" });
  await sleep(800);
  await page.evaluate(() => window.scrollTo({ top: 0, behavior: "instant" }));
  await page.getByRole("button", { name: "Reporting options" }).click();
  await sleep(2500);
  await page.getByRole("button", { name: "Close reporting options" }).click();
  await sleep(700);
  await page.locator("details.record-details summary").click();
  await page.evaluate(() => document.querySelector("details.record-details")?.scrollIntoView({ block: "center" }));
  await sleep(4000);
  await page.getByRole("button", { name: "New inspection", exact: true }).first().click();
  await page.getByLabel("Suspicious URL").fill("https://support-wallet-ledger-live-login-cd-five.vercel.app/ledger%20form/verify.html/");
  await sleep(1000);
  await page.getByRole("button", { name: "Inspect URL" }).click();
  await resultReady("01MA9Z657KS0DGPCQTC3SA0QYP");
  assert.match(await page.locator("body").innerText(), /Evidence needs attention/);
  await page.evaluate(() => document.querySelector("details.record-details")?.removeAttribute("open"));
  await page.evaluate(() => window.scrollTo({ top: 0, behavior: "instant" }));
  await sleep(6000);
  await page.getByRole("button", { name: "Share inspection brief" }).click();
  await sleep(2500);
  await title("Real capture. Sampled Indian exit.", "Monid run 01MA9Z395GVFFH073RDBY6KAHV · $0.001 render charge · sampled exit—not same-session confirmation.");
  await sleep(5000);
  await title("The right screen for the evidence.", "OpenUI composes the workspace. Deterministic code owns the facts. Partial is partial, and unavailable never looks clean.");
  await sleep(5000);
  console.log(JSON.stringify({ result: "RECORDED", outputDir }));
} finally {
  const video = page.video();
  await context.close();
  await browser.close();
  if (video) console.log(JSON.stringify({ video: await video.path() }));
}
