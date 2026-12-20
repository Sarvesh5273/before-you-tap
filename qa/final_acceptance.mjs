import assert from "node:assert/strict";
import { chromium } from "../app/node_modules/playwright/index.mjs";

const baseURL = process.env.APP_URL ?? "http://127.0.0.1:13001";
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined,
});
let passed = 0;
let failed = 0;

async function check(name, body) {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1050 } });
  const page = await context.newPage();
  page.setDefaultTimeout(6000);
  try {
    await body(page, context);
    passed += 1;
    console.log(`PASS ${name}`);
  } catch (error) {
    failed += 1;
    console.error(`FAIL ${name}: ${error.message}`);
  } finally {
    await context.close();
  }
}

async function inspect(page, path, heading) {
  const responsePromise = page.waitForResponse((response) => response.url().endsWith("/api/inspect") && response.request().method() === "POST");
  await page.goto(baseURL);
  await page.getByLabel("Suspicious URL").fill(`https://example.com/${path}`);
  await page.getByRole("button", { name: "Inspect URL" }).click();
  const response = await responsePromise;
  assert.equal(response.status(), 200);
  const evidence = await response.json();
  await page.getByRole("heading", { name: heading, level: 1, exact: true }).waitFor();
  return evidence;
}

async function visibleTargets(locator) {
  return locator.evaluateAll((elements) => elements.map((element) => {
    const rect = element.getBoundingClientRect();
    return {
      label: element.getAttribute("aria-label") || element.textContent?.trim() || element.id,
      width: rect.width,
      height: rect.height,
      y: rect.y,
      bottom: rect.bottom,
      visible: Boolean(rect.width && rect.height),
    };
  }).filter((item) => item.visible));
}

try {
  await check("delayed SSE drives streaming and completed renderer states with one inspection", async (page) => {
    let inspections = 0;
    page.on("request", (request) => {
      if (request.url().endsWith("/api/inspect") && request.method() === "POST") inspections += 1;
    });
    await page.addInitScript(() => {
      const originalFetch = window.fetch.bind(window);
      window.fetch = async (input, init) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (!url.endsWith("/api/compose")) return originalFetch(input, init);
        const id = JSON.parse(String(init.body)).inspection.id;
        const program = `root = Investigation("${id}", [overview, actions, capture, fields, location])\noverview = EvidenceOverview("${id}")\nactions = ActionBar("${id}")\ncapture = CaptureFrame("${id}")\nfields = FieldObservations("${id}")\nlocation = LocationEvidence("${id}")`;
        const split = program.indexOf("\n") + 1;
        const lines = program.split("\n");
        lines[0] = lines[0].replace("])", ", record])");
        lines.push("record = PersistedInspection(persisted.id)", `persisted = Query("get_persisted_inspection", {"id": "${id}"}, null)`);
        const response = lines.join("\n");
        const encoder = new TextEncoder();
        const stream = new ReadableStream({
          async start(controller) {
            const send = (event, data) => controller.enqueue(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
            send("delta", { text: program.slice(0, split) });
            await new Promise((resolve) => setTimeout(resolve, 350));
            send("delta", { text: program.slice(split) });
            await new Promise((resolve) => setTimeout(resolve, 350));
            send("done", { response, model: "controlled-sse-test-double" });
            controller.close();
          },
        });
        return new Response(stream, { status: 200, headers: { "Content-Type": "text/event-stream; charset=utf-8" } });
      };
    });
    const evidencePromise = page.waitForResponse((response) => response.url().endsWith("/api/inspect") && response.request().method() === "POST");
    await page.goto(baseURL);
    await page.getByLabel("Suspicious URL").fill("https://example.com/captured");
    await page.getByRole("button", { name: "Inspect URL" }).click();
    const evidence = await (await evidencePromise).json();
    await page.locator('[data-runtime-streaming="streaming"]').waitFor();
    await page.locator('[data-runtime-streaming="complete"]').waitFor();
    await page.locator(`[data-persisted-record="${evidence.id}"]`).waitFor();
    await page.getByText("Record, provenance & technical details").click();
    await page.getByText("Persisted inspection loaded. No new inspection was requested.").waitFor();
    assert.equal(inspections, 1);
  });

  await check("captured modal traps Tab and Shift+Tab and restores opener focus", async (page) => {
    await inspect(page, "captured", "Evidence captured");
    const opener = page.getByRole("button", { name: "Enlarge screenshot" }).first();
    await opener.click();
    const close = page.getByRole("button", { name: "Close" });
    await close.waitFor();
    await page.waitForFunction(() => document.activeElement?.textContent?.includes("Close"));
    for (const key of ["Tab", "Shift+Tab"]) {
      await page.keyboard.press(key);
      assert.equal(await page.evaluate(() => Boolean(document.activeElement?.closest('[role="dialog"]'))), true);
      assert.equal(await close.evaluate((element) => element === document.activeElement), true);
    }
    await page.keyboard.press("Escape");
    await page.getByRole("dialog").waitFor({ state: "detached" });
    assert.equal(await opener.evaluate((element) => element === document.activeElement), true);
  });

  await check("captured workspace and modal controls are at least 44 by 44", async (page) => {
    await inspect(page, "captured", "Evidence captured");
    const opener = page.getByRole("button", { name: "Enlarge screenshot" }).first();
    await opener.click();
    await page.getByRole("dialog").waitFor();
    const controls = await visibleTargets(page.locator("button:not([disabled]), a[href], input, summary"));
    const undersized = controls.filter((target) => target.width < 44 || target.height < 44);
    assert.deepEqual(undersized, []);
  });

  await check("mobile actions are first-viewport and all primary targets are at least 44 by 44", async (page) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(baseURL);
    const landingTargets = await visibleTargets(page.locator("button:not([disabled]), a[href], input, summary"));
    assert.ok(landingTargets.length >= 3);
    await inspect(page, "partial", "Partial evidence");
    const targets = await visibleTargets(page.locator("button:not([disabled]), a[href], input, summary"));
    const actions = await visibleTargets(page.locator(".action-bar button, .action-bar a"));
    assert.ok(actions.length >= 3);
    for (const target of actions) {
      assert.ok(target.y >= 0 && target.bottom <= 844, JSON.stringify(target));
    }
    const undersized = [...landingTargets, ...targets].filter((target) => target.width < 44 || target.height < 44);
    assert.deepEqual(undersized, []);
  });

  await check("unavailable omits empty evidence panels and preserves actions and anti-cloaking limit", async (page) => {
    await inspect(page, "unavailable", "Inspection unavailable");
    for (const selector of [".capture-frame", ".field-observations", ".location-evidence", ".evidence-gaps"]) {
      assert.equal(await page.locator(selector).count(), 0, selector);
    }
    await page.locator(".action-bar").waitFor();
    await page.getByText("Geo-cloaking / anti-cloaking: not demonstrated.", { exact: true }).waitFor();
  });

  await check("controlled stop-waiting copy neither claims remote execution nor reversible work", async (page) => {
    await page.route("**/api/inspect", async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 600));
      await route.continue();
    });
    await page.goto(baseURL);
    await page.getByLabel("Suspicious URL").fill("https://example.com/captured");
    await page.getByRole("button", { name: "Inspect URL" }).click();
    await page.getByRole("heading", { name: "Waiting for inspection evidence." }).waitFor();
    await page.getByText("This stops waiting in your browser. It does not cancel service work already started or reverse any charge.", { exact: true }).waitFor();
    assert.equal(await page.locator("main").getByText("remote page", { exact: false }).count(), 0);
    await page.getByRole("button", { name: "Stop waiting" }).click();
    await page.waitForFunction(() => document.activeElement?.id === "url-input");
  });
} finally {
  await browser.close();
}

console.log(`Final acceptance probes: ${passed} passed, ${failed} failed, 0 skipped`);
process.exitCode = failed ? 1 : 0;
