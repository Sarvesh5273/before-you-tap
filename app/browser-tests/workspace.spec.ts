import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { compositionSSE, openUIProgram, streamingContentType } from "./helpers";
import { enforceLocalFonts } from "./font-requests";

enforceLocalFonts();

test("editorial landing is bold, useful, and overflow-free", async ({ page }) => {
  await page.goto("/");
  expect(await page.locator(".brand-name").evaluate((element) => element.childNodes[0]?.textContent)).toBe("Before You Tap");
  await expect(page.getByRole("heading", { name: "DON'T TAP BLIND." })).toBeVisible();
  await expect(page.getByLabel("Suspicious URL")).toBeVisible();
  await expect(page.getByRole("button", { name: "Inspect URL" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await expect(page).toHaveTitle("Before You Tap");
  await page.evaluate(() => document.fonts.ready);
  expect(await page.evaluate(() => document.fonts.check('400 64px "Archivo Black"'))).toBe(true);
  await page.screenshot({ path: "/tmp/byt-landing-desktop.png", fullPage: true });
  await page.getByRole("link", { name: "The protocol ↘" }).click();
  await expect(page).toHaveURL(/#method$/);
});

test("streamed typed workspace focuses the result, restores persisted data, and traps modal focus", async ({ page, context }) => {
  const inspectionRequests: string[] = [];
  page.on("request", (request) => {
    if (request.url().endsWith("/api/inspect") && request.method() === "POST") inspectionRequests.push(request.url());
  });
  await page.route("**/api/compose", (route) => route.fulfill({
    status: 200,
    contentType: streamingContentType,
    body: compositionSSE(openUIProgram("browser-captured"), "browser-captured"),
  }));
  await context.route("https://cybercrime.gov.in/**", (route) => route.fulfill({ contentType: "text/html", body: "<title>Controlled resource fixture</title>" }));
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.addInitScript(() => Object.defineProperty(navigator, "share", { value: undefined, configurable: true }));
  await page.goto("/");
  await page.getByLabel("Suspicious URL").fill("https://captured.test/login");
  await page.getByRole("button", { name: "Inspect URL" }).click();

  const title = page.getByRole("heading", { name: "This page asks for sensitive details.", level: 1 });
  await expect(title).toBeVisible();
  await expect(title).toBeFocused();
  await expect(page.getByText("OpenUI streamed workspace")).toBeVisible();
  await expect(page.locator('[data-runtime-streaming="complete"]')).toBeAttached();
  await expect(page.locator('[data-persisted-record="browser-captured"]')).toBeAttached();
  await expect(page.getByText("Controlled demonstration — not live provider evidence.")).toBeVisible();
  expect(inspectionRequests).toHaveLength(1);

  await page.getByText("Record, provenance & technical details").click();
  await expect(page.getByText("Persisted inspection loaded. No new inspection was requested.")).toBeVisible();
  await expect(page.getByText("Composition model")).toBeVisible();
  expect(inspectionRequests).toHaveLength(1);

  await page.getByRole("button", { name: "Share inspection brief" }).click();
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  expect(copied).toContain("Geo-cloaking / anti-cloaking: not demonstrated.");

  const reportingOpener = page.getByRole("button", { name: "Reporting options" });
  await reportingOpener.click();
  const reportDialog = page.getByRole("dialog", { name: "Choose where to report." });
  await expect(reportDialog).toBeVisible();
  await expect(page.getByRole("button", { name: "Close reporting options" })).toBeFocused();
  await page.keyboard.press("Tab");
  expect(await page.evaluate(() => Boolean(document.activeElement?.closest(".reporting-sheet")))).toBe(true);
  await page.keyboard.press("Tab");
  expect(await page.evaluate(() => Boolean(document.activeElement?.closest(".reporting-sheet")))).toBe(true);
  await page.keyboard.press("Escape");
  await expect(reportDialog).toHaveCount(0);
  await expect(reportingOpener).toBeFocused();

  const opener = page.getByRole("button", { name: "Enlarge screenshot" });
  await opener.click();
  const dialog = page.getByRole("dialog", { name: "Returned inspection screenshot" });
  const close = page.getByRole("button", { name: "Close" });
  const closeTarget = await close.boundingBox();
  expect(closeTarget!.width).toBeGreaterThanOrEqual(44);
  expect(closeTarget!.height).toBeGreaterThanOrEqual(44);
  await expect(dialog).toBeVisible();
  await expect(close).toBeFocused();
  await page.keyboard.press("Tab");
  expect(await page.evaluate(() => Boolean(document.activeElement?.closest("[role='dialog']")))).toBe(true);
  await expect(close).toBeFocused();
  await page.keyboard.press("Shift+Tab");
  expect(await page.evaluate(() => Boolean(document.activeElement?.closest("[role='dialog']")))).toBe(true);
  await expect(close).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await expect(opener).toBeFocused();
  expect(inspectionRequests).toHaveLength(1);

  await page.getByRole("region", { name: "Inspection actions" }).getByRole("button", { name: "New inspection" }).click();
  await expect(page.getByLabel("Suspicious URL")).toBeFocused();
});

test("captured narrative variants change evidence order and asymmetric geometry", async ({ page }) => {
  await page.route("**/api/compose", (route) => route.fulfill({ status: 200, contentType: streamingContentType, body: compositionSSE(openUIProgram("browser-captured", "evidence_captured", "visual_first"), "browser-captured") }));
  const readLayout = async (variant: "visual_first" | "field_first") => {
    await page.goto("/");
    await page.getByLabel("Suspicious URL").fill("https://captured.test/login");
    await page.getByRole("button", { name: "Inspect URL" }).click();
    await expect(page.locator(`.generated-workspace--${variant}`)).toBeVisible();
    const capture = await page.locator(".capture-frame").boundingBox();
    const fields = await page.locator(".field-observations").boundingBox();
    const order = await page.locator(".capture-frame, .field-observations").evaluateAll((elements) => elements.map((element) => element.className));
    return { capture: capture!, fields: fields!, order };
  };
  const visual = await readLayout("visual_first");
  expect(visual.capture.width).toBeGreaterThan(visual.fields.width);
  expect(visual.order[0]).toContain("capture-frame");
  await page.unroute("**/api/compose");
  await page.route("**/api/compose", (route) => route.fulfill({ status: 200, contentType: streamingContentType, body: compositionSSE(openUIProgram("browser-captured", "evidence_captured", "field_first"), "browser-captured") }));
  const field = await readLayout("field_first");
  expect(field.fields.x).toBeLessThan(field.capture.x);
  expect(field.fields.width).toBeGreaterThan(field.capture.width);
  expect(field.order[0]).toContain("field-observations");
});

test("Paste and Clear work with accessible success and denial feedback", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/");
  await page.evaluate(() => Object.defineProperty(navigator.clipboard, "readText", { configurable: true, value: async () => "https://captured.test/login" }));
  await page.getByRole("button", { name: "Paste" }).click();
  await expect(page.getByLabel("Suspicious URL")).toHaveValue("https://captured.test/login");
  await expect(page.locator(".toast")).toContainText("URL pasted from the clipboard.");
  await page.getByRole("button", { name: "Clear" }).click();
  await expect(page.getByLabel("Suspicious URL")).toHaveValue("");
  await expect(page.getByLabel("Suspicious URL")).toBeFocused();
  await page.evaluate(() => Object.defineProperty(navigator.clipboard, "readText", { configurable: true, value: async () => { throw new Error("denied"); } }));
  await page.getByRole("button", { name: "Paste" }).click();
  await expect(page.locator(".toast")).toContainText("Clipboard access was denied. Paste the URL manually.");
  await expect(page.getByLabel("Suspicious URL")).toHaveValue("");
});

test("native share success and failure-to-clipboard feedback are truthful", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/");
  await page.getByLabel("Suspicious URL").fill("https://captured.test/login");
  await page.getByRole("button", { name: "Inspect URL" }).click();
  await expect(page.getByRole("heading", { name: "This page asks for sensitive details.", level: 1 })).toBeVisible();
  await page.evaluate(() => Object.defineProperty(navigator, "share", { configurable: true, value: async () => { document.documentElement.dataset.nativeShare = "succeeded"; } }));
  await page.getByRole("button", { name: "Share inspection brief" }).click();
  await expect(page.locator(".toast")).toContainText("Inspection brief shared.");
  expect(await page.locator("html").getAttribute("data-native-share")).toBe("succeeded");
  await page.evaluate(() => Object.defineProperty(navigator, "share", { configurable: true, value: async () => { throw new Error("native share failed"); } }));
  await page.getByRole("button", { name: "Share inspection brief" }).click();
  await expect(page.locator(".toast")).toContainText("Native sharing failed. The inspection brief was copied instead.");
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  expect(copied).toContain("Geo-cloaking / anti-cloaking: not demonstrated.");
});

test("stop-waiting copy does not imply remote inspection or reversible execution", async ({ page }) => {
  await page.route("**/api/inspect", async (route) => {
    await new Promise((resolve) => setTimeout(resolve, 800));
    await route.continue();
  });
  await page.goto("/");
  await page.getByLabel("Suspicious URL").fill("https://captured.test/login");
  await page.getByRole("button", { name: "Inspect URL" }).click();
  await expect(page.getByRole("heading", { name: "Waiting for inspection evidence." })).toBeVisible();
  await expect(page.getByText("This stops waiting in your browser. It does not cancel service work already started or reverse any charge.")).toBeVisible();
  await expect(page.locator("main").getByText("remote page", { exact: false })).toHaveCount(0);
  await page.getByRole("button", { name: "Stop waiting" }).click();
  await expect(page.getByLabel("Suspicious URL")).toBeFocused();
});

test("partial mobile promotes gaps, keeps actions in the first viewport, and omits missing capture", async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  const urlTarget = await page.getByLabel("Suspicious URL").boundingBox();
  expect(urlTarget!.width).toBeGreaterThanOrEqual(44);
  expect(urlTarget!.height).toBeGreaterThanOrEqual(44);
  const footerTarget = await page.getByRole("link", { name: "India cybercrime resource" }).boundingBox();
  expect(footerTarget!.width).toBeGreaterThanOrEqual(44);
  expect(footerTarget!.height).toBeGreaterThanOrEqual(44);
  await page.getByLabel("Suspicious URL").fill("https://partial.test/login");
  await page.getByRole("button", { name: "Inspect URL" }).click();
  await expect(page.getByRole("heading", { name: "Some evidence is missing.", level: 1 })).toBeFocused();
  await expect(page.getByText("Evidence needs attention")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Location unconfirmed" })).toBeVisible();
  await expect(page.locator(".capture-frame")).toHaveCount(0);
  expect(await page.locator(".evidence-gaps").evaluate((element) => element.nextElementSibling?.querySelector(".action-bar") !== null)).toBe(true);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  const actions = await page.locator(".action-bar").boundingBox();
  expect(actions).not.toBeNull();
  expect(actions!.y + actions!.height).toBeLessThanOrEqual(844);
  expect(await page.evaluate(() => document.documentElement.scrollHeight)).toBeLessThan(1900);
  const targets = await page.locator(".action-bar .button").evaluateAll((elements) => elements.filter((element) => element.getClientRects().length > 0).map((element) => element.getBoundingClientRect().height));
  expect(targets.every((height) => height >= 44)).toBe(true);
  await page.screenshot({ path: testInfo.outputPath("mobile-partial.png"), fullPage: true });
});

test("unavailable result omits empty evidence panels", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Suspicious URL").fill("https://unavailable.test/login");
  await page.getByRole("button", { name: "Inspect URL" }).click();
  await expect(page.getByRole("heading", { name: "Inspection unavailable", level: 1 })).toBeFocused();
  await expect(page.getByText("The inspection was blocked")).toBeVisible();
  await expect(page.locator(".capture-frame")).toHaveCount(0);
  await expect(page.locator(".field-observations")).toHaveCount(0);
  await expect(page.locator(".location-evidence")).toHaveCount(0);
  await expect(page.locator(".evidence-gaps")).toHaveCount(0);
  await expect(page.locator(".action-bar")).toBeVisible();
});

for (const scenario of [
  { host: "http-error.test", message: "The inspection service returned HTTP 503. No result was accepted." },
  { host: "invalid-json.test", message: "The inspection service returned invalid JSON. No result was accepted." },
  { host: "invalid-shape.test", message: "The inspection response did not match schema version 1. No result was accepted." },
]) {
  test(`explicit upstream failure: ${scenario.host}`, async ({ page }) => {
    await page.goto("/");
    await page.getByLabel("Suspicious URL").fill(`https://${scenario.host}/login`);
    await page.getByRole("button", { name: "Inspect URL" }).click();
    await expect(page.getByRole("alert")).toContainText(scenario.message);
    await expect(page.getByRole("heading", { name: "DON'T TAP BLIND." })).toBeVisible();
    await expect(page.locator(".workspace-shell")).toHaveCount(0);
  });
}

test("WCAG AA scans cover landing, captured, partial, and unavailable states", async ({ page }) => {
  await page.goto("/");
  expect((await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations).toEqual([]);
  for (const [scenario, heading] of [["captured", "This page asks for sensitive details."], ["partial", "Some evidence is missing."], ["unavailable", "Inspection unavailable"]] as const) {
    await page.goto("/");
    await page.getByLabel("Suspicious URL").fill(`https://${scenario}.test/login`);
    await page.getByRole("button", { name: "Inspect URL" }).click();
    await expect(page.getByRole("heading", { name: heading, level: 1 })).toBeVisible();
    const result = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
    expect(result.violations).toEqual([]);
  }
});
