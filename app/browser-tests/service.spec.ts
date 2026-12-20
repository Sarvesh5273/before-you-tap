import { expect, test, type Page } from "@playwright/test";
import { compositionSSE, openUIProgram, streamingContentType } from "./helpers";
import { enforceLocalFonts } from "./font-requests";

enforceLocalFonts();

const inspectionOrigin = process.env.INSPECTION_ORIGIN ?? "http://127.0.0.1:8787";

async function inspect(page: Page, url: string) {
  const responsePromise = page.waitForResponse((response) => response.url().endsWith("/api/inspect") && response.request().method() === "POST");
  await page.getByLabel("Suspicious URL").fill(url);
  await page.getByRole("button", { name: "Inspect URL" }).click();
  const response = await responsePromise;
  expect(response.status()).toBe(200);
  const evidence = await response.json();
  expect(evidence.schemaVersion).toBe(1);
  expect(evidence.isControlledDemo).toBe(true);
  return evidence;
}

test.beforeEach(async ({ request }) => {
  const health = await request.get("/api/health");
  expect(health.ok()).toBe(true);
  expect((await health.json()).openUIConfigured).toBe(false);
  const service = await request.get(`${inspectionOrigin}/health`);
  expect(await service.json()).toMatchObject({ status: "ok", isControlledDemo: true, evidenceMode: "controlled_demo" });
});

test("real Python capture renders concise deterministic evidence, actions, and desktop review", async ({ page, context }) => {
  await page.addInitScript(() => Object.defineProperty(navigator, "share", { value: undefined, configurable: true }));
  await page.goto("/");
  const evidence = await inspect(page, "https://example.com/captured");
  const title = page.getByRole("heading", { name: "This page asks for sensitive details.", level: 1 });
  await expect(title).toBeVisible();
  await expect(title).toBeFocused();
  await expect(page.getByText("Controlled demonstration — not live provider evidence.")).toBeVisible();
  await expect(page.getByText("Generated layout unavailable")).toBeVisible();
  await expect(page.getByText("Geo-cloaking / anti-cloaking: not demonstrated.")).toBeVisible();
  const reportingOpener = page.getByRole("button", { name: "Reporting options" });
  await reportingOpener.click();
  await expect(page.getByRole("dialog", { name: "Choose where to report." })).toBeVisible();
  await expect(page.getByText("Nothing is submitted by this application.")).toBeVisible();
  await expect(page.getByRole("link", { name: "Chakshu (30 days)" })).toHaveAttribute("href", "https://sancharsaathi.gov.in/sfc/");
  await expect(page.getByRole("link", { name: "Call 1930 · bank" })).toHaveAttribute("href", "tel:1930");
  await expect(page.getByText("Report suspected fraud through Chakshu within 30 days.")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(reportingOpener).toBeFocused();
  await expect(page.getByText("type=password", { exact: true })).toBeVisible();
  expect(await page.locator(".capture-image").evaluate((image: HTMLImageElement) => image.naturalWidth)).toBeGreaterThan(100);
  expect(await page.locator(".action-bar").evaluate((element) => element.nextElementSibling?.querySelector(".capture-frame") !== null)).toBe(true);
  await page.screenshot({ path: "/tmp/byt-redesign-desktop.png", fullPage: true });

  await page.getByRole("button", { name: "Enlarge screenshot" }).click();
  const closeTarget = await page.getByRole("button", { name: "Close" }).boundingBox();
  expect(closeTarget!.width).toBeGreaterThanOrEqual(44);
  expect(closeTarget!.height).toBeGreaterThanOrEqual(44);
  await page.getByRole("button", { name: "Close" }).click();

  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.getByRole("button", { name: "Share inspection brief" }).click();
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  expect(copied).toContain(evidence.id);
  expect(copied).toContain("Controlled demonstration; not live provider evidence");
  expect(copied).toContain("Geo-cloaking / anti-cloaking: not demonstrated.");

  await context.route("https://cybercrime.gov.in/**", (route) => route.fulfill({ contentType: "text/html", body: "<title>Official resource test double</title>" }));
  await page.getByRole("button", { name: "Reporting options" }).click();
  const popupPromise = context.waitForEvent("page");
  await page.getByRole("link", { name: "Cybercrime portal" }).click();
  const popup = await popupPromise;
  await expect(popup).toHaveTitle("Official resource test double");
  await popup.close();
  await page.getByRole("button", { name: "Close reporting options" }).click();

  await page.getByRole("region", { name: "Inspection actions" }).getByRole("button", { name: "New inspection" }).click();
  await expect(page.getByLabel("Suspicious URL")).toBeFocused();
  await expect(page.locator(".workspace-shell")).toHaveCount(0);
});

test("real Python partial evidence promotes mobile gaps, keeps actions near summary, and retains findings", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  const urlTarget = await page.getByLabel("Suspicious URL").boundingBox();
  expect(urlTarget!.width).toBeGreaterThanOrEqual(44);
  expect(urlTarget!.height).toBeGreaterThanOrEqual(44);
  const footerTarget = await page.getByRole("link", { name: "India cybercrime resource" }).boundingBox();
  expect(footerTarget!.width).toBeGreaterThanOrEqual(44);
  expect(footerTarget!.height).toBeGreaterThanOrEqual(44);
  await inspect(page, "https://example.com/partial");
  await expect(page.getByRole("heading", { name: "Some evidence is missing.", level: 1 })).toBeFocused();
  await expect(page.getByText("Evidence needs attention")).toBeVisible();
  await expect(page.getByText("Unavailable: location evidence.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Location unconfirmed" })).toBeVisible();
  await expect(page.getByText("type=password", { exact: true })).toBeVisible();
  await expect(page.locator(".capture-image")).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  const actions = await page.locator(".action-bar").boundingBox();
  expect(actions!.y + actions!.height).toBeLessThanOrEqual(844);
  await page.screenshot({ path: "/tmp/byt-redesign-mobile.png", fullPage: true });
});

test("real Python unavailable evidence omits all empty evidence panels", async ({ page }) => {
  await page.goto("/");
  await inspect(page, "https://example.com/unavailable");
  await expect(page.getByRole("heading", { name: "Inspection unavailable", level: 1 })).toBeFocused();
  await expect(page.getByText("Capture unavailable in this controlled demonstration")).toBeVisible();
  await expect(page.getByText("Form extraction not performed")).toBeVisible();
  await expect(page.locator(".capture-frame")).toHaveCount(0);
  await expect(page.locator(".field-observations")).toHaveCount(0);
  await expect(page.locator(".location-evidence")).toHaveCount(0);
  await expect(page.locator(".evidence-gaps")).toHaveCount(0);
  await expect(page.locator(".action-bar")).toBeVisible();
});

test("real Python upstream validation errors remain explicit failures", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Suspicious URL").fill("https://localhost/captured");
  await page.getByRole("button", { name: "Inspect URL" }).click();
  await expect(page.getByRole("alert")).toContainText("The inspection service returned HTTP 422. No result was accepted.");
  await expect(page.locator(".workspace-shell")).toHaveCount(0);
});

test("real inspection streams typed UI and restores its persisted record without another inspection", async ({ page }) => {
  const inspectionRequests: string[] = [];
  page.on("request", (request) => {
    if (request.url().endsWith("/api/inspect") && request.method() === "POST") inspectionRequests.push(request.url());
  });
  await page.route("**/api/compose", async (route) => {
    const { inspection } = route.request().postDataJSON();
    await route.fulfill({
      status: 200,
      contentType: streamingContentType,
      body: compositionSSE(openUIProgram(inspection.id), inspection.id),
    });
  });
  await page.goto("/");
  const evidence = await inspect(page, "https://example.com/captured");
  await expect(page.getByText("OpenUI streamed workspace")).toBeVisible();
  await expect(page.locator('[data-runtime-streaming="complete"]')).toBeAttached();
  await expect(page.locator(`[data-persisted-record="${evidence.id}"]`)).toBeAttached();
  await expect(page.getByRole("heading", { name: "This page asks for sensitive details.", level: 1 })).toBeVisible();
  await expect(page.locator(".openui-mismatch")).toHaveCount(0);
  await page.getByText("Record, provenance & technical details").click();
  await expect(page.getByText("Persisted inspection loaded. No new inspection was requested.")).toBeVisible();
  await expect(page.getByText("Composition model")).toBeVisible();
  await expect(page.locator(".record-content").getByText(evidence.id, { exact: true })).toBeVisible();
  expect(inspectionRequests).toHaveLength(1);
});

