import { expect, test, type Page } from "@playwright/test";
import { enforceLocalFonts } from "./font-requests";

enforceLocalFonts();

async function inspect(page: Page, url: string) {
  const responsePromise = page.waitForResponse((response) => response.url().endsWith("/api/inspect") && response.request().method() === "POST");
  await page.getByLabel("Suspicious URL").fill(url);
  await page.getByRole("button", { name: "Inspect URL" }).click();
  const response = await responsePromise;
  expect(response.status()).toBe(200);
  return response.json();
}

test("session recents restore saved UI without duplicate work and report cache misses", async ({ page }) => {
  let inspectionPosts = 0;
  let compositionPosts = 0;
  page.on("request", (request) => {
    if (request.url().endsWith("/api/inspect") && request.method() === "POST") inspectionPosts += 1;
    if (request.url().endsWith("/api/compose") && request.method() === "POST") compositionPosts += 1;
  });
  await page.goto("/");
  const health = await page.request.get("/api/health");
  expect((await health.json()).openUIConfigured).toBe(true);
  const evidence = await inspect(page, "https://example.com/captured");
  await expect(page.locator('[data-runtime-streaming="complete"]')).toBeAttached();
  await expect(page.locator(`[data-persisted-record="${evidence.id}"]`)).toBeAttached();
  expect(inspectionPosts).toBe(1);
  expect(compositionPosts).toBe(1);
  await page.getByRole("button", { name: "New inspection" }).first().click();
  await expect(page.locator(".session-recents--landing")).toBeVisible();
  const metadata = await page.evaluate(() => JSON.parse(sessionStorage.getItem("before-you-tap:recents:v1")!));
  expect(metadata).toHaveLength(1);
  expect(Object.keys(metadata[0]).sort()).toEqual(["hasComposition", "id", "isControlledDemo", "observedAt", "requestedUrl", "status"]);
  expect(metadata[0].hasComposition).toBe(true);
  expect(JSON.stringify(metadata)).not.toContain("screenshotDataUrl");
  await page.screenshot({ path: "/tmp/byt-recents.png", fullPage: true });

  const savedResponse = page.waitForResponse((response) => response.url().endsWith(`/api/inspections/${evidence.id}`));
  await page.locator(".session-recents--landing button").first().click();
  const bundle = await (await savedResponse).json();
  expect(bundle.composition.response).toContain("PersistedInspection(persisted.id)");
  await expect(page.getByRole("heading", { name: "This page asks for sensitive details.", level: 1 })).toBeVisible();
  await expect(page.getByText("Restored the saved evidence and OpenUI layout. No new inspection or composition was run.")).toBeVisible();
  await expect(page.locator('[data-runtime-streaming="complete"]')).toBeAttached();
  expect(inspectionPosts).toBe(1);
  expect(compositionPosts).toBe(1);

  await page.getByRole("button", { name: "New inspection" }).first().click();
  await page.evaluate(() => {
    const current = JSON.parse(sessionStorage.getItem("before-you-tap:recents:v1") || "[]");
    current.unshift({ id: "expired", requestedUrl: "https://expired.test/", status: "partial_evidence", isControlledDemo: true, observedAt: null, hasComposition: false });
    sessionStorage.setItem("before-you-tap:recents:v1", JSON.stringify(current));
  });
  await page.reload();
  const missingResponse = page.waitForResponse((response) => response.url().endsWith("/api/inspections/expired"));
  await page.locator(".session-recents--landing button").first().click();
  expect((await missingResponse).status()).toBe(404);
  await expect(page.getByRole("alert")).toContainText("This inspection is no longer in this server's session cache. No new inspection or composition was started.");
  expect(inspectionPosts).toBe(1);
  expect(compositionPosts).toBe(1);
});
