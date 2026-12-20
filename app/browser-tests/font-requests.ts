import { expect, test, type Page } from "@playwright/test";

const externalFontRequests = new WeakMap<Page, string[]>();

export function enforceLocalFonts() {
  test.beforeEach(({ page }) => {
    const requests: string[] = [];
    externalFontRequests.set(page, requests);
    page.on("request", (request) => {
      const url = new URL(request.url());
      const offHost = url.hostname !== "127.0.0.1" && url.hostname !== "localhost";
      if (offHost && (/\.(?:woff2?|ttf|otf)$/i.test(url.pathname) || /fonts\.(?:googleapis|gstatic)\.com/.test(url.hostname))) {
        requests.push(request.url());
      }
    });
  });

  test.afterEach(({ page }) => {
    expect(externalFontRequests.get(page) ?? []).toEqual([]);
  });
}
