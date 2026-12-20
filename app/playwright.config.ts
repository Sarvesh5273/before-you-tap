import { defineConfig } from "@playwright/test";

const appPort = Number(process.env.APP_PORT ?? 3001);
const inspectionPort = Number(process.env.INSPECTION_PORT ?? 8787);
const appOrigin = `http://127.0.0.1:${appPort}`;
const inspectionOrigin = `http://127.0.0.1:${inspectionPort}`;

export default defineConfig({
  testDir: "./browser-tests",
  testMatch: "workspace.spec.ts",
  fullyParallel: false,
  workers: 1,
  timeout: 30_000,
  use: {
    baseURL: appOrigin,
    browserName: "chromium",
    headless: true,
    launchOptions: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
      ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH }
      : {},
    viewport: { width: 1440, height: 1050 },
    trace: "retain-on-failure",
  },
  webServer: [
    {
      command: "node browser-tests/fixture-server.mjs",
      url: `${inspectionOrigin}/api/health`,
      reuseExistingServer: false,
      timeout: 10_000,
      env: { INSPECTION_PORT: String(inspectionPort) },
    },
    {
      command: "npm start",
      url: `${appOrigin}/api/health`,
      reuseExistingServer: false,
      timeout: 15_000,
      env: { NODE_ENV: "production", PORT: String(appPort), INSPECTION_SERVICE_URL: inspectionOrigin, THESYS_API_KEY: "" },
    },
  ],
});
