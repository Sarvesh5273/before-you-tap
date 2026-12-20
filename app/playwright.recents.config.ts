import { defineConfig } from "@playwright/test";

const appPort = Number(process.env.APP_PORT ?? 3101);
const inspectionPort = Number(process.env.INSPECTION_PORT ?? 8787);
const gatewayPort = Number(process.env.GATEWAY_PORT ?? 8790);
const appOrigin = `http://127.0.0.1:${appPort}`;
const inspectionOrigin = `http://127.0.0.1:${inspectionPort}`;
const gatewayOrigin = `http://127.0.0.1:${gatewayPort}`;

export default defineConfig({
  testDir: "./browser-tests",
  testMatch: "recents.spec.ts",
  fullyParallel: false,
  workers: 1,
  timeout: 30_000,
  outputDir: "recents-test-results",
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
      command: "python3 -m inspection",
      cwd: "..",
      url: `${inspectionOrigin}/health`,
      reuseExistingServer: true,
      timeout: 10_000,
    },
    {
      command: "node browser-tests/gateway-fixture.mjs",
      url: `${gatewayOrigin}/health`,
      reuseExistingServer: false,
      timeout: 10_000,
      env: { GATEWAY_PORT: String(gatewayPort) },
    },
    {
      command: "npm start",
      url: `${appOrigin}/api/health`,
      reuseExistingServer: true,
      timeout: 15_000,
      env: { NODE_ENV: "production", PORT: String(appPort), INSPECTION_SERVICE_URL: inspectionOrigin, OPENUI_BASE_URL: `${gatewayOrigin}/v1`, THESYS_API_KEY: "loopback-test-key" },
    },
  ],
});
