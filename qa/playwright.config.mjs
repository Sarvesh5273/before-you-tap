import { fileURLToPath } from "node:url";
import path from "node:path";
import { defineConfig } from "../app/node_modules/@playwright/test/index.mjs";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const app = path.join(root, "app");

export default defineConfig({
  testDir: path.join(app, "browser-tests"),
  testMatch: "workspace.spec.ts",
  outputDir: path.join(root, "qa", "test-results"),
  fullyParallel: false,
  workers: 1,
  timeout: 30_000,
  reporter: "list",
  use: {
    baseURL: "http://127.0.0.1:13001",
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
      command: `node ${JSON.stringify(path.join(root, "qa", "browser_fixture_server.mjs"))}`,
      url: "http://127.0.0.1:18787/api/health",
      reuseExistingServer: false,
      timeout: 10_000,
    },
    {
      command: `npm --prefix ${JSON.stringify(app)} start`,
      url: "http://127.0.0.1:13001/api/health",
      reuseExistingServer: false,
      timeout: 15_000,
      env: {
        ...process.env,
        NODE_ENV: "production",
        PORT: "13001",
        INSPECTION_SERVICE_URL: "http://127.0.0.1:18787",
        THESYS_API_KEY: "",
      },
    },
  ],
});
