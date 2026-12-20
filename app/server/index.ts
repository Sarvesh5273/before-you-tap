import { existsSync } from "node:fs";
import { createApplication } from "./app.js";

if (existsSync(".env")) process.loadEnvFile(".env");

const port = Number.parseInt(process.env.PORT ?? "3001", 10);
const app = createApplication();
const server = app.listen(port, "127.0.0.1", () => {
  console.log(`Before You Tap application server listening on http://127.0.0.1:${port}`);
});

function shutdown() {
  server.close(() => process.exit(0));
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
