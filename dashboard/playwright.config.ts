import { defineConfig } from "@playwright/test";

// Needs the Compose stack to be running. Uses the Chrome that is installed.
export default defineConfig({
  testDir: "e2e",
  workers: 1, // the tests share one server, and one test changes its rules
  timeout: 30_000,
  use: {
    baseURL: process.env.FIREWALLAGENT_URL ?? "http://127.0.0.1:8000",
    channel: "chrome",
    viewport: { width: 1360, height: 900 },
    screenshot: "only-on-failure",
  },
});
