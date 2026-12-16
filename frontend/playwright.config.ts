import { defineConfig, devices } from "@playwright/test";
import { randomBytes } from "node:crypto";
import os from "node:os";
import path from "node:path";

/**
 * End-to-end tests run the real API (uvicorn) on a fresh SQLite file and the Vite dev server.
 * AI review uses the scripted mock provider: no API key, no network. The API never runs repository
 * code outside Docker, so the e2e scan uses lint and security tools only.
 */
const backendDir = path.resolve(import.meta.dirname, "../backend");
const samples = path.resolve(import.meta.dirname, "../sample_repos");
const python =
  process.env.E2E_PYTHON ??
  path.join(backendDir, ".venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python");
export const API_TOKEN = process.env.E2E_API_TOKEN ?? randomBytes(16).toString("hex");
export const SHOPCART = path.join(samples, "shopcart");
process.env.E2E_API_TOKEN = API_TOKEN; // shared with the test workers
process.env.E2E_SHOPCART = SHOPCART;

const db = path.join(os.tmpdir(), `revagent-e2e-${randomBytes(4).toString("hex")}.db`).replaceAll("\\", "/");

export default defineConfig({
  testDir: "./e2e",
  timeout: 90_000,
  expect: { timeout: 20_000 },
  fullyParallel: false,
  workers: 1,
  reporter: [["list"]],
  use: { baseURL: "http://localhost:5173", trace: "retain-on-failure", acceptDownloads: true },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } }, grepInvert: /@mobile/ },
    { name: "mobile", use: { ...devices["Pixel 7"] }, grep: /@mobile/ },
  ],
  webServer: [
    {
      command: `"${python}" -m uvicorn revagent.api:app --port 8000`,
      cwd: backendDir,
      url: "http://localhost:8000/api/v1/health",
      env: {
        REVAGENT_DB_URL: `sqlite:///${db}`,
        API_TOKEN,
        ALLOWED_REPO_ROOTS: JSON.stringify([samples]),
        AI_PROVIDER: "mock",
        MOCK_AI_SCRIPT: path.join(samples, "shopcart.mock-ai.json"),
        SANDBOX: "local",
      },
      reuseExistingServer: false,
      timeout: 120_000,
    },
    {
      command: "npm run dev -- --strictPort",
      url: "http://localhost:5173",
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
