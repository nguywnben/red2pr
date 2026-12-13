import { defineConfig } from "@playwright/test";
import { createServer } from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

const configDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(configDir, "..", "..");
const websiteDir = path.join(repoRoot, "website");
const liveStateFile = path.join(configDir, "test-results", "live-stack-state.json");

function pickFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address !== null ? address.port : 0;
      server.close(() => resolve(port));
    });
  });
}

/**
 * Browser E2E + WCAG 2.2 AA certification suites (PAND-23).
 *
 * Suites (select with RED2PR_E2E_SUITE, default "all"):
 * - "journeys": built apps/web SPA preview + website preview (deterministic
 *   network-fixture journeys, see e2e/fixtures.ts and e2e/README.md).
 * - "live": real single-origin stack via scripts/dev_stack.py
 *   (e2e/live-stack-launcher.mjs) — no fixtures, no mocks.
 * - "all": every webServer + project.
 */
const suite = process.env.RED2PR_E2E_SUITE ?? "all";
if (suite !== "all" && suite !== "journeys" && suite !== "live") {
  throw new Error(
    `Unknown RED2PR_E2E_SUITE=${JSON.stringify(suite)}; expected "all", "journeys", or "live".`,
  );
}
const includeJourneys = suite === "all" || suite === "journeys";
const includeLive = suite === "all" || suite === "live";

// Browser engine for the deterministic journeys/website suites, selected
// by CI matrix (S7B). Default chromium preserves local behaviour; the
// live-stack project always runs on the default chromium engine.
const e2eBrowser = (process.env.RED2PR_E2E_BROWSER ?? "chromium") as
  | "chromium"
  | "firefox"
  | "webkit";
if (e2eBrowser !== "chromium" && e2eBrowser !== "firefox" && e2eBrowser !== "webkit") {
  throw new Error(
    `Unknown RED2PR_E2E_BROWSER=${JSON.stringify(e2eBrowser)}; expected "chromium", "firefox", or "webkit".`,
  );
}

// Stable preview ports: workers re-import this config in separate
// processes, so dynamically picked ports would differ between the process
// that starts webServer and the workers that receive baseURL. Defaults use
// uncommon loopback ports (the conventional 4173/4180 may belong to other
// local dev servers); override with RED2PR_E2E_WEB_PORT /
// RED2PR_E2E_WEBSITE_PORT when needed. The live-stack port stays dynamic
// because only the main process uses it (webServer readiness + launcher
// env); the spec learns the real base URL from the launcher state file.
function envPort(name: string, fallback: number): number {
  const raw = process.env[name];
  const parsed = raw === undefined ? fallback : Number(raw);
  if (!Number.isInteger(parsed) || parsed <= 0 || parsed > 65535) {
    throw new Error(`${name} must be a valid TCP port, got ${JSON.stringify(raw)}.`);
  }
  return parsed;
}
const webPort = envPort("RED2PR_E2E_WEB_PORT", 44273);
const websitePort = envPort("RED2PR_E2E_WEBSITE_PORT", 44280);
const livePort = await pickFreePort();

const webServer = [];
  if (includeJourneys) {
    webServer.push(
      {
        command: `pnpm exec vite preview --host 127.0.0.1 --port ${String(webPort)} --strictPort`,
        cwd: configDir,
        url: `http://127.0.0.1:${String(webPort)}`,
        timeout: 60_000,
        reuseExistingServer: false,
      },
      {
        command: `pnpm exec vite preview --host 127.0.0.1 --port ${String(websitePort)} --strictPort`,
        cwd: websiteDir,
        url: `http://127.0.0.1:${String(websitePort)}`,
        timeout: 60_000,
        reuseExistingServer: false,
      },
    );
  }
  if (includeLive) {
    webServer.push({
      command: "node e2e/live-stack-launcher.mjs",
      cwd: configDir,
      url: `http://127.0.0.1:${String(livePort)}/api/v1/system/health`,
      timeout: 240_000,
      reuseExistingServer: false,
      env: {
        RED2PR_E2E_LIVE_PORT: String(livePort),
        RED2PR_E2E_LIVE_STATE_FILE: liveStateFile,
      },
    });
  }

  const projects = [];
  if (includeJourneys) {
    projects.push(
      {
        name: "journeys",
        testMatch: /journeys-a11y\.spec\.ts/,
        // PAND-85 root cause (CI runs 49105667547, 49073029893,
        // 49050573100 + trace artifacts): Firefox content processes
        // crash inside axe's runPartial traversal only, late in the
        // suite, on a moving target test, then stick to the affected
        // long-lived worker browser (fresh pages/contexts in it crash
        // too). Serialising the leg (workers: 1, below) was NOT
        // sufficient: run 49115412255 still crashed sticky after 17
        // clean journeys, account on its first leg. Accumulation
        // inside one browser process re-injecting axe per leg is the
        // mechanism, so e2e/test.ts launches a fresh browser per
        // test for these suites, on top of the serial leg — and
        // that still crashed within-test at mobile/zoom legs
        // (run 49117372750), so the journeys matrix additionally
        // isolates every Firefox leg in its own browser
        // (certifyFirefoxMatrix). Exactly one project
        // retry remains, on top of certifyMatrix's single
        // crashed-page swap; a crash in a fresh browser still fails.
        // Deterministic axe failures fail every attempt; crashes are
        // counted in the run evidence.
        retries: e2eBrowser === "firefox" ? 1 : 0,
        use: { baseURL: `http://127.0.0.1:${String(webPort)}`, browserName: e2eBrowser },
      },
      {
        name: "website",
        testMatch: /website-a11y\.spec\.ts/,
        use: { baseURL: `http://127.0.0.1:${String(websitePort)}`, browserName: e2eBrowser },
      },
      {
        // NFR-12 real-browser budgets (PAND-43): 50k viewer + throttled
        // overview. Runs on the matrix engine; the throttled leg skips
        // itself off-Chromium inside the spec.
        name: "nfr12",
        testMatch: /nfr12\.spec\.ts/,
        use: { baseURL: `http://127.0.0.1:${String(webPort)}`, browserName: e2eBrowser },
      },
    );
  }
  if (includeLive) {
    projects.push({
      name: "live-stack",
      testMatch: /live-stack\.spec\.ts|oidc-pkce\.spec\.ts/,
      workers: 1,
    });
  }

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  // PAND-85: the Firefox CI leg is serial (one worker). Two parallel
  // Firefox workers on the 4-vCPU runner contend CPU/memory while
  // each re-injects axe-core per matrix leg, and the affected
  // worker's browser process then crashes repeatedly inside
  // axe.runPartial (see journeys project comment). Chromium/WebKit
  // keep two workers; local non-CI runs keep the Playwright default.
  workers: process.env.CI ? (e2eBrowser === "firefox" ? 1 : 2) : undefined,
  retries: 0,
  timeout: 180_000,
  expect: { timeout: 15_000 },
  reporter: process.env.CI
    ? [["list"], ["html", { open: "never" }]]
    : "list",
  use: {
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects,
  webServer,
});
