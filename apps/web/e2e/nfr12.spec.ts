import { expect, test } from "@playwright/test";
import {
  attachPageErrorCollector,
  expectNoPageErrors,
} from "./a11y";
import {
  E2E_WORKSPACE_SLUG,
  expectNoUnhandledJourneyApi,
  installJourneyApi,
} from "./fixtures";

/**
 * NFR-12 real-browser performance certification (PAND-43, R-10):
 * - 50,000-line job-log viewer renders (first virtualized rows) within
 *   2s of the pipelines page becoming visible, with a bounded DOM
 *   (never 50k row nodes).
 * - Workspace overview reaches visible content within 3s under a
 *   Chromium CDP network profile of 4 Mbps / 150ms RTT (Chromium leg
 *   only; CDP has no Firefox/WebKit equivalent, so other engines skip
 *   the throttled leg rather than fake the measurement).
 */

const LOG_LINES = 50_000;
const LOG_RENDER_BUDGET_MS = 2_000;
const OVERVIEW_THROTTLED_BUDGET_MS = 3_000;
/** Bounded DOM: virtualizer viewport + overscan stays far below this. */
const MAX_RENDERED_LOG_ROWS = 200;

test("50k-line log viewer renders within 2s with bounded DOM (NFR-12)", async ({
  page,
}) => {
  const collector = attachPageErrorCollector(page);
  const recorder = await installJourneyApi(page, { jobLogLines: LOG_LINES });
  await page.goto(`/w/${E2E_WORKSPACE_SLUG}/pipelines`);
  await expect(page.getByTestId("pipelines-page")).toBeVisible();
  // NFR-12 budgets viewer responsiveness (data-ready -> rendered rows),
  // matching the component-level T-UI-01-N definition. The clock starts
  // when the fixture delivers the 50k-line log payload (data-ready),
  // not at navigation (SPA boot is not viewer work) and not merely at
  // page-visible (which could precede delivery).
  await expect
    .poll(() => recorder.jobLogDeliveredAt, { timeout: LOG_RENDER_BUDGET_MS })
    .toBeGreaterThan(0);
  const started = recorder.jobLogDeliveredAt ?? Date.now();
  await expect(page.getByText(/Showing lines .* of 50000/i)).toBeVisible({
    timeout: LOG_RENDER_BUDGET_MS,
  });
  const elapsed = Date.now() - started;
  expect(
    elapsed,
    `50k-line log viewer took ${elapsed}ms (> ${LOG_RENDER_BUDGET_MS}ms budget)`,
  ).toBeLessThanOrEqual(LOG_RENDER_BUDGET_MS);

  const renderedRows = await page.locator("[data-log-line]").count();
  expect(renderedRows).toBeGreaterThan(0);
  expect(
    renderedRows,
    `virtualized viewer rendered ${renderedRows} DOM rows for ${LOG_LINES} lines (must stay bounded)`,
  ).toBeLessThan(MAX_RENDERED_LOG_ROWS);
  expectNoUnhandledJourneyApi(recorder);
  expectNoPageErrors(collector);
});

test("overview renders within 3s at 4Mbps/150ms (NFR-12, Chromium)", async ({
  page,
}, testInfo) => {
  test.skip(
    testInfo.project.use.browserName !== "chromium",
    "CDP network throttling is Chromium-only",
  );
  const collector = attachPageErrorCollector(page);
  const recorder = await installJourneyApi(page);
  // Caveat: CDP throttling delays real network assets (bundle/CSS);
  // Playwright route-fulfilled API fixtures are delivered locally and
  // are effectively unthrottled, so this budgets the throttled shell +
  // asset download path. A real-stack throttled variant is an S8 item.
  const client = await page.context().newCDPSession(page);
  await client.send("Network.enable");
  await client.send("Network.setCacheDisabled", { cacheDisabled: true });
  await client.send("Network.emulateNetworkConditions", {
    offline: false,
    latency: 150,
    downloadThroughput: (4 * 1024 * 1024) / 8,
    uploadThroughput: (4 * 1024 * 1024) / 8,
  });
  try {
    const started = Date.now();
    await page.goto(`/w/${E2E_WORKSPACE_SLUG}/overview`);
    await expect(page.getByTestId("overview-page")).toBeVisible({
      timeout: OVERVIEW_THROTTLED_BUDGET_MS,
    });
    await expect(
      page.getByRole("heading", { name: "Workspace overview" }),
    ).toBeVisible({ timeout: OVERVIEW_THROTTLED_BUDGET_MS });
    // Measure actual overview hydration, not just the static shell:
    // the analytics funnel and cost ledger only render once the
    // operational data widgets have loaded.
    await expect(
      page.getByRole("heading", { name: "Repair funnel", exact: true }),
    ).toBeVisible({ timeout: OVERVIEW_THROTTLED_BUDGET_MS });
    await expect(
      page.getByRole("heading", { name: "Cost ledger and outcomes" }),
    ).toBeVisible({ timeout: OVERVIEW_THROTTLED_BUDGET_MS });
    await expect(page.getByText(/authorized repositories/i).first()).toBeVisible({
      timeout: OVERVIEW_THROTTLED_BUDGET_MS,
    });
    const elapsed = Date.now() - started;
    expect(
      elapsed,
      `throttled overview took ${elapsed}ms (> ${OVERVIEW_THROTTLED_BUDGET_MS}ms budget)`,
    ).toBeLessThanOrEqual(OVERVIEW_THROTTLED_BUDGET_MS);
  } finally {
    await client
      .send("Network.emulateNetworkConditions", {
        offline: false,
        latency: 0,
        downloadThroughput: -1,
        uploadThroughput: -1,
      })
      .catch(() => undefined);
  }
  expectNoUnhandledJourneyApi(recorder);
  expectNoPageErrors(collector);
});
