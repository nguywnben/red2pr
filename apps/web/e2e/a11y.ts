import AxeBuilder from "@axe-core/playwright";
import { expect, type Page } from "@playwright/test";

/**
 * Shared WCAG 2.2 AA certification helpers for the Playwright suites
 * (PAND-23). Every journey asserts: zero critical/serious axe violations
 * for the WCAG 2a/2aa/21a/21aa/22aa tag set, zero console/page errors, and
 * zero horizontal overflow at the active viewport.
 */
export const WCAG_TAGS = [
  "wcag2a",
  "wcag2aa",
  "wcag21a",
  "wcag21aa",
  "wcag22aa",
] as const;

export async function expectNoCriticalOrSeriousAxeViolations(
  page: Page,
): Promise<void> {
  const results = await new AxeBuilder({ page })
    .withTags([...WCAG_TAGS])
    .analyze();
  const blocking = results.violations.filter(
    (violation) =>
      violation.impact === "critical" || violation.impact === "serious",
  );
  const summary = blocking
    .map(
      (violation) =>
        `[${violation.impact}] ${violation.id} (${violation.help}): violating nodes -> ${violation.nodes
          .map((node) => node.target.map(String).join(" "))
          .join("; ")}`,
    )
    .join("\n");
  expect(
    blocking,
    `Expected zero critical/serious WCAG 2.2 AA axe violations.\n${summary}`,
  ).toEqual([]);
}

export interface PageErrorCollector {
  readonly consoleErrors: string[];
  readonly pageErrors: string[];
  readonly failedRequests: string[];
}

export interface PageErrorCollectorOptions {
  /**
   * Apply the fixture-transport /events teardown filters (WebKit
   * route-fulfilled stream noise). Defaults to true for fixture specs;
   * the live-stack spec passes false so real-stack SSE failures stay
   * loud (Security Auditor required fix, PAND-43).
   */
  readonly filterEventsTeardown?: boolean;
}

export function attachPageErrorCollector(
  page: Page,
  options: PageErrorCollectorOptions = {},
): PageErrorCollector {
  const filterEventsTeardown = options.filterEventsTeardown ?? true;
  const collector: PageErrorCollector = {
    consoleErrors: [],
    pageErrors: [],
    failedRequests: [],
  };
  page.on("console", (message) => {
    if (message.type() !== "error") {
      return;
    }
    const text = message.text();
    // Chromium logs every HTTP-failure resource load to the console. An
    // anonymous session probe (`GET /api/v1/me` -> 401 before login, and
    // the matching setup-state read) is expected protocol, handled by the
    // app, not an application console error. Filter only that exact
    // probe by URL; every other console error still fails the journey.
    const locationUrl = message.location().url;
    if (
      text.includes("401 (Unauthorized)") &&
      (locationUrl.endsWith("/api/v1/me") ||
        locationUrl.endsWith("/api/v1/setup"))
    ) {
      return;
    }
    collector.consoleErrors.push(text);
  });
  page.on("pageerror", (error) => {
    const message = error.message;
    // WebKit reports the workspace SSE fetch's CORS-class failure as a
    // pageerror ("Fetch API cannot load .../events due to access control
    // checks") even though the app catches the rejection and reconnects
    // (useWorkspaceSse catch -> offline + backoff). Recorded fixture
    // responses all carry Access-Control-Allow-Origin/Credentials; this
    // is a WebKit reporting quirk on route-fulfilled streams during
    // reload teardown, not an uncaught app error (PAND-43 WebKit leg).
    // Filter only that exact /events access-control message.
    if (
      filterEventsTeardown &&
      (message.includes("/events due to access control checks") ||
        message.includes("/events%20due%20to%20access%20control%20checks"))
    ) {
      return;
    }
    collector.pageErrors.push(message);
  });
  page.on("requestfailed", (request) => {
    const url = request.url();
    if (url.endsWith("/favicon.ico")) {
      return;
    }
    // ERR_ABORTED means the client itself cancelled the request:
    // reload mid-SSE-stream, React Query cancelling a stale analytics
    // fetch on navigation, component unmount. Expected transport
    // teardown, not an application failure. Real network failures
    // (ERR_CONNECTION_REFUSED, DNS, timeouts) still fail the journey.
    const errorText = String(request.failure()?.errorText ?? "");
    // Client-cancelled requests (reload/navigation teardown, lazy-image
    // abort in Firefox: NS_ERROR_ABORT) are expected transport teardown,
    // not application failures. Real network failures (connection
    // refused, DNS, timeouts) still fail the journey.
    if (errorText.toLowerCase().includes("abort")) {
      return;
    }
    // Same WebKit fixture-transport quirk as the pageerror filter above:
    // a route-fulfilled /events fetch torn down during reload reports an
    // access-control failure here while the app reconnects by design.
    const lowerError = errorText.toLowerCase();
    if (
      filterEventsTeardown &&
      url.includes("/events") &&
      (errorText === "" ||
        lowerError.includes("access control") ||
        lowerError.includes("abort") ||
        lowerError.includes("cancel"))
    ) {
      return;
    }
    collector.failedRequests.push(`${request.method()} ${url}`);
  });
  return collector;
}

export function expectNoPageErrors(collector: PageErrorCollector): void {
  expect(collector.pageErrors, "Uncaught page errors").toEqual([]);
  expect(collector.consoleErrors, "Console errors").toEqual([]);
  expect(collector.failedRequests, "Failed network requests").toEqual([]);
}

export async function expectNoHorizontalOverflow(page: Page): Promise<void> {
  const metrics = await page.evaluate(() => ({
    documentScrollWidth: document.documentElement.scrollWidth,
    bodyScrollWidth: document.body?.scrollWidth ?? 0,
    innerWidth: window.innerWidth,
  }));
  expect(
    metrics.documentScrollWidth,
    `Horizontal overflow: document scrollWidth ${String(metrics.documentScrollWidth)} > viewport ${String(metrics.innerWidth)}`,
  ).toBeLessThanOrEqual(metrics.innerWidth + 1);
  expect(
    metrics.bodyScrollWidth,
    `Horizontal overflow: body scrollWidth ${String(metrics.bodyScrollWidth)} > viewport ${String(metrics.innerWidth)}`,
  ).toBeLessThanOrEqual(metrics.innerWidth + 1);
}

/** Runs the full certification battery at the page's current theme/viewport. */
export async function expectAccessiblePage(
  page: Page,
  collector: PageErrorCollector,
): Promise<void> {
  await expectNoCriticalOrSeriousAxeViolations(page);
  await expectNoHorizontalOverflow(page);
  expectNoPageErrors(collector);
}
