import {
  chromium,
  expect,
  firefox,
  test as baseTest,
  webkit,
  type Browser,
} from "@playwright/test";

const launchers = { chromium, firefox, webkit } as const;

/**
 * Shared test fixture for the deterministic journeys / website / nfr12
 * suites: a fresh browser process per test (PAND-85).
 *
 * Root cause (PAND-85, corrected after CI run 49119054577): the
 * Firefox build shipped with Playwright 1.65.2 (firefox r1572) crashes
 * its content process when Playwright's world and the page's world
 * both read an element's `ariaLabelledByElements` — Playwright for
 * `getByRole({name})`/`getByLabel` lookups and polling waits, axe
 * in-page for its name-computing rules (Mozilla bug 2090055,
 * microsoft/playwright#43967). Serialising the leg, a fresh browser
 * per test, and a fresh browser per leg all still crashed, which
 * ruled out worker/browser-process accumulation; the minimal repro
 * (region found by name, then an in-page read or axe analyze)
 * crashed 3/3 on r1572 and passes on r1586. The fix is the upgrade
 * to Playwright 1.66.0 (firefox r1586, fix present from r1575); the
 * isolation here is retained as structural isolation. Every test
 * (at most 8 axe legs) runs in its own browser process, launched
 * and closed around the test; the journeys matrix goes one step
 * further for Firefox — a fresh browser per leg inside
 * certifyFirefoxMatrix. This is structural
 * isolation, not a retry: retries stay bounded exactly as configured
 * (one project retry on Firefox journeys, one crashed-page swap in
 * certifyMatrix) and a crash in a fresh browser still fails.
 *
 * Scope: only the specs importing this module (journeys, website,
 * nfr12) opt in. The live-stack spec keeps the built-in
 * worker-scoped browser by design (it drives one real stack).
 * Chromium/WebKit launch fresh per test through the same fixture;
 * their behaviour is unchanged apart from process isolation.
 * `--headed` is honoured for local debugging; CI is headless.
 */
export const test = baseTest.extend<{ browser: Browser }>({
  browser: async ({ browserName }, use) => {
    const browser = await launchers[browserName].launch({
      headless: !process.argv.includes("--headed"),
    });
    await use(browser);
    await browser.close().catch(() => undefined);
  },
});

export { expect };
