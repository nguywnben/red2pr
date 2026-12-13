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
 * Root-cause evidence: Firefox content processes crash inside axe's
 * runPartial traversal, and the damage is sticky to one long-lived
 * browser process. Two parallel workers crashed late in the suite
 * (CI runs 49105667547 / 49073029893 / 49050573100); running the
 * Firefox leg serially still crashed (run 49115412255: after 17 clean
 * journeys the single worker's browser crashed notifications at the
 * mobile leg, security at tablet/mobile/zoom legs, and account on
 * its very first leg with 0 successful axe runs — fresh pages and
 * fresh contexts in the same browser did not recover). Accumulation
 * inside one browser process re-injecting axe-core per matrix leg is
 * therefore the mechanism, and the isolation boundary is the test:
 * every test (at most 8 axe legs) now runs in its own browser
 * process, launched and closed around the test. (The journeys
 * matrix goes one step further for Firefox — a fresh browser per
 * leg inside certifyFirefoxMatrix — because per-test isolation
 * still crashed within a test at mobile/zoom legs, run
 * 49117372750.) This is structural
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
