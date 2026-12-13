import type { Page } from "@playwright/test";
import { expect, test } from "./test";
import {
  attachPageErrorCollector,
  expectAccessiblePage,
  type PageErrorCollector,
} from "./a11y";
import {
  E2E_REPO_ID,
  E2E_REPAIR_ID,
  E2E_WORKSPACE_SLUG,
  expectNoUnhandledJourneyApi,
  installJourneyApi,
  type JourneyApiRecorder,
} from "./fixtures";

/**
 * Core user journeys + WCAG 2.2 AA certification against the built SPA
 * (PAND-23, completed to 21/21 screens in PAND-43). Each journey renders
 * in Light and Dark themes at desktop (1280x800), tablet (768x1024),
 * mobile (320x640), and 200%-zoom-of-desktop (640x400 CSS px) viewports
 * and must show zero
 * critical/serious axe violations (wcag2a/2aa/21a/21aa/22aa), zero
 * console/page errors, zero horizontal overflow, and zero unhandled API
 * requests. Backend truth is proven separately by live-stack.spec.ts;
 * see fixtures.ts for the honesty boundary.
 */
const THEME_STORAGE_KEY = "red2pr.theme.mode";
const VIEWPORTS = [
  { name: "desktop", width: 1280, height: 800 },
  { name: "tablet", width: 768, height: 1024 },
  { name: "mobile", width: 320, height: 640 },
  // 200% browser zoom at a 1280px-wide window yields a 640 CSS-px
  // viewport; this leg proves layout/overflow/axe hold under zoom.
  { name: "zoom200", width: 640, height: 400 },
] as const;
const THEMES = ["light", "dark"] as const;

interface JourneyContext {
  collector: PageErrorCollector;
  recorder: JourneyApiRecorder;
  readonly fixtureOptions: Parameters<typeof installJourneyApi>[1];
}

async function startJourney(
  page: Page,
  options: Parameters<typeof installJourneyApi>[1] = {},
): Promise<JourneyContext> {
  const collector = attachPageErrorCollector(page);
  const recorder = await installJourneyApi(page, options);
  // Seed the light default only when unset: this init script runs on
  // every navigation, so an unconditional set would overwrite the dark
  // value certifyMatrix installs before each reload (Code Reviewer
  // catch on PAND-23 PR #9 — the matrix must prove real dark rendering).
  await page.addInitScript(
    (storageKey: string) => {
      if (window.localStorage.getItem(storageKey) === null) {
        window.localStorage.setItem(storageKey, "light");
      }
    },
    THEME_STORAGE_KEY,
  );
  await page.setViewportSize({ width: 1280, height: 800 });
  return { collector, recorder, fixtureOptions: options };
}

/**
 * Firefox matrix with per-leg browser isolation (PAND-85).
 *
 * Evidence chain: two parallel workers crashed sticky (runs
 * 49105667547 / 49073029893 / 49050573100), a serial leg still
 * crashed sticky (49115412255), and a fresh browser per test still
 * crashed within the test at the mobile/zoom legs after 4-7
 * successful axe runs in that browser (49117372750 — overview failed
 * both attempts as test 2). Every crash is Firefox dying inside
 * axe's runPartial evaluate; Chromium/WebKit run the identical
 * matrix clean. The remaining accumulation unit is one leg: each
 * viewport×theme leg below gets a freshly launched browser, its own
 * context/page, fixtures and collector, and exactly one axe scan.
 * A crashed leg browser is discarded and relaunched once (second
 * crash fails the leg) — isolation, not a retry ladder.
 */
async function certifyFirefoxMatrix(
  page: Page,
  journey: JourneyContext,
  ready: (page: Page) => Promise<void>,
): Promise<void> {
  const browserType = page.context().browser()?.browserType();
  if (!browserType) {
    throw new Error("Firefox per-leg isolation requires a browserType");
  }
  const url = page.url();
  const recorders = [journey.recorder];
  for (const viewport of VIEWPORTS) {
    for (const theme of THEMES) {
      for (let attempt = 0; ; attempt += 1) {
        const browser = await browserType.launch({
          headless: !process.argv.includes("--headed"),
        });
        try {
          const context = await browser.newContext({
            viewport: { width: viewport.width, height: viewport.height },
          });
          const legPage = await context.newPage();
          const collector = attachPageErrorCollector(legPage);
          const recorder = await installJourneyApi(legPage, journey.fixtureOptions);
          recorders.push(recorder);
          await legPage.addInitScript(
            (args: { storageKey: string; theme: string }) => {
              window.localStorage.setItem(args.storageKey, args.theme);
            },
            { storageKey: THEME_STORAGE_KEY, theme },
          );
          await legPage.goto(url);
          await ready(legPage);
          await expect(legPage.locator("html")).toHaveAttribute("data-theme", theme);
          await expectAccessiblePage(legPage, collector);
          break;
        } catch (error) {
          if (!String(error).includes("Page crashed") || attempt === 1) {
            throw error;
          }
        } finally {
          await browser.close().catch(() => undefined);
        }
      }
    }
  }
  for (const recorder of recorders) {
    expectNoUnhandledJourneyApi(recorder);
  }
}

async function certifyMatrix(
  page: Page,
  journey: JourneyContext,
  ready: (page: Page) => Promise<void>,
): Promise<void> {
  if (page.context().browser()?.browserType().name() === "firefox") {
    await certifyFirefoxMatrix(page, journey, ready);
    return;
  }
  let current = page;
  for (const viewport of VIEWPORTS) {
    await current.setViewportSize({ width: viewport.width, height: viewport.height });
    for (const theme of THEMES) {
      await current.evaluate(
        (args: { storageKey: string; theme: string }) => {
          window.localStorage.setItem(args.storageKey, args.theme);
        },
        { storageKey: THEME_STORAGE_KEY, theme },
      );
      await current.reload();
      // PAND-85 root cause (CI runs 49105667547, 49073029893,
      // 49050573100; trace artifacts show every crash inside axe's
      // runPartial evaluate, late in the suite, on whichever journey
      // the affected worker reached, and then sticky to that worker's
      // long-lived Firefox browser process — fresh pages in it crash
      // again): accumulation inside one long-lived Firefox browser
      // process re-injecting axe per leg (two parallel workers, a
      // serial leg, and a fresh browser per test all still crashed
      // sticky — runs 49115412255 / 49117372750). Firefox therefore
      // takes the per-leg isolation branch above; this loop serves
      // Chromium/WebKit, keeping one crashed-page swap as below. What remains here is a
      // single crashed-page swap, because a crashed page cannot be
      // scanned at all: swap in a fresh page (same context:
      // storage/viewport carry over), reinstall deterministic
      // fixtures, and re-run ready()+full scan on it (recovery swaps
      // in a fresh collector/recorder bound to the recovery page so
      // its errors and API calls are asserted). Bounded to two
      // attempts per iteration; a second crash fails the leg — this
      // must not become a retry ladder that hides a real crash.
      // The crash can also strike ready() itself, so recovery wraps
      // the whole per-leg sequence.
      for (let attempt = 0; ; attempt += 1) {
        try {
          await ready(current);
          // Prove the requested theme actually rendered before scanning:
          // deferred/mocked theme state must never silently scan light twice.
          await expect(current.locator("html")).toHaveAttribute("data-theme", theme);
          await expectAccessiblePage(current, journey.collector);
          break;
        } catch (error) {
          if (!String(error).includes("Page crashed") || attempt === 1) {
            throw error;
          }
          const url = current.url();
          const recovery = await current.context().newPage();
          await recovery.setViewportSize({
            width: viewport.width,
            height: viewport.height,
          });
          journey.collector = attachPageErrorCollector(recovery);
          journey.recorder = await installJourneyApi(
            recovery,
            journey.fixtureOptions,
          );
          await recovery.goto(url);
          await current.close().catch(() => undefined);
          current = recovery;
        }
      }
    }
  }
  expectNoUnhandledJourneyApi(journey.recorder);
}

async function tabUntilFocused(
  page: Page,
  locator: ReturnType<Page["getByLabel"]>,
): Promise<void> {
  for (let attempt = 0; attempt < 12; attempt += 1) {
    const focused = await locator
      .evaluate((element) => document.activeElement === element)
      .catch(() => false);
    if (focused) {
      return;
    }
    await page.keyboard.press("Tab");
  }
  await expect(locator).toBeFocused();
}

const workspacePath = (suffix: string): string =>
  `/w/${E2E_WORKSPACE_SLUG}/${suffix}`;

// @covers T-UI-01-P, @covers T-NFR-11
test("auth: login journey is keyboard operable and WCAG 2.2 AA clean", async ({
  page,
}) => {
  // The login screen only renders for anonymous sessions (AppRoutes
  // redirects authenticated owners from /login to the workspace).
  const journey = await startJourney(page, { anonymous: true });
  await page.goto("/login");
  await expect(
    page.getByRole("heading", { name: "Sign in to Red2PR" }),
  ).toBeVisible();
  await expect(
    page.getByLabel(/Email or display name/),
  ).toBeVisible();
  await expect(page.getByLabel(/Password/)).toBeVisible();

  await tabUntilFocused(
    page,
    page.getByLabel(/Email or display name/),
  );
  await page.keyboard.type("alice@example.org");
  await expect(
    page.getByLabel(/Email or display name/),
  ).toHaveValue("alice@example.org");

  await certifyMatrix(page, journey, async (page) => {
    await expect(
      page.getByRole("heading", { name: "Sign in to Red2PR" }),
    ).toBeVisible();
  });
});

// PAND-85: this journey previously carried its own
// test.describe.configure({ retries: 2 }) wrapper ("Firefox crash
// retries"), stacking a second retry ladder on the project retry +
// per-leg recovery and masking the worker-contention root cause.
// Removed: the overview journey is now a flat test like every other
// journey, covered only by the single Firefox project retry and the
// one crashed-page swap in certifyMatrix.
test("workspace overview journey is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("overview"));
  await expect(page.getByTestId("overview-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(
      page.getByRole("heading", { name: "Workspace overview" }),
    ).toBeVisible();
    await expect(page.getByText(/authorized repositories/i).first()).toBeVisible();
    await expect(page.getByRole("cell", { name: "ingested" })).toBeVisible();
  });
});

test("repository catalog journey is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("repositories"));
  await expect(page.getByTestId("repositories-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(page.getByText("acme/payments-service").first()).toBeVisible();
  });
});

test("repository policy editor journey is WCAG 2.2 AA clean", async ({
  page,
}) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath(`repositories/${E2E_REPO_ID}`));
  await expect(page.getByTestId("repository-detail-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await page.getByRole("tab", { name: "Policies" }).click();
    await expect(page.getByText(/Workflow Hazard/i)).toBeVisible();
    await expect(page.getByText("Clean", { exact: true }).first()).toBeVisible();
    // Monitor / Approval / Auto-Repair are native-select options (hidden
    // until the select opens); assert the editor offers all three modes.
    await expect(page.locator('option[value="monitor"]')).toHaveCount(1);
    await expect(page.locator('option[value="approval"]')).toHaveCount(1);
    await expect(page.locator('option[value="auto_repair"]')).toHaveCount(1);
  });
});

test("repair detail journey (diff + verification proof) is WCAG 2.2 AA clean", async ({
  page,
}) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath(`repairs/${E2E_REPAIR_ID}`));
  await expect(page.getByTestId("repair-detail-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await page.getByRole("tab", { name: "Diff" }).click();
    await expect(page.getByText("src/calc.py")).toBeVisible();
    await page.getByRole("tab", { name: "Verification" }).click();
    await expect(page.getByText("Baseline reproduction: passed")).toBeVisible();
    await expect(page.getByText("Remote CI check: passed")).toBeVisible();
  });
});

test("draft PR explorer journey is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("prs"));
  await expect(page.getByTestId("pull-requests-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await page.getByRole("button", { name: /published/i }).first().click();
    await expect(
      page.getByRole("list", { name: "Required remote checks" }),
    ).toBeVisible();
    await expect(page.getByText(/passed on exact SHA/i)).toBeVisible();
  });
});

test("approvals inbox journey is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("approvals"));
  await expect(page.getByTestId("approvals-inbox-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(
      page.getByText("Review verified patch attempt 1"),
    ).toBeVisible();
  });
});

test("models settings journey is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("models"));
  await expect(page.getByTestId("models-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(page.getByText("Meta Muse Spark 1.3").first()).toBeVisible();
  });
});

test("workers fleet journey is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("workers"));
  await expect(page.getByTestId("workers-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(page.getByText(/python-pytest-linux/).first()).toBeVisible();
  });
});

test("queues journey is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("queues"));
  await expect(page.getByTestId("queues-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(page.getByText("repair.reproduce").first()).toBeVisible();
  });
});

test("members journey incl. Escape-closed dialog is WCAG 2.2 AA clean", async ({
  page,
}) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("members"));
  await expect(page.getByTestId("members-page")).toBeVisible();
  await expect(page.getByText("Bob Reviewer")).toBeVisible();

  // Keyboard: a modal dialog must close with Escape and return focus.
  await page.getByRole("button", { name: /Invite member/i }).click();
  const inviteDialog = page.getByTestId("invite-member-dialog");
  await expect(inviteDialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(inviteDialog).toHaveCount(0);

  await certifyMatrix(page, journey, async (page) => {
    await expect(page.getByTestId("members-page")).toBeVisible();
    await expect(page.getByText("Bob Reviewer")).toBeVisible();
  });
});

test("system settings journey is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto("/system");
  await expect(page.getByTestId("system-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(
      page.getByRole("heading", { name: "System operations" }),
    ).toBeVisible();
    await expect(page.getByText(/Database is reachable/).first()).toBeVisible();
  });
});

// --- PAND-43: remaining UI-S01..UI-S21 screens (21/21 coverage) ---

test("setup wizard journey (UI-S01) is WCAG 2.2 AA clean", async ({ page }) => {
  // The default setup fixture is already completed (app redirects to the
  // workspace); this journey needs the wizard's first phase instead.
  const journey = await startJourney(page, { setupIncomplete: true });
  await page.goto("/setup");
  await expect(page.getByTestId("setup-phase-owner_claim")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(page.getByTestId("setup-phase-owner_claim")).toBeVisible();
  });
});

test("pipelines journey (UI-S06) is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("pipelines"));
  await expect(page.getByTestId("pipelines-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(page.getByTestId("pipelines-page")).toBeVisible();
    await expect(page.getByText("8801:1").first()).toBeVisible();
  });
});

test("repairs list journey (UI-S07) is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("repairs"));
  await expect(page.getByTestId("repairs-list-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(page.getByTestId("repairs-list-page")).toBeVisible();
  });
});

test("agents journey (UI-S11) is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("agents"));
  await expect(page.getByTestId("agents-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(page.getByTestId("agents-page")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Triage & Diagnosis Agent" })).toBeVisible();
  });
});

test("integrations journey (UI-S15) is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("integrations"));
  await expect(page.getByTestId("integrations-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(page.getByTestId("integrations-page")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Acme Production GitHub App" })).toBeVisible();
  });
});

test("notifications journey (UI-S16) is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("notifications"));
  await expect(page.getByTestId("notifications-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(page.getByTestId("notifications-page")).toBeVisible();
    await expect(page.getByText("CI run failed on main")).toBeVisible();
  });
});

test("analytics journey (UI-S17) is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("analytics"));
  await expect(page.getByTestId("analytics-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(page.getByTestId("analytics-page")).toBeVisible();
  });
});

test("security journey (UI-S18) is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto(workspacePath("security"));
  await expect(page.getByTestId("security-page")).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(page.getByTestId("security-page")).toBeVisible();
    await expect(page.getByText("readonly-ci").first()).toBeVisible();
  });
});

test("account journey (UI-S21) is WCAG 2.2 AA clean", async ({ page }) => {
  const journey = await startJourney(page);
  await page.goto("/account");
  await expect(
    page.getByRole("heading", { name: "Profile & Authorization Summary" }),
  ).toBeVisible();
  await certifyMatrix(page, journey, async (page) => {
    await expect(
      page.getByRole("heading", { name: "Profile & Authorization Summary" }),
    ).toBeVisible();
  });
});
