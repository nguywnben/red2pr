import { expect, test } from "./test";
import {
  attachPageErrorCollector,
  expectAccessiblePage,
} from "./a11y";

/**
 * Marketing website WCAG 2.2 AA certification (PAND-23). The website is
 * served by its own Vite preview (website/pnpm-lock.yaml stays
 * independent; this suite lives in apps/web and drives the built website
 * over HTTP). Covers the skip link, theme toggle, release links, mobile
 * navigation Escape behavior, and the Light/Dark × desktop/mobile axe
 * matrix with zero critical/serious violations.
 */
const WEBSITE_THEME_STORAGE_KEY = "red2pr-website-theme";
const VIEWPORTS = [
  { name: "desktop", width: 1280, height: 800 },
  { name: "tablet", width: 768, height: 1024 },
  // 200% browser zoom at a 1280px-wide window yields a 640 CSS-px viewport.
  { name: "zoom200", width: 640, height: 400 },
  { name: "mobile", width: 320, height: 640 },
] as const;

test("skip link, theme toggle, and release links work by keyboard and pointer", async ({
  page,
}) => {
  const collector = attachPageErrorCollector(page);
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/");

  await expect(page.getByRole("main")).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 }).first()).toBeVisible();

  // Skip link is the first Tab stop and jumps to <main id="main-content">.
  const skipLink = page.getByRole("link", { name: "Skip to main content" });
  await page.keyboard.press("Tab");
  await expect(skipLink).toBeFocused();
  await expect(skipLink).toBeVisible();
  await page.keyboard.press("Enter");
  await expect.poll(() => new URL(page.url()).hash).toBe("#main-content");

  // Theme toggle flips the resolved theme attribute and pressed state.
  const darkToggle = page.getByRole("button", { name: "Dark theme" });
  await darkToggle.click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(darkToggle).toHaveAttribute("aria-pressed", "true");
  await page.getByRole("button", { name: "Light theme" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

  // Release links are present with real release targets.
  const headerRelease = page.getByRole("link", {
    name: "Release v1.1.0 Standard Release on GitHub",
  });
  await expect(headerRelease).toBeVisible();
  await expect(headerRelease).toHaveAttribute("href", /\/releases$/);
  const footerRelease = page
    .getByRole("contentinfo")
    .getByRole("link", { name: /Releases & Packages/i });
  await footerRelease.scrollIntoViewIfNeeded();
  await expect(footerRelease).toBeVisible();
  await expect(footerRelease).toHaveAttribute("href", /\/releases$/);

  await expectAccessiblePage(page, collector);
});

/**
 * Shipped-release copy guard (PAND-38): the public landing page must present
 * v1.0.0 as the released version (no pre-tag "pending sign-off" wording),
 * must not leak internal spec codes (screen/unit/decision/security IDs,
 * zone labels, gate IDs, proof codes) into visitor-facing copy, and the
 * verification showcase must deep-link with ?tab=verification to match the
 * web console RepairDetailPage tab routing. Text is collected after
 * selecting every pipeline stage, showcase view, and quick-start tab so
 * inactive panels are covered too.
 */
test("landing copy is truthful shipped-release wording without internal spec codes", async ({
  page,
}) => {
  const collector = attachPageErrorCollector(page);
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/");
  await expect(page.getByRole("main")).toBeVisible();

  const collected: string[] = [await page.locator("body").innerText()];
  for (const stageId of ["ingest", "diagnose", "repro", "verify", "approval", "publish"]) {
    await page.locator(`#pipeline-tab-${stageId}`).click();
    collected.push(await page.locator(`#pipeline-panel-${stageId}`).innerText());
  }
  for (const tabId of ["overview", "repositories", "diagnosis", "verification", "draft-pr"]) {
    await page.locator(`#showcase-tab-${tabId}`).click();
    collected.push(await page.locator(`#showcase-panel-${tabId}`).innerText());
  }
  for (const tabId of ["posix", "windows", "containers", "verify"]) {
    await page.locator(`#qs-tab-${tabId}`).click();
    collected.push(await page.locator(`#qs-panel-${tabId}`).innerText());
  }
  const text = collected.join("\n");

  // Truthful shipped-release wording (Standard Release tier, PAND-150/G5).
  await expect(
    page.getByRole("heading", { name: "v1.1.0 Standard Release verified" }),
  ).toBeVisible();
  expect(text).toMatch(/v1\.0\.0 has been released/i);
  expect(text).toContain("?tab=verification");
  expect(text).toMatch(/tagged v1\.1\.0 Standard Release run/i);
  expect(text).toMatch(/99 tables/);
  expect(text).toMatch(/GitLab 19\.1\+ signed mode/);
  expect(text).toMatch(/17\.4\+ as a legacy candidate/);
  expect(text).toMatch(/uncertified local evaluation/i);
  expect(text).toMatch(/seven local deterministic gates/i);
  expect(text).toMatch(/eighth remote CI check/i);
  // Architecture uncertified non-claims stay present (Code Reviewer Required).
  expect(text).toMatch(/does not certify webhook burst performance/i);
  expect(text).toMatch(/live corporate single sign-on/i);
  expect(text).toMatch(/live compatibility with/i);
  // The verification-ledger link targets the release evidence ledger, not progress.
  const ledgerLink = page.getByRole("link", { name: /Inspect the verification ledger/i });
  await expect(ledgerLink).toHaveAttribute("href", /\/docs\/33_RELEASE_EVIDENCE_LEDGER\.md$/);

  // No internal spec codes or stale pre-tag claims in visitor-facing copy.
  const forbidden = [
    /\bUI-S\d+\b/,
    /\bZone Z[123]\b/,
    /\bZ[123]\s*\/\s*Z2/,
    /\bADR-\d+\b/,
    /\bSEC-\d+\b/,
    /\bTRI-\d+\b/,
    /\bAGT-\d+\b/,
    /\bU\d{2}\b/,
    /\bV-0[1-8]\b/,
    /EvidenceManifestV1/,
    /redaction-v1/,
    /\bS-(?:17|20|21)\b/,
    /locally_verified|remotely_verified|baseline_confirmed|repro_unconfirmed/,
    /EXTERNAL_GATE/,
    /tag pending owner sign-off/i,
    /publish only after owner sign-off/i,
    /on tag push/i,
    /\bv1\.1\.0 RC\b/,
    /\b98 tables\b/,
    /16\.11\+/,
    /PRODUCTION_READY/,
    /ENTERPRISE_CERTIFIED/,
  ];
  for (const pattern of forbidden) {
    expect(text, `forbidden copy pattern ${pattern}`).not.toMatch(pattern);
  }

  await expectAccessiblePage(page, collector);
});

test("mobile navigation drawer closes with Escape", async ({ page }) => {
  const collector = attachPageErrorCollector(page);
  await page.setViewportSize({ width: 320, height: 640 });
  await page.goto("/");

  // The toggle's aria-label swaps to "Close navigation menu" when open,
  // so address it by its stable class instead of its accessible name.
  const toggle = page.locator("button.r2p-mobile-toggle");
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await page.keyboard.press("Escape");
  await expect(toggle).toHaveAttribute("aria-expanded", "false");

  await expectAccessiblePage(page, collector);
});

test("landing page is WCAG 2.2 AA clean in Light/Dark at desktop, tablet, 200% zoom, and 320px", async ({
  page,
}) => {
  const collector = attachPageErrorCollector(page);
  await page.goto("/");
  await expect(page.getByRole("main")).toBeVisible();

  for (const viewport of VIEWPORTS) {
    await page.setViewportSize({
      width: viewport.width,
      height: viewport.height,
    });
    for (const theme of ["light", "dark"] as const) {
      await page.evaluate(
        (args: { storageKey: string; theme: string }) => {
          window.localStorage.setItem(args.storageKey, args.theme);
        },
        { storageKey: WEBSITE_THEME_STORAGE_KEY, theme },
      );
      await page.reload();
      await expect(page.getByRole("main")).toBeVisible();
      await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
      const overflow = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
      }));
      expect(
        overflow.scrollWidth,
        `${viewport.name} (${theme}): horizontal overflow ${overflow.scrollWidth} > ${overflow.innerWidth}`,
      ).toBeLessThanOrEqual(overflow.innerWidth);
      await expectAccessiblePage(page, collector);
    }
  }
});
