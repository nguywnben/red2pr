import { expect, test } from "@playwright/test";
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
    name: "Release v1.0.0 on GitHub",
  });
  await expect(headerRelease).toBeVisible();
  await expect(headerRelease).toHaveAttribute("href", /\/releases\//);
  const footerRelease = page
    .getByRole("contentinfo")
    .getByRole("link", { name: /Release v1\.0\.0 & Packages/i });
  await footerRelease.scrollIntoViewIfNeeded();
  await expect(footerRelease).toBeVisible();
  await expect(footerRelease).toHaveAttribute("href", /\/releases\//);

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

test("landing page is WCAG 2.2 AA clean in Light/Dark at desktop and 320px", async ({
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
      await expectAccessiblePage(page, collector);
    }
  }
});
