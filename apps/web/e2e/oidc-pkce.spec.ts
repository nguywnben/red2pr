import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { attachPageErrorCollector, expectNoPageErrors } from "./a11y";

/**
 * Live OIDC PKCE browser login (R-06; C4b/PAND-58).
 *
 * Runs only in the live-stack project against an owner-provisioned
 * stack whose instance owner has configured the OIDC provider via
 * the API. Skips unless RED2PR_E2E_OIDC_PROVIDER_ID,
 * RED2PR_E2E_OIDC_USERNAME, and RED2PR_E2E_OIDC_PASSWORD are set, so
 * it never runs (or fails) in CI journeys. The browser performs the
 * genuine Authorization Code + PKCE redirect dance: app login page
 * SSO button -> IdP login form -> approval/form_post -> product
 * callback -> authenticated session asserted via /api/v1/me.
 */
const PROVIDER_ID = process.env.RED2PR_E2E_OIDC_PROVIDER_ID ?? "";
const USERNAME = process.env.RED2PR_E2E_OIDC_USERNAME ?? "";
const PASSWORD = process.env.RED2PR_E2E_OIDC_PASSWORD ?? "";
const EXPECTED_EMAIL =
  process.env.RED2PR_E2E_OIDC_EMAIL ?? USERNAME;

const stateFilePath =
  process.env.RED2PR_E2E_LIVE_STATE_FILE ??
  fileURLToPath(new URL("../test-results/live-stack-state.json", import.meta.url));

interface LiveStackState {
  readonly baseUrl: string;
  readonly bootstrapUrl: string;
}

async function readLiveStackState(): Promise<LiveStackState> {
  return JSON.parse(await readFile(stateFilePath, "utf8")) as LiveStackState;
}

test("OIDC PKCE browser login reaches an authenticated session", async ({
  page,
  request,
}) => {
  test.setTimeout(240_000);
  test.skip(
    !PROVIDER_ID || !USERNAME || !PASSWORD,
    "owner OIDC live prerequisites not configured (RED2PR_E2E_OIDC_*)",
  );
  const collector = attachPageErrorCollector(page);

  await expect.poll(readLiveStackState, { timeout: 60_000 }).toBeTruthy();
  const { baseUrl } = await readLiveStackState();

  await page.goto(new URL("/login", baseUrl).toString());
  const ssoButton = page.getByRole("button", {
    name: new RegExp(`Continue with ${PROVIDER_ID}`, "i"),
  });
  await expect(ssoButton).toBeVisible({ timeout: 30_000 });
  await ssoButton.click();

  // IdP login form (dex local connector field names; fall back to label).
  const loginInput = page.locator('input[name="login"]').first();
  const usernameInput = (await loginInput.count())
    ? loginInput
    : page.getByLabel(/user|email|login/i).first();
  await expect(usernameInput).toBeVisible({ timeout: 30_000 });
  await usernameInput.fill(USERNAME);
  const passwordInput = page.locator('input[name="password"]').first();
  await passwordInput.fill(PASSWORD);
  await passwordInput.press("Enter");

  // Approval screen (when the IdP shows one) auto-submits its
  // form_post; otherwise the callback lands directly. Either way the
  // browser ends on the product callback route, then /account.
  await page.waitForURL(/\/auth\/oidc\/callback|\/account/, { timeout: 60_000 });
  await page.waitForURL(/\/account/, { timeout: 60_000 });

  const me = await request.get(new URL("/api/v1/me", baseUrl).toString());
  expect(me.status()).toBe(200);
  const body = (await me.json()) as { user?: { email?: string } };
  expect(body.user?.email).toBe(EXPECTED_EMAIL);
  expectNoPageErrors(collector);
});
