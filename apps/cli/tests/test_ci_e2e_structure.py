"""CI-structure regression pins for the PAND-85 Firefox fix.

Root cause (CI runs 49105667547, 49073029893, 49050573100,
49115412255, 49117372750, 49119054577 + traces; Mozilla bug 2090055 /
microsoft/playwright#43967): the Firefox build shipped with
Playwright 1.65.2 (firefox r1572, Firefox 159) crashes its content
process when Playwright's world and the page's world both read an
element's ``ariaLabelledByElements`` — Playwright does so for
``getByRole``/``getByLabel`` name lookups (and polling waits that
miss), axe does so in-page for its name-computing rules. The fix is
the Playwright upgrade to a build shipping the fixed Firefox
(r1575+; 1.66.0 ships r1586), on top of the structural isolation
(serial Firefox CI leg, fresh browser per test/leg, de-layered
retries); these pins stop a silent revert to the crashing
configuration.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def test_playwright_version_ships_fixed_firefox_build() -> None:
    """PAND-85 root cause: Firefox r1572 (Playwright 1.65.x) crashes
    when both JS worlds read ``ariaLabelledByElements`` (Mozilla bug
    2090055); fixed from r1575, shipped by Playwright 1.66.0
    (firefox r1586). Pin the floor so a downgrade cannot reintroduce
    the crashing build. Minimal repro: ``getByRole('region', {name})``
    then an in-page read/axe analyze crashed 3/3 (``frame.evaluate:
    Page crashed``) on r1572 and passed 6/6 on r1586.
    """
    package = json.loads(
        (ROOT / "apps" / "web" / "package.json").read_text(encoding="utf-8")
    )
    version = package["devDependencies"]["@playwright/test"].lstrip("^~")
    major_minor = tuple(int(part) for part in version.split(".")[:2])
    assert major_minor >= (1, 66), (
        f"@playwright/test {version} ships a Firefox build affected by "
        "Mozilla bug 2090055 (fixed in firefox r1575+, Playwright 1.66+)"
    )


def test_firefox_ci_leg_is_serial_with_one_retry() -> None:
    config = (ROOT / "apps" / "web" / "playwright.config.ts").read_text(encoding="utf-8")
    assert 'workers: process.env.CI ? (e2eBrowser === "firefox" ? 1 : 2) : undefined' in config
    assert 'retries: e2eBrowser === "firefox" ? 1 : 0' in config


def test_fresh_browser_per_test_fixture_is_wired() -> None:
    """PAND-85 isolation boundary: fresh browser process per test.

    Serialising alone still crashed sticky in run 49115412255
    (account crashed on its first leg in the reused browser), so the
    journeys/website/nfr12 specs must use the shared fixture from
    e2e/test.ts; the live-stack spec keeps the built-in browser.
    """
    fixture = (ROOT / "apps" / "web" / "e2e" / "test.ts").read_text(encoding="utf-8")
    assert "launchers[browserName].launch(" in fixture
    assert "baseTest.extend<{ browser: Browser }>" in fixture
    for spec in ("journeys-a11y.spec.ts", "website-a11y.spec.ts", "nfr12.spec.ts"):
        text = (ROOT / "apps" / "web" / "e2e" / spec).read_text(encoding="utf-8")
        assert 'from "./test"' in text, spec
    live = (ROOT / "apps" / "web" / "e2e" / "live-stack.spec.ts").read_text(encoding="utf-8")
    assert 'from "./test"' not in live
    # Per-test isolation alone still crashed within-test (run
    # 49117372750), so the Firefox journeys matrix must isolate
    # every leg in a freshly launched browser.
    journeys = (ROOT / "apps" / "web" / "e2e" / "journeys-a11y.spec.ts").read_text(encoding="utf-8")
    assert "certifyFirefoxMatrix" in journeys
    assert 'browserType().name() === "firefox"' in journeys
    assert "browserType.launch(" in journeys


def test_no_stacked_retry_ladders_in_journeys_spec() -> None:
    spec = (ROOT / "apps" / "web" / "e2e" / "journeys-a11y.spec.ts").read_text(encoding="utf-8")
    # The overview journey's own describe-level retry wrapper is gone.
    assert 'test.describe("workspace overview journey (Firefox crash retries)"' not in spec
    assert "test.describe.configure({ retries: 2 });" not in spec
    # certifyMatrix keeps exactly one crashed-page swap (attempt 0 -> 1).
    assert "attempt === 1" in spec
