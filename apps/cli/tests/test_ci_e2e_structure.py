"""CI-structure regression pins for the PAND-85 Firefox fix.

Root cause (CI runs 49105667547, 49073029893, 49050573100 + traces):
Firefox content processes crashed inside axe's runPartial evaluate,
late in the suite, sticky to a long-lived worker browser — two
parallel Firefox workers contending on the 4-vCPU runner. The fix is
structural (serial Firefox CI leg, de-layered retries); these pins
stop a silent revert to the crashing configuration.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def test_firefox_ci_leg_is_serial_with_one_retry() -> None:
    config = (ROOT / "apps" / "web" / "playwright.config.ts").read_text(encoding="utf-8")
    assert 'workers: process.env.CI ? (e2eBrowser === "firefox" ? 1 : 2) : undefined' in config
    assert 'retries: e2eBrowser === "firefox" ? 1 : 0' in config


def test_no_stacked_retry_ladders_in_journeys_spec() -> None:
    spec = (ROOT / "apps" / "web" / "e2e" / "journeys-a11y.spec.ts").read_text(encoding="utf-8")
    # The overview journey's own describe-level retry wrapper is gone.
    assert 'test.describe("workspace overview journey (Firefox crash retries)"' not in spec
    assert "test.describe.configure({ retries: 2 });" not in spec
    # certifyMatrix keeps exactly one crashed-page swap (attempt 0 -> 1).
    assert "attempt === 1" in spec
