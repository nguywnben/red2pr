"""Live GitHub E2E certification harness (U34, R-02; C4a/PAND-56 rewrite).

Approval-gated: skipped unless ``RED2PR_LIVE_CERT_APPROVAL_ID`` is set.
With approval, missing credentials FAIL closed (never skip, never
fabricate). The orchestrator drives the production GitHubAppAdapter
end to end against the owner-supplied test repo: connect (RS256 App
JWT + permissions) -> seeded failing commit -> signed webhook verify +
failed run -> Sandbox A/B proof -> Meta diagnosis under the approved
cap -> approval gate -> Draft PR -> V-08 -> negatives -> cleanup.

Required env (see cert_orchestrator.live_config_from_env):
approval id, RED2PR_LIVE_GITHUB_APP_PEM / _APP_ID / _INSTALLATION_ID,
RED2PR_LIVE_GITHUB_REPO (owner/repo, test repo only),
RED2PR_LIVE_WEBHOOK_SECRET, RED2PR_LIVE_META_API_KEY,
RED2PR_LIVE_META_SPEND_CAP_USD, RED2PR_LIVE_REQUIRED_CHECKS.
Optional: RED2PR_LIVE_GITHUB_BASE_URL, RED2PR_LIVE_STACK_URL
(canonical health probe asserts status ok when set).

Never run in CI: the orchestrator gate refuses LIVE mode when CI is set.
"""

from __future__ import annotations

import asyncio
import json
import os

import httpx
import pytest
from cert_orchestrator import (
    APPROVAL_ENV,
    build_live_orchestrator,
    gate_problems,
    live_config_from_env,
)


def _require_approval() -> None:
    if not os.environ.get(APPROVAL_ENV, "").strip():
        pytest.skip(f"live GitHub certification not approved (set {APPROVAL_ENV})")


def _assert_stack_healthy(stack_url: str) -> None:
    """Canonical health probe: exact 200 + ``status == "ok"`` payload."""
    response = httpx.get(f"{stack_url.rstrip('/')}/api/v1/system/health", timeout=30)
    assert response.status_code == 200, response.text[:300]
    assert response.json().get("status") == "ok", response.text[:300]


def _fail_if_gate_blocked() -> None:
    """Gate first: no network (including the health GET) before refusal."""
    config, credentials = live_config_from_env("github")
    problems = gate_problems(config, credentials_present=credentials)
    if problems:
        pytest.fail("live gate BLOCKED: " + "; ".join(problems))


def test_live_github_stack_url_when_configured() -> None:
    _require_approval()
    stack_url = os.environ.get("RED2PR_LIVE_STACK_URL", "").strip()
    if not stack_url:
        pytest.fail(
            "RED2PR_LIVE_STACK_URL missing: full webhook->draft-PR flow needs "
            "the owner-provided disposable stack (recorded BLOCKED, not PASS)"
        )
    _fail_if_gate_blocked()
    _assert_stack_healthy(stack_url)


def test_live_github_full_orchestrated_certification() -> None:
    _require_approval()
    _fail_if_gate_blocked()
    stack_url = os.environ.get("RED2PR_LIVE_STACK_URL", "").strip()
    if stack_url:
        _assert_stack_healthy(stack_url)
    config, credentials = live_config_from_env("github")
    orchestrator = build_live_orchestrator(config, credentials=credentials)
    report = asyncio.run(orchestrator.run())
    assert report.overall == "PASS", json.dumps(report.to_dict(), indent=2)[:4000]
    assert report.mode == "LIVE"
