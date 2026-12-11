"""Live GitHub E2E certification harness (U34, R-02).

Approval-gated: skipped unless ``RED2PR_LIVE_CERT_APPROVAL_ID`` is set.
With approval, missing credentials FAIL (never skip). These probes hit
dedicated non-production test repositories only — never customer repos.

Scope honesty: these are approval-gated connectivity/auth/contract
probes, not a full live webhook-to-PR E2E. Full repair-flow
certification (webhook -> sandbox -> draft PR -> V-08) additionally
requires a live provider installation (GitHub App on the test repo,
webhook delivery into the disposable stack, sandbox execution); this
module verifies live credential reachability and canonical stack
health, and reports the exact blockers when the stack is absent,
instead of fabricating a PASS.
"""

from __future__ import annotations

import os

import httpx
import pytest

APPROVAL_ENV = "RED2PR_LIVE_CERT_APPROVAL_ID"


def _require_approval() -> None:
    if not os.environ.get(APPROVAL_ENV, "").strip():
        pytest.skip(f"live GitHub certification not approved (set {APPROVAL_ENV})")


def _require_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        pytest.fail(f"{name} required for live GitHub certification (approval present)")
    return value


def _assert_stack_healthy(stack_url: str) -> None:
    """Canonical health probe: exact 200 + ``status == "ok"`` payload.

    Red2PR has no legacy unauthenticated health route; a sub-500
    assertion would falsely pass on the resulting 404, so the canonical
    ``GET /api/v1/system/health`` contract is asserted exactly.
    """
    response = httpx.get(f"{stack_url.rstrip('/')}/api/v1/system/health", timeout=30)
    assert response.status_code == 200, response.text[:300]
    assert response.json().get("status") == "ok", response.text[:300]


def test_live_github_repo_reachable_with_test_token() -> None:
    _require_approval()
    token = _require_env("RED2PR_LIVE_GITHUB_TOKEN")
    repo = _require_env("RED2PR_LIVE_GITHUB_REPO")  # owner/repo, test repo only
    # Pin to the production constant so the probe cannot drift from the
    # GitHub adapter it certifies (``github_app.GITHUB_API_VERSION``).
    from red2pr_control.integrations.github_app import GITHUB_API_VERSION

    response = httpx.get(
        f"https://api.github.com/repos/{repo}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
        },
        timeout=30,
    )
    assert response.status_code == 200, response.text[:300]
    assert response.json().get("full_name", "").lower() == repo.lower()


def test_live_github_stack_url_when_configured() -> None:
    _require_approval()
    stack_url = os.environ.get("RED2PR_LIVE_STACK_URL", "").strip()
    if not stack_url:
        pytest.fail(
            "RED2PR_LIVE_STACK_URL missing: full webhook->draft-PR flow needs "
            "the owner-provided disposable stack (recorded BLOCKED, not PASS)"
        )
    _assert_stack_healthy(stack_url)
