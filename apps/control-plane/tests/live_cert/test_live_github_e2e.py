"""Live GitHub E2E certification harness (U34, R-02).

Approval-gated: skipped unless ``RED2PR_LIVE_CERT_APPROVAL_ID`` is set.
With approval, missing credentials FAIL (never skip). These probes hit
dedicated non-production test repositories only — never customer repos.

Full repair-flow certification (webhook -> sandbox -> draft PR -> V-08)
runs against an owner-provided disposable stack; this module verifies
live credential reachability and reports the exact blockers when the
stack is absent, instead of fabricating a PASS.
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


def test_live_github_repo_reachable_with_test_token() -> None:
    _require_approval()
    token = _require_env("RED2PR_LIVE_GITHUB_TOKEN")
    repo = _require_env("RED2PR_LIVE_GITHUB_REPO")  # owner/repo, test repo only
    response = httpx.get(
        f"https://api.github.com/repos/{repo}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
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
    response = httpx.get(f"{stack_url.rstrip('/')}/healthz", timeout=30)
    assert response.status_code < 500, response.text[:300]
