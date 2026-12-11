"""Live GitLab E2E certification harness (U34, R-03). Approval-gated.

Scope honesty: these are approval-gated connectivity/auth/contract
probes, not a full live webhook-to-PR E2E. Full repair-flow
certification additionally requires a live provider installation
(GitLab webhook + signing key on the test project, delivery into the
disposable stack, sandbox execution, draft MR publication); this
module verifies live credential reachability only and never
fabricates a PASS when the installation is absent.

Approval-gated: skipped unless ``RED2PR_LIVE_CERT_APPROVAL_ID`` is set.
With approval, missing credentials FAIL (never skip).
"""

from __future__ import annotations

import os

import httpx
import pytest

APPROVAL_ENV = "RED2PR_LIVE_CERT_APPROVAL_ID"


def _require_approval() -> None:
    if not os.environ.get(APPROVAL_ENV, "").strip():
        pytest.skip(f"live GitLab certification not approved (set {APPROVAL_ENV})")


def _require_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        pytest.fail(f"{name} required for live GitLab certification (approval present)")
    return value


def test_live_gitlab_version_probe() -> None:
    _require_approval()
    token = _require_env("RED2PR_LIVE_GITLAB_TOKEN")
    base = _require_env("RED2PR_LIVE_GITLAB_BASE_URL").rstrip("/")
    response = httpx.get(
        f"{base}/api/v4/version",
        headers={"PRIVATE-TOKEN": token},
        timeout=30,
    )
    assert response.status_code == 200, response.text[:300]
    assert response.json().get("version"), "GitLab version payload missing version field"


def test_live_gitlab_project_reachable() -> None:
    _require_approval()
    token = _require_env("RED2PR_LIVE_GITLAB_TOKEN")
    base = _require_env("RED2PR_LIVE_GITLAB_BASE_URL").rstrip("/")
    from urllib.parse import quote

    project = quote(
        _require_env("RED2PR_LIVE_GITLAB_PROJECT"), safe=""
    )  # test project path, encoded
    response = httpx.get(
        f"{base}/api/v4/projects/{project}",
        headers={"PRIVATE-TOKEN": token},
        timeout=30,
    )
    assert response.status_code == 200, response.text[:300]
