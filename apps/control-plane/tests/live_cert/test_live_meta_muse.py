"""Live Meta Muse E2E certification harness (U34, R-04). Approval-gated.

The endpoint base URL is read from production code
(``DEFAULT_META_API_BASE_URL``) so the harness cannot drift from the
broker it certifies. Spend stays bounded by the owner-approved cap
named in the approval ticket; this module never calls inference APIs
without approval.
"""

from __future__ import annotations

import os

import httpx
import pytest

APPROVAL_ENV = "RED2PR_LIVE_CERT_APPROVAL_ID"


def _require_approval() -> None:
    if not os.environ.get(APPROVAL_ENV, "").strip():
        pytest.skip(f"live Meta certification not approved (set {APPROVAL_ENV})")


def test_live_meta_models_endpoint_accepts_key() -> None:
    _require_approval()
    api_key = os.environ.get("RED2PR_LIVE_META_API_KEY", "").strip()
    if not api_key:
        pytest.fail("RED2PR_LIVE_META_API_KEY required (approval present)")

    from py_contracts.models import DEFAULT_META_API_BASE_URL

    response = httpx.get(
        f"{DEFAULT_META_API_BASE_URL.rstrip('/')}/models",
        headers={"Authorization": f"Bearer {api_key}"},
        timeout=30,
    )
    # 401/403 means the dedicated test key is invalid; any other status
    # proves the live endpoint is reachable with the configured key.
    assert response.status_code not in {401, 403}, response.text[:300]
    assert response.status_code < 500, response.text[:300]


def test_live_meta_spend_cap_documented() -> None:
    _require_approval()
    cap = os.environ.get("RED2PR_LIVE_META_SPEND_CAP_USD", "").strip()
    if not cap:
        pytest.fail(
            "RED2PR_LIVE_META_SPEND_CAP_USD required: owner-approved hard cap "
            "must be recorded before any live inference spend"
        )
    assert float(cap) > 0
