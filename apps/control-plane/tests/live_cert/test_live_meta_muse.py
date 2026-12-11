"""Live Meta Muse E2E certification harness (U34, R-04). Approval-gated.

The endpoint base URL is read from production code
(``DEFAULT_META_API_BASE_URL``) so the harness cannot drift from the
broker it certifies. Spend stays bounded by the owner-approved cap
named in the approval ticket; this module never calls inference APIs
without approval.

Scope honesty: these are approval-gated connectivity/auth/contract
probes, not a full live webhook-to-PR E2E and not live inference
certification. Full certification additionally requires a live
provider installation (configured Meta connection in a running
control plane, owner-approved spend ceiling, executed repair flow);
this module verifies key acceptance and spend-cap recording only and
never fabricates a PASS when the installation is absent.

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
    # Exact 200: the dedicated test key must be accepted by /models.
    assert response.status_code == 200, response.text[:300]


def test_live_meta_spend_cap_documented() -> None:
    _require_approval()
    cap = os.environ.get("RED2PR_LIVE_META_SPEND_CAP_USD", "").strip()
    if not cap:
        pytest.fail(
            "RED2PR_LIVE_META_SPEND_CAP_USD required: owner-approved hard cap "
            "must be recorded before any live inference spend"
        )
    import math

    value = float(cap)
    assert math.isfinite(value) and 0 < value <= 1000, f"implausible spend cap: {cap!r}"
