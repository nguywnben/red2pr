"""Live OIDC certification harness (R-06; C4b/PAND-58).

Approval-gated: skipped unless ``RED2PR_LIVE_CERT_APPROVAL_ID`` is
set. With approval, missing IdP/stack credentials FAIL the gate
closed before any network call. The orchestrator configures the
provider and group mapping through the product API, drives the
Authorization Code + PKCE flow against the owner IdP (dex form
automation in-harness; other IdPs via the Playwright spec in
``apps/web/e2e/oidc-pkce.spec.ts``), asserts the group->role grant,
and proves deprovisioning. Live certification remains NOT RUN until
the owner IdP tenant and disposable stack prerequisites exist.

Required env (see notify_cert_orchestrator.live_config_from_env):
approval id, RED2PR_LIVE_STACK_URL / _SESSION_COOKIE / _CSRF_TOKEN /
_DATABASE_URL / _WORKSPACE, RED2PR_LIVE_OIDC_ISSUER / _CLIENT_ID /
_CLIENT_SECRET / _TEST_USERNAME / _TEST_PASSWORD / _IDP_KIND.
The stack session must be a stepped-up instance-owner session.

Never run in CI: the orchestrator gate refuses LIVE mode when CI is set.
"""

from __future__ import annotations

import json
import os

import pytest
from notify_cert_orchestrator import (
    APPROVAL_ENV,
    build_live_orchestrator,
    gate_problems,
    live_config_from_env,
)


def _require_approval() -> None:
    if not os.environ.get(APPROVAL_ENV, "").strip():
        pytest.skip(f"live OIDC certification not approved (set {APPROVAL_ENV})")


def _fail_if_gate_blocked() -> None:
    """Gate first: no network before refusal."""
    config, credentials = live_config_from_env("oidc")
    problems = gate_problems(config, credentials_present=credentials)
    if problems:
        pytest.fail("live gate BLOCKED: " + "; ".join(problems))


async def test_live_oidc_full_orchestrated_certification() -> None:
    _require_approval()
    _fail_if_gate_blocked()
    config, credentials = live_config_from_env("oidc")
    orchestrator = build_live_orchestrator(config, credentials=credentials)
    report = await orchestrator.run()
    payload = report.to_dict()
    assert report.mode == "LIVE"
    failed = [leg["id"] for leg in payload["legs"] if leg["status"] == "FAIL"]
    assert failed == [], json.dumps(payload, indent=2)[:4000]
    # PASS requires the full PKCE + deprovisioning walk; a BLOCKED
    # IdP-shape leg keeps certification NOT RUN without fabricating.
    assert report.overall in ("PASS", "BLOCKED"), json.dumps(payload, indent=2)[:4000]
