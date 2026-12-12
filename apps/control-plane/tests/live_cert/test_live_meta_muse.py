"""Live Meta Muse E2E certification harness (U34, R-04; C4a/PAND-56 rewrite).

Approval-gated: skipped unless ``RED2PR_LIVE_CERT_APPROVAL_ID`` is set.
With approval, a missing API key or spend cap FAILS closed before any
network call. The Meta-only orchestrator run drives the production
egress wire path: GET /models (key acceptance) then a bounded
chat-completions diagnosis whose exact Decimal cost
(budgets.compute_exact_token_cost) must fit the owner-approved cap.
The endpoint base URL defaults to the production constant
``DEFAULT_META_API_BASE_URL`` (override RED2PR_LIVE_META_BASE_URL only
for owner-controlled gateways).

Required env: approval id, RED2PR_LIVE_META_API_KEY,
RED2PR_LIVE_META_SPEND_CAP_USD. Optional: RED2PR_LIVE_META_MODEL_ID.
Never run in CI (orchestrator gate refuses LIVE under CI).
"""

from __future__ import annotations

import asyncio
import json
import os

import pytest
from cert_orchestrator import (
    APPROVAL_ENV,
    build_live_orchestrator,
    live_config_from_env,
)


def _require_approval() -> None:
    if not os.environ.get(APPROVAL_ENV, "").strip():
        pytest.skip(f"live Meta certification not approved (set {APPROVAL_ENV})")


def test_live_meta_full_orchestrated_certification() -> None:
    _require_approval()
    config, credentials = live_config_from_env("meta")
    orchestrator = build_live_orchestrator(config, credentials=credentials)
    report = asyncio.run(orchestrator.run())
    assert report.overall == "PASS", json.dumps(report.to_dict(), indent=2)[:4000]
    assert report.mode == "LIVE"
    by_id = {leg.id: leg for leg in report.legs}
    assert by_id["meta_diagnosis_patch"].status == "PASS"
