"""Live GitLab E2E certification harness (U34, R-03; C4a/PAND-56 rewrite).

Approval-gated: skipped unless ``RED2PR_LIVE_CERT_APPROVAL_ID`` is set.
With approval, missing credentials FAIL closed. The orchestrator
drives the production GitLabAdapter end to end (signed v1.9 webhook
mode pinned; never downgraded to the legacy token): connect ->
seeded failing commit -> signed webhook + failed pipeline -> Sandbox
A/B proof -> Meta diagnosis under cap -> Draft MR -> V-08 -> cleanup.

Required env: approval id, RED2PR_LIVE_GITLAB_TOKEN,
RED2PR_LIVE_GITLAB_BASE_URL, RED2PR_LIVE_GITLAB_PROJECT (test project
path), RED2PR_LIVE_WEBHOOK_SECRET, RED2PR_LIVE_META_API_KEY,
RED2PR_LIVE_META_SPEND_CAP_USD, RED2PR_LIVE_REQUIRED_CHECKS.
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
        pytest.skip(f"live GitLab certification not approved (set {APPROVAL_ENV})")


def test_live_gitlab_full_orchestrated_certification() -> None:
    _require_approval()
    config, credentials = live_config_from_env("gitlab")
    orchestrator = build_live_orchestrator(config, credentials=credentials)
    report = asyncio.run(orchestrator.run())
    assert report.overall == "PASS", json.dumps(report.to_dict(), indent=2)[:4000]
    assert report.mode == "LIVE"
