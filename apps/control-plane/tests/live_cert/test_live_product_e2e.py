"""Live product-E2E certification entry (PAND-157, I2).

Approval-gated: skipped unless ``RED2PR_LIVE_CERT_APPROVAL_ID`` is set.
With approval, missing credentials FAIL closed before any network call
(gate checked first, mirroring ``test_live_github_e2e.py``).

This drives the ACTUAL deployed stack (``dev_stack.py`` composition)
over HTTP: real webhook ingest -> persisted repair -> authorized Meta
inference (AI patch) -> real worker Sandbox A/B -> persisted approval
-> Draft PR -> bounded-wait remote CI. The harness itself never calls
Meta or GitHub for the repair; the deployed stack does.

Required env (see product_e2e_orchestrator.live_config_from_env):
approval id, RED2PR_PRODUCT_E2E_STACK_URL (publicly reachable stack —
GitHub webhooks cannot reach loopback; a tunnel/VPS ingress is an
I3 automation step), RED2PR_PRODUCT_E2E_WORKSPACE,
RED2PR_PRODUCT_E2E_CANDIDATE_SHA, RED2PR_PRODUCT_E2E_GITHUB_REPO
(disposable repo only),
RED2PR_PRODUCT_E2E_BOOTSTRAP_TOKEN (fresh claim) or _OWNER_EMAIL +
_OWNER_PASSWORD (returning owner; _OWNER_TOTP_SECRET required when MFA
is already enrolled), RED2PR_PRODUCT_E2E_GITHUB_APP_PEM / _APP_ID /
_INSTALLATION_ID, RED2PR_PRODUCT_E2E_GITHUB_WEBHOOK_SECRET,
RED2PR_PRODUCT_E2E_META_API_KEY, RED2PR_PRODUCT_E2E_META_SPEND_CAP_USD.
Optional: RED2PR_PRODUCT_E2E_REQUIRED_CHECKS (default cert-ci,cert-unit),
RED2PR_PRODUCT_E2E_DEADLINE_SECONDS (default 1800),
RED2PR_PRODUCT_E2E_POLL_INTERVAL_SECONDS (default 30),
RED2PR_PRODUCT_E2E_EVIDENCE_PATH (where to write the JSON evidence),
RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD (explicit daily-cap opt-in;
unset defaults to the approved session cap).

Disposable-environment preparation/teardown automation and the
consolidated operator procedure live in ``product_e2e_env.py`` /
``product_e2e_runbook.md`` (PAND-158, I3); read the runbook before
the credentialed session.

Never run in CI: the orchestrator gate refuses LIVE mode when CI is set.
Evidence is schema ``product-e2e-evidence.v1`` /
``evidence_level="product_e2e"`` — never adapter evidence relabeled.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest
from cert_orchestrator import APPROVAL_ENV
from product_e2e_orchestrator import (
    build_live_product_orchestrator,
    live_config_from_env,
    product_gate_problems,
)


def _require_approval() -> None:
    if not os.environ.get(APPROVAL_ENV, "").strip():
        pytest.skip(f"live product-E2E not approved (set {APPROVAL_ENV})")


def _fail_if_gate_blocked() -> None:
    """Gate first: no network (including health) before refusal."""
    config, credentials = live_config_from_env()
    from product_e2e_orchestrator import credentials_present_from

    problems = product_gate_problems(config, credentials_present_from(credentials))
    if problems:
        pytest.fail("live product-E2E gate BLOCKED: " + "; ".join(problems))


def test_live_product_e2e_full_deployed_runtime() -> None:
    _require_approval()
    _fail_if_gate_blocked()
    config, credentials = live_config_from_env()
    orchestrator = build_live_product_orchestrator(config, credentials=credentials)
    report = asyncio.run(orchestrator.run())
    payload = report.to_dict()
    evidence_path = os.environ.get("RED2PR_PRODUCT_E2E_EVIDENCE_PATH", "").strip()
    if evidence_path:
        path = Path(evidence_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    assert payload["evidence_level"] == "product_e2e"
    assert report.product_e2e_pass, json.dumps(payload, indent=2)[:4000]
    assert report.mode == "LIVE"
    assert report.overall == "PASS"
