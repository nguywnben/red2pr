"""Live 6-channel notification certification (U34, R-08; C4b/PAND-58 rewrite).

Approval-gated: skipped unless ``RED2PR_LIVE_CERT_APPROVAL_ID`` is set.
With approval, missing credentials or consent destinations FAIL the
gate closed (never skip, never fabricate, zero network before the
gate). The orchestrator drives the owner disposable stack through
its public API and dispatcher: consent grants, destination
configuration, confirmed test sends, Telegram link challenge, a real
repair event with accepted delivery records and provider receipts,
revocation suppression, and cleanup. The Telegram link/web-confirm
leg stays BLOCKED live until the owner completes the bot exchange
from the consented test account (dress rehearsal proves the flow),
so live certification remains NOT RUN until that step exists.

Required env (see notify_cert_orchestrator.live_config_from_env):
approval id, RED2PR_LIVE_STACK_URL / _SESSION_COOKIE / _CSRF_TOKEN /
_DATABASE_URL / _WORKSPACE, RED2PR_LIVE_SLACK_WEBHOOK_URL,
RED2PR_LIVE_DISCORD_WEBHOOK_URL, RED2PR_LIVE_SMTP_CONFIG_JSON,
RED2PR_LIVE_EMAIL_ADDRESS, RED2PR_LIVE_TELEGRAM_CHAT_ID,
RED2PR_LIVE_WEBHOOK_URL. Optional: RED2PR_LIVE_MAILPIT_API_URL
(receiver-side email capture check).

Never run in CI: the orchestrator gate refuses LIVE mode when CI is set.
"""

from __future__ import annotations

import json
import os

import httpx
import pytest
from notify_cert_orchestrator import (
    APPROVAL_ENV,
    build_live_orchestrator,
    gate_problems,
    live_config_from_env,
)


def _require_approval() -> None:
    if not os.environ.get(APPROVAL_ENV, "").strip():
        pytest.skip(f"live notification certification not approved (set {APPROVAL_ENV})")


def _fail_if_gate_blocked() -> None:
    """Gate first: no network (including the health GET) before refusal."""
    config, credentials = live_config_from_env("notifications")
    problems = gate_problems(config, credentials_present=credentials)
    if problems:
        pytest.fail("live gate BLOCKED: " + "; ".join(problems))


def test_live_notifications_stack_url_when_configured() -> None:
    _require_approval()
    _fail_if_gate_blocked()
    stack_url = os.environ.get("RED2PR_LIVE_STACK_URL", "").strip()
    response = httpx.get(f"{stack_url.rstrip('/')}/api/v1/system/health", timeout=30)
    assert response.status_code == 200, response.text[:300]
    assert response.json().get("status") == "ok", response.text[:300]


async def test_live_notifications_full_orchestrated_certification() -> None:
    _require_approval()
    _fail_if_gate_blocked()
    config, credentials = live_config_from_env("notifications")
    orchestrator = build_live_orchestrator(config, credentials=credentials)
    report = await orchestrator.run()
    payload = report.to_dict()
    failed = [leg["id"] for leg in payload["legs"] if leg["status"] == "FAIL"]
    assert failed == [], json.dumps(payload, indent=2)[:4000]
    assert report.mode == "LIVE"
    # Telegram link/web-confirm needs the owner-operated bot exchange;
    # every other leg must pass live for certification to advance.
    blocked = [leg["id"] for leg in payload["legs"] if leg["status"] == "BLOCKED"]
    assert blocked == ["telegram_link_web_confirm"], json.dumps(payload, indent=2)[:4000]
    assert report.overall == "BLOCKED"
