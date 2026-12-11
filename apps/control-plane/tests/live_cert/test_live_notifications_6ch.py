"""Live 6-channel notification certification harness (U34, R-08).

Channels: in-app inbox, Telegram, SMTP email, Slack, Discord, signed
outgoing webhook. Approval-gated via ``RED2PR_LIVE_CERT_APPROVAL_ID``;
with approval, a missing channel credential FAILS that channel's test.
Consented test destinations only — never real customer recipients.
"""

from __future__ import annotations

import os
import socket
import time

import httpx
import pytest

APPROVAL_ENV = "RED2PR_LIVE_CERT_APPROVAL_ID"


def _require_approval() -> None:
    if not os.environ.get(APPROVAL_ENV, "").strip():
        pytest.skip(f"live notification certification not approved (set {APPROVAL_ENV})")


def _require_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        pytest.fail(f"{name} required for live channel certification (approval present)")
    return value


def test_live_channel_telegram_bot_identity() -> None:
    _require_approval()
    token = _require_env("RED2PR_LIVE_TELEGRAM_BOT_TOKEN")
    response = httpx.get(f"https://api.telegram.org/bot{token}/getMe", timeout=30)
    assert response.status_code == 200, response.text[:300]
    assert response.json().get("result", {}).get("is_bot") is True


def test_live_channel_smtp_reachable() -> None:
    _require_approval()
    host = _require_env("RED2PR_LIVE_SMTP_HOST")
    port = int(os.environ.get("RED2PR_LIVE_SMTP_PORT", "25"))
    with socket.create_connection((host, port), timeout=15) as sock:
        banner = sock.recv(512).decode("utf-8", errors="replace")
    assert banner.startswith("220"), banner[:200]


def test_live_channel_slack_auth_test() -> None:
    _require_approval()
    token = _require_env("RED2PR_LIVE_SLACK_BOT_TOKEN")
    response = httpx.post(
        "https://slack.com/api/auth.test",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    assert response.status_code == 200, response.text[:300]
    assert response.json().get("ok") is True, response.text[:300]


def test_live_channel_discord_identity() -> None:
    _require_approval()
    token = _require_env("RED2PR_LIVE_DISCORD_BOT_TOKEN")
    response = httpx.get(
        "https://discord.com/api/v10/users/@me",
        headers={"Authorization": f"Bot {token}"},
        timeout=30,
    )
    assert response.status_code == 200, response.text[:300]


def test_live_channel_signed_webhook_receiver() -> None:
    _require_approval()
    url = _require_env("RED2PR_LIVE_WEBHOOK_URL")
    secret = _require_env("RED2PR_LIVE_WEBHOOK_SECRET")
    from py_contracts.crypto import sign_red2pr_webhook_v1

    body = b'{"event":"red2pr.live_cert_probe"}'
    signature = sign_red2pr_webhook_v1(
        secret=secret.encode(),
        timestamp_unix=int(time.time()),
        delivery_id="live-cert-probe-1",
        raw_body=body,
    )
    response = httpx.post(url, content=body, headers={"Red2PR-Signature": signature}, timeout=30)
    assert response.status_code < 400, response.text[:300]


def test_live_channel_inapp_stack_health() -> None:
    _require_approval()
    stack_url = os.environ.get("RED2PR_LIVE_STACK_URL", "").strip()
    if not stack_url:
        pytest.fail(
            "RED2PR_LIVE_STACK_URL missing: in-app inbox leg needs the "
            "owner-provided disposable stack (recorded BLOCKED, not PASS)"
        )
    response = httpx.get(f"{stack_url.rstrip('/')}/healthz", timeout=30)
    assert response.status_code < 500, response.text[:300]
