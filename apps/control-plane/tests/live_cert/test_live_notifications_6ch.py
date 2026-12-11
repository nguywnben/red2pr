"""Live 6-channel notification certification harness (U34, R-08).

Channels: in-app inbox, Telegram, SMTP email, Slack, Discord, signed
outgoing webhook. Approval-gated via ``RED2PR_LIVE_CERT_APPROVAL_ID``;
with approval, a missing channel credential FAILS that channel's test.
Consented test destinations only — never real customer recipients.

Scope honesty: these are approval-gated connectivity/auth/contract
probes, not a full live webhook-to-PR E2E. Certifying the signed
webhook channel end to end additionally requires a live provider
installation (a reachable receiver verifying with the production
``verify_webhook_delivery`` contract); the live leg below sends the
full canonical header set, and one non-live unit leg proves that
header set satisfies the production verifier exactly. The in-app leg
probes canonical stack health only; inbox delivery requires the
owner-provided disposable stack.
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


def build_probe_webhook_headers(
    secret: bytes,
    *,
    event_id: str,
    delivery_id: str,
    key_id: str,
    timestamp: int,
    body: bytes,
) -> dict[str, str]:
    """Full canonical ``Red2PR-*`` header set via the production signer.

    Delegates to ``sign_webhook_delivery`` so the probe can never drift
    from ``verify_webhook_delivery`` (event-id, delivery-id, timestamp,
    key-id, signature, and JSON content type are all required).
    """
    from red2pr_control.notifications.channels.webhook_signer import sign_webhook_delivery

    return sign_webhook_delivery(
        secret=secret,
        event_id=event_id,
        delivery_id=delivery_id,
        key_id=key_id,
        timestamp=timestamp,
        body=body,
    )


def test_probe_webhook_headers_satisfy_production_verifier() -> None:
    """Unit leg (no approval, no network): probe headers verify exactly.

    Proves header parity against the production
    ``verify_webhook_delivery``: the canonical set verifies, a replay
    of the same delivery id is rejected, tampered bodies are rejected,
    and dropping any canonical header is rejected.
    """
    from red2pr_control.notifications.channels.webhook_signer import verify_webhook_delivery

    secret = b"live-cert-unit-secret-0123456789ab"
    assert len(secret) >= 32
    body = b'{"event":"red2pr.live_cert_probe"}'
    timestamp = int(time.time())
    headers = build_probe_webhook_headers(
        secret,
        event_id="live-cert-probe-event",
        delivery_id="live-cert-probe-1",
        key_id="live-cert-v1",
        timestamp=timestamp,
        body=body,
    )
    assert headers["Content-Type"] == "application/json"
    assert headers["Red2PR-Event-Id"] == "live-cert-probe-event"
    assert headers["Red2PR-Delivery-Id"] == "live-cert-probe-1"
    assert headers["Red2PR-Key-Id"] == "live-cert-v1"
    assert headers["Red2PR-Timestamp"] == str(timestamp)
    assert headers["Red2PR-Signature"]

    consumed: set[str] = set()
    assert (
        verify_webhook_delivery(
            secret=secret, headers=headers, body=body, now=timestamp, consumed_delivery_ids=consumed
        )
        is True
    )
    # Replay: the same delivery id must not verify twice.
    assert (
        verify_webhook_delivery(
            secret=secret, headers=headers, body=body, now=timestamp, consumed_delivery_ids=consumed
        )
        is False
    )
    # Tampered body invalidates the signature.
    assert (
        verify_webhook_delivery(
            secret=secret,
            headers=headers,
            body=body + b" ",
            now=timestamp,
            consumed_delivery_ids=set(),
        )
        is False
    )
    # Dropping any canonical header breaks verification.
    for dropped in (
        "Red2PR-Event-Id",
        "Red2PR-Delivery-Id",
        "Red2PR-Timestamp",
        "Red2PR-Key-Id",
        "Red2PR-Signature",
    ):
        partial = {k: v for k, v in headers.items() if k != dropped}
        assert (
            verify_webhook_delivery(
                secret=secret,
                headers=partial,
                body=body,
                now=timestamp,
                consumed_delivery_ids=set(),
            )
            is False
        ), dropped


def _assert_stack_healthy(stack_url: str) -> None:
    """Canonical health probe: exact 200 + ``status == "ok"`` payload.

    Red2PR has no legacy unauthenticated health route; a sub-500
    assertion would falsely pass on the resulting 404, so the canonical
    ``GET /api/v1/system/health`` contract is asserted exactly.
    """
    response = httpx.get(f"{stack_url.rstrip('/')}/api/v1/system/health", timeout=30)
    assert response.status_code == 200, response.text[:300]
    assert response.json().get("status") == "ok", response.text[:300]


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
    key_id = os.environ.get("RED2PR_LIVE_WEBHOOK_KEY_ID", "").strip() or "live-cert-v1"

    body = b'{"event":"red2pr.live_cert_probe"}'
    headers = build_probe_webhook_headers(
        secret.encode(),
        event_id="live-cert-probe-event",
        delivery_id="live-cert-probe-1",
        key_id=key_id,
        timestamp=int(time.time()),
        body=body,
    )
    response = httpx.post(url, content=body, headers=headers, timeout=30)
    assert response.status_code < 400, response.text[:300]


def test_live_channel_inapp_stack_health() -> None:
    _require_approval()
    stack_url = os.environ.get("RED2PR_LIVE_STACK_URL", "").strip()
    if not stack_url:
        pytest.fail(
            "RED2PR_LIVE_STACK_URL missing: in-app inbox leg needs the "
            "owner-provided disposable stack (recorded BLOCKED, not PASS)"
        )
    _assert_stack_healthy(stack_url)
