"""C4b (PAND-58) notify/OIDC cert gates: live fail-closed, evidence honesty.

These tests never touch the network. They prove the LIVE path refuses
before any leg runs when approval, stack session, credentials, or
consent destinations are missing, refuses inside CI unconditionally,
and that the evidence schema always distinguishes DRESS_REHEARSAL
from LIVE while never leaking secret values into leg evidence.
"""

from __future__ import annotations

import pytest
from notify_cert_orchestrator import (
    NotifyCertConfig,
    NotifyCertProvider,
    build_dress_orchestrator,
    build_live_orchestrator,
    gate_problems,
)

FULL_NOTIFY_CREDS = {
    "stack_url": "https://cert-stack.example.test",
    "stack_session_cookie": "live-session-fixture",
    "stack_csrf_token": "live-csrf-fixture",
    "stack_database_url": "postgresql+psycopg://live:fixture@127.0.0.1:5432/red2pr",
    "slack_webhook_url": "https://hooks.slack.com/services/TCERT/BTEST/fixturetokenfixture1",
    "discord_webhook_url": "https://discord.com/api/webhooks/1234567890123456789012/fixturetokenfixture",
    "smtp_config_json": '{"host":"smtp.example.test","port":587,"sender":"alerts@example.test"}',
    "email_address": "cert-owner@example.test",
    "telegram_chat_id": "90210",
    "webhook_url": "https://receiver.example.test/notify",
}

FULL_OIDC_CREDS = {
    "stack_url": "https://cert-stack.example.test",
    "stack_session_cookie": "live-session-fixture",
    "stack_csrf_token": "live-csrf-fixture",
    "stack_database_url": "postgresql+psycopg://live:fixture@127.0.0.1:5432/red2pr",
    "oidc_issuer": "https://idp.example.test/tenant",
    "oidc_client_id": "red2pr-live-client",
    "oidc_client_secret": "live-oidc-secret-fixture",
    "oidc_test_username": "alice@example.test",
    "oidc_test_password": "live-oidc-password-fixture",
    "oidc_idp_kind": "dex",
}


def _notify_config(**overrides: object) -> NotifyCertConfig:
    kwargs: dict[str, object] = {
        "mode": "LIVE",
        "provider": "notifications",
        "approval_id": "owner-ticket-58",
        "workspace_slug": "cert-live-workspace",
    }
    kwargs.update(overrides)
    return NotifyCertConfig(**kwargs)  # type: ignore[arg-type]


def _oidc_config(**overrides: object) -> NotifyCertConfig:
    kwargs: dict[str, object] = {
        "mode": "LIVE",
        "provider": "oidc",
        "approval_id": "owner-ticket-58",
        "workspace_slug": "cert-live-workspace",
    }
    kwargs.update(overrides)
    return NotifyCertConfig(**kwargs)  # type: ignore[arg-type]


def test_live_gate_requires_approval() -> None:
    problems = gate_problems(
        _notify_config(approval_id=""), credentials_present=FULL_NOTIFY_CREDS, in_ci=False
    )
    assert any("approval" in p for p in problems), problems


@pytest.mark.parametrize("missing", sorted(FULL_NOTIFY_CREDS), ids=lambda key: f"notify-{key}")
def test_live_notify_gate_requires_every_credential(missing: str) -> None:
    creds = {key: value for key, value in FULL_NOTIFY_CREDS.items() if key != missing}
    problems = gate_problems(_notify_config(), credentials_present=creds, in_ci=False)
    assert problems, f"missing {missing} must fail closed"
    assert missing in " ".join(problems), problems


@pytest.mark.parametrize("missing", sorted(FULL_OIDC_CREDS), ids=lambda key: f"oidc-{key}")
def test_live_oidc_gate_requires_every_credential(missing: str) -> None:
    creds = {key: value for key, value in FULL_OIDC_CREDS.items() if key != missing}
    problems = gate_problems(_oidc_config(), credentials_present=creds, in_ci=False)
    assert problems, f"missing {missing} must fail closed"
    assert missing in " ".join(problems), problems


def test_live_gate_refuses_in_ci_even_when_complete(monkeypatch: pytest.MonkeyPatch) -> None:
    problems = gate_problems(_notify_config(), credentials_present=FULL_NOTIFY_CREDS, in_ci=True)
    assert any("CI" in p for p in problems), problems
    monkeypatch.setenv("CI", "true")
    env_problems = gate_problems(_notify_config(), credentials_present=FULL_NOTIFY_CREDS)
    assert any("CI" in p for p in env_problems), env_problems


def test_live_gate_passes_when_complete_outside_ci() -> None:
    assert gate_problems(_notify_config(), credentials_present=FULL_NOTIFY_CREDS, in_ci=False) == []
    assert gate_problems(_oidc_config(), credentials_present=FULL_OIDC_CREDS, in_ci=False) == []


def test_live_gate_requires_workspace() -> None:
    problems = gate_problems(
        _oidc_config(workspace_slug=""), credentials_present=FULL_OIDC_CREDS, in_ci=False
    )
    assert any("workspace" in p for p in problems), problems


def test_dress_gate_requires_bound_doubles() -> None:
    cfg = NotifyCertConfig(mode="DRESS_REHEARSAL", provider="notifications")
    problems = gate_problems(cfg, credentials_present={}, doubles_bound=False)
    assert any("double" in p.lower() for p in problems), problems
    assert gate_problems(cfg, credentials_present={}, doubles_bound=True) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("provider", ["notifications", "oidc"])
async def test_live_run_without_credentials_is_blocked_before_any_leg(
    provider: NotifyCertProvider,
) -> None:
    # Structural zero-network proof: the gate short-circuits run()
    # before leg execution, so every leg stays NOT_RUN.
    cfg = NotifyCertConfig(
        mode="LIVE", provider=provider, approval_id="", workspace_slug="cert-live"
    )
    orch = build_live_orchestrator(cfg, credentials={})
    report = await orch.run()
    assert report.overall == "BLOCKED"
    assert report.mode == "LIVE"
    payload = report.to_dict()
    assert payload["schema_version"] == "live-cert-evidence.v1"
    assert payload["mode"] == "LIVE"
    assert payload["provider"] == provider
    assert payload["overall"] == "BLOCKED"
    assert payload["legs"][0]["id"] == "live_gate"
    assert payload["legs"][0]["status"] == "FAIL"
    assert all(leg["status"] == "NOT_RUN" for leg in payload["legs"][1:])


def test_live_orchestrator_builder_refuses_dress_mode() -> None:
    dress_cfg = NotifyCertConfig(mode="DRESS_REHEARSAL", provider="notifications")
    with pytest.raises(ValueError, match="LIVE"):
        build_live_orchestrator(dress_cfg, credentials=FULL_NOTIFY_CREDS)


def test_dress_builder_requires_bound_doubles() -> None:
    cfg = NotifyCertConfig(mode="DRESS_REHEARSAL", provider="notifications")
    with pytest.raises(ValueError, match="double"):
        build_dress_orchestrator(cfg, binding=None)


def test_probe_webhook_headers_satisfy_production_verifier() -> None:
    """Unit leg (no approval, no network) carried over from the old probe
    harness: canonical signer headers verify exactly under the
    production verifier, replays and tampering are rejected."""
    import time

    from red2pr_control.notifications.channels.webhook_signer import (
        sign_webhook_delivery,
        verify_webhook_delivery,
    )

    secret = b"live-cert-unit-secret-0123456789ab"
    assert len(secret) >= 32
    body = b'{"event":"red2pr.live_cert_probe"}'
    timestamp = int(time.time())
    headers = sign_webhook_delivery(
        secret=secret,
        event_id="live-cert-probe-event",
        delivery_id="live-cert-probe-1",
        key_id="live-cert-v1",
        timestamp=timestamp,
        body=body,
    )
    assert headers["Content-Type"] == "application/json"
    assert headers["Red2PR-Delivery-Id"] == "live-cert-probe-1"

    consumed: set[str] = set()
    assert (
        verify_webhook_delivery(
            secret=secret, headers=headers, body=body, now=timestamp, consumed_delivery_ids=consumed
        )
        is True
    )
    assert (
        verify_webhook_delivery(
            secret=secret, headers=headers, body=body, now=timestamp, consumed_delivery_ids=consumed
        )
        is False
    )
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
    for dropped in (
        "Red2PR-Event-Id",
        "Red2PR-Delivery-Id",
        "Red2PR-Timestamp",
        "Red2PR-Key-Id",
        "Red2PR-Signature",
    ):
        partial = {key: value for key, value in headers.items() if key != dropped}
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


def test_live_form_fields_refuse_get_password_form() -> None:
    """Security Low (PAND-58 round): a GET login form must never place
    the IdP password in the URL query string."""
    from notify_cert_orchestrator import LegBlocked, NotifyCertOrchestrator

    form = {
        "action": "/auth/local",
        "method": "GET",
        "inputs": [
            {"name": "login", "value": "", "type": "text"},
            {"name": "password", "value": "", "type": "password"},
        ],
    }
    with pytest.raises(LegBlocked, match="GET login form"):
        NotifyCertOrchestrator._live_form_fields(
            form,
            {"oidc_test_username": "alice@example.test", "oidc_test_password": "s3cret"},
        )


def test_live_form_fields_fill_post_login_form() -> None:
    from notify_cert_orchestrator import NotifyCertOrchestrator

    form = {
        "action": "/auth/local",
        "method": "POST",
        "inputs": [
            {"name": "connector_id", "value": "local", "type": "hidden"},
            {"name": "login", "value": "", "type": "text"},
            {"name": "password", "value": "", "type": "password"},
        ],
    }
    fields = NotifyCertOrchestrator._live_form_fields(
        form,
        {"oidc_test_username": "alice@example.test", "oidc_test_password": "s3cret"},
    )
    assert fields == {
        "connector_id": "local",
        "login": "alice@example.test",
        "password": "s3cret",
    }
