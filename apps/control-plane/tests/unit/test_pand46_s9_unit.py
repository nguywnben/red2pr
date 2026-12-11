"""PAND-46 (S9-Fix1) control-plane unit regressions (no PostgreSQL).

API-token instance-route guard in `IamService.authenticate_request`,
`RED2PR_RELEASE_MANIFEST` digest parity in `RunnerProfileRegistry`, and
Telegram egress-blocked error mapping.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import cast

import pytest
from starlette.requests import Request

from red2pr_control.core.egress import EgressBlockedError
from red2pr_control.core.errors import ForbiddenError, UnprocessableEntityError
from red2pr_control.iam.sessions import IamService
from red2pr_control.notifications.telegram.adapter import TelegramApiClient
from red2pr_control.orchestrator.reproducer import RunnerProfileRegistry


def _request(path: str) -> Request:
    return Request(
        scope={
            "type": "http",
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": path,
            "query_string": b"",
            "root_path": "",
            "headers": [(b"authorization", b"Bearer test-token")],
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
        }
    )


def _iam_service() -> IamService:
    return IamService(
        session_factory=cast("object", None),  # type: ignore[arg-type]
        totp_vault=cast("object", None),  # type: ignore[arg-type]
        iam_seed_key=b"x" * 32,
    )


BLOCKED_PATHS = (
    "/api/v1/setup",
    "/api/v1/setup/consents",
    "/api/v1/system",
    "/api/v1/system/workers",
    "/api/v1/auth/me",
    "/api/v1/me",
    "/api/v1/me/preferences",
    "/api/v1/workspaces",
    "/api/v1/workspaces/",
    "/api/v1/invitations/accept",
)


@pytest.mark.parametrize("path", BLOCKED_PATHS)
def test_api_token_blocked_on_instance_routes(path: str) -> None:
    service = _iam_service()
    with pytest.raises(ForbiddenError) as excinfo:
        asyncio.run(
            service.authenticate_request(
                _request(path), require_csrf=False, correlation_id="corr-pand46"
            )
        )
    assert excinfo.value.code == "api_token_endpoint_denied"


@pytest.mark.parametrize(
    "path",
    ("/api/v1/workspaces/ws-1", "/api/v1/workspaces/ws-1/repairs", "/api/v1/operations/op-1"),
)
def test_api_token_allowed_on_workspace_routes(path: str, monkeypatch: pytest.MonkeyPatch) -> None:
    service = _iam_service()

    async def _sentinel(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("token-auth-reached")

    monkeypatch.setattr("red2pr_control.iam.api_tokens.authenticate_api_token", _sentinel)
    with pytest.raises(RuntimeError, match="token-auth-reached"):
        asyncio.run(
            service.authenticate_request(
                _request(path), require_csrf=False, correlation_id="corr-pand46"
            )
        )


def test_release_manifest_digest_parity(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pinned = "cd" * 32
    manifest_path = tmp_path / "release.json"
    manifest_path.write_text(
        json.dumps(
            {
                "runner_images": {
                    "python-pytest-linux": {"digest": f"sha256:{pinned}"},
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("RED2PR_RELEASE_MANIFEST", str(manifest_path))
    registry = RunnerProfileRegistry()
    assert registry.get_manifest("python-pytest-linux").image_digest == pinned
    manifest, _commands = registry.resolve_profile_and_commands(
        "python-pytest-linux", ("pytest-repro",)
    )
    assert manifest.image_digest == pinned
    with pytest.raises(UnprocessableEntityError) as excinfo:
        registry.get_manifest("node-jest-linux")
    assert excinfo.value.code == "release_manifest_missing_profile"


def test_release_manifest_unreadable_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("RED2PR_RELEASE_MANIFEST", str(tmp_path / "missing.json"))
    with pytest.raises(ValueError, match="unreadable"):
        RunnerProfileRegistry()


def test_lazy_composition_wires_ca_resolver(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """api/app.py lazy path must build/store a CA resolver (PAND-46 fix 8)."""
    from types import SimpleNamespace

    from red2pr_control.api.app import _ensure_runtime_services

    monkeypatch.setenv("RED2PR_CA_BUNDLES_DIR", str(tmp_path / "ca-bundles"))
    app = SimpleNamespace(state=SimpleNamespace(iam_service=_iam_service()))
    _ensure_runtime_services(app)  # type: ignore[arg-type]
    assert getattr(app.state, "ca_bundle_resolver", None) is not None
    assert getattr(app.state, "github_integration_service", None) is not None


def test_telegram_maps_egress_blocked_to_403(monkeypatch: pytest.MonkeyPatch) -> None:
    class _BlockedClient:
        def __init__(self, **_kwargs: object) -> None:
            pass

        async def __aenter__(self) -> _BlockedClient:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def request(self, *_args: object, **_kwargs: object) -> object:
            raise EgressBlockedError(
                code="egress_denied",
                detail="blocked",
                adapter="telegram",
                target_url="https://api.telegram.org/",
            )

    monkeypatch.setattr("red2pr_control.core.egress.EgressSafeHttpClient", _BlockedClient)
    api = TelegramApiClient(
        token="12345:" + "A" * 32,
        egress_policy=object(),
    )
    result = asyncio.run(api.call("sendMessage", {"chat_id": "1", "text": "x"}))
    assert result.ok is False
    assert result.error_code == 403
