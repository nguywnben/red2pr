"""PAND-35 (S3C) provider-adapter, Telegram/SMTP transport, and purge-path evidence.

Hermetic unit tests with fake transports: GitHub pagination + Commit Statuses +
executable-mode preservation + poll date window, GitLab workflow-config signature
alignment + pagination + push CAS, Telegram polling HTTP loopback, configurable
SMTP TLS ports, and the canonical shared purge-path validator.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from py_contracts.crypto import KeyRing
from red2pr_control.core.egress import EgressPolicyEngine
from red2pr_control.integrations.base import ProviderConnectionContext, ProviderError
from red2pr_control.integrations.github_app import GitHubAppAdapter
from red2pr_control.integrations.gitlab_client import GitLabAdapter
from red2pr_control.notifications.channels import smtp_adapter
from red2pr_control.notifications.channels.smtp_adapter import SmtpNotificationAdapter
from red2pr_control.notifications.dispatcher import NotificationSendRequest
from red2pr_control.notifications.telegram.commands import TelegramBotSettings

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)


def _gh_ctx() -> ProviderConnectionContext:
    return ProviderConnectionContext(
        workspace_id="ws-1",
        connection_id="conn-1",
        provider="github",
        base_url="https://api.github.com",
        app_id="123",
        client_id=None,
        installation_id="99",
        credential_secret_ref="sec_gh",
        webhook_secret_ref=None,
    )


def _gl_ctx() -> ProviderConnectionContext:
    return ProviderConnectionContext(
        workspace_id="ws-1",
        connection_id="conn-2",
        provider="gitlab",
        base_url="https://gitlab.com",
        app_id=None,
        client_id=None,
        installation_id=None,
        credential_secret_ref="sec_gl",
        webhook_secret_ref=None,
    )


def _response(
    status: int = 200,
    *,
    json_body: Any = None,
    text: str = "",
    headers: Mapping[str, str] | None = None,
) -> httpx.Response:
    if json_body is not None:
        return httpx.Response(status, json=json_body, headers=dict(headers or {}))
    return httpx.Response(status, text=text, headers=dict(headers or {}))


def _query(url: str) -> dict[str, list[str]]:
    return parse_qs(urlparse(url).query)


def _github_adapter(
    handler: Any,
) -> GitHubAppAdapter:
    adapter = GitHubAppAdapter(vault=cast(Any, object()), egress_policy=EgressPolicyEngine())

    async def _token(*_args: Any, **_kwargs: Any) -> str:
        return "gh-token"

    async def _send(method: str, url: str, **kwargs: Any) -> httpx.Response:
        response: httpx.Response = await handler(method, url, kwargs.get("json_body"))
        return response

    adapter._get_jit_installation_token = _token  # type: ignore[method-assign]
    adapter._send_request = _send  # type: ignore[method-assign]
    return adapter


def _gitlab_adapter(handler: Any) -> GitLabAdapter:
    adapter = GitLabAdapter(vault=cast(Any, object()))

    async def _token(*_args: Any, **_kwargs: Any) -> str:
        return "gl-token"

    async def _send(method: str, url: str, **kwargs: Any) -> httpx.Response:
        response: httpx.Response = await handler(method, url, kwargs.get("json_body"))
        return response

    adapter._resolve_token = _token  # type: ignore[method-assign]
    adapter._send_request = _send  # type: ignore[method-assign]
    return adapter


@pytest.mark.asyncio
async def test_github_list_jobs_paginates_until_total_count() -> None:
    seen_pages: list[str] = []

    async def handler(method: str, url: str, _body: Any) -> httpx.Response:
        assert method == "GET"
        page = _query(url)["page"][0]
        seen_pages.append(page)
        if page == "1":
            jobs = [{"id": 1, "name": "build"}, {"id": 2, "name": "test"}]
        else:
            jobs = [{"id": 3, "name": "lint"}]
        return _response(json_body={"total_count": 3, "jobs": jobs})

    adapter = _github_adapter(handler)
    records = await adapter.list_jobs(
        cast(Any, None), _gh_ctx(), repo_full_name="acme/widgets", external_run_id="42", now=NOW
    )
    assert [r.external_job_id for r in records] == ["1", "2", "3"]
    assert seen_pages == ["1", "2"]


@pytest.mark.asyncio
async def test_github_artifact_metadata_paginates() -> None:
    async def handler(_method: str, url: str, _body: Any) -> httpx.Response:
        page = _query(url)["page"][0]
        artifacts = (
            [{"id": 7, "name": "a.zip", "size_in_bytes": 10}]
            if page == "1"
            else [{"id": 8, "name": "b.zip", "size_in_bytes": 20}]
        )
        return _response(json_body={"total_count": 2, "artifacts": artifacts})

    adapter = _github_adapter(handler)
    records = await adapter.get_artifact_metadata(
        cast(Any, None), _gh_ctx(), repo_full_name="acme/widgets", external_run_id="42", now=NOW
    )
    assert [r.external_artifact_id for r in records] == ["7", "8"]


@pytest.mark.asyncio
async def test_github_remote_checks_paginate_and_include_commit_statuses() -> None:
    async def handler(_method: str, url: str, _body: Any) -> httpx.Response:
        parsed = urlparse(url)
        if parsed.path.endswith("/check-runs"):
            page = _query(url)["page"][0]
            runs = (
                [{"id": 1, "name": "ci/build", "status": "completed", "conclusion": "success"}]
                if page == "1"
                else [
                    {
                        "id": 2,
                        "name": "ci/test",
                        "status": "completed",
                        "conclusion": "failure",
                    }
                ]
            )
            return _response(json_body={"total_count": 2, "check_runs": runs})
        if parsed.path.endswith("/status"):
            return _response(
                json_body={
                    "state": "success",
                    "total_count": 1,
                    "statuses": [
                        {"id": 51, "context": "legacy/deploy", "state": "success"},
                        {"id": 52, "context": "legacy/lint", "state": "pending"},
                    ],
                }
            )
        raise AssertionError(f"unexpected url {url}")

    adapter = _github_adapter(handler)
    checks = await adapter.get_remote_checks(
        cast(Any, None),
        _gh_ctx(),
        repo_full_name="acme/widgets",
        head_sha="a" * 40,
        now=NOW,
    )
    by_name = {c.name: c for c in checks}
    assert by_name["ci/build"].conclusion == "success"
    assert by_name["ci/test"].conclusion == "failure"
    assert by_name["legacy/deploy"].status == "completed"
    assert by_name["legacy/deploy"].conclusion == "success"
    assert by_name["legacy/lint"].status == "in_progress"
    assert by_name["legacy/lint"].head_sha == "a" * 40


@pytest.mark.asyncio
async def test_github_remote_checks_tolerate_statuses_403() -> None:
    # Reviewer-required: installations registered before the statuses
    # permission existed may 403 on /status; check-runs must still return.
    async def handler(_method: str, url: str, _body: Any) -> httpx.Response:
        parsed = urlparse(url)
        if parsed.path.endswith("/check-runs"):
            return _response(
                json_body={
                    "total_count": 1,
                    "check_runs": [
                        {
                            "id": 1,
                            "name": "ci/build",
                            "status": "completed",
                            "conclusion": "success",
                        }
                    ],
                }
            )
        if parsed.path.endswith("/status"):
            return _response(403, json_body={"message": "Forbidden"})
        raise AssertionError(f"unexpected url {url}")

    adapter = _github_adapter(handler)
    checks = await adapter.get_remote_checks(
        cast(Any, None),
        _gh_ctx(),
        repo_full_name="acme/widgets",
        head_sha="a" * 40,
        now=NOW,
    )
    assert [c.name for c in checks] == ["ci/build"]
    assert checks[0].conclusion == "success"


@pytest.mark.asyncio
async def test_github_push_preserves_executable_mode_from_parent_tree() -> None:
    captured: dict[str, Any] = {}

    async def handler(method: str, url: str, body: Any) -> httpx.Response:
        parsed = urlparse(url)
        if method == "GET" and "/git/commits/" in parsed.path:
            return _response(json_body={"tree": {"sha": "a" * 40}})
        if method == "GET" and "/git/trees/" in parsed.path:
            return _response(
                json_body={
                    "truncated": False,
                    "tree": [
                        {"path": "run.sh", "mode": "100755", "type": "blob"},
                        {"path": "app.py", "mode": "100644", "type": "blob"},
                    ],
                }
            )
        if method == "POST" and parsed.path.endswith("/git/trees"):
            captured["tree_entries"] = body["tree"]
            return _response(json_body={"sha": "b" * 40})
        if method == "POST" and parsed.path.endswith("/git/commits"):
            return _response(json_body={"sha": "c" * 40})
        if method == "PATCH":
            return _response(json_body={})
        raise AssertionError(f"unexpected {method} {url}")

    adapter = _github_adapter(handler)
    sha = await adapter.push_commit(
        cast(Any, None),
        _gh_ctx(),
        repo_full_name="acme/widgets",
        branch_name="red2pr/fix-1",
        expected_parent_sha="p" * 40,
        commit_message="fix: x",
        file_changes={"run.sh": "#!/bin/sh\necho hi\n", "app.py": "x = 1\n", "old.py": None},
        now=NOW,
    )
    assert sha == "c" * 40
    modes = {e["path"]: e["mode"] for e in captured["tree_entries"]}
    assert modes == {"run.sh": "100755", "app.py": "100644", "old.py": "100644"}


@pytest.mark.asyncio
async def test_github_poll_uses_date_granular_created_window() -> None:
    seen: list[str] = []

    async def handler(_method: str, url: str, _body: Any) -> httpx.Response:
        seen.append(url)
        return _response(json_body={"total_count": 0, "workflow_runs": []})

    adapter = _github_adapter(handler)
    await adapter.poll_runs(
        cast(Any, None),
        _gh_ctx(),
        repo_full_name="acme/widgets",
        since_cursor="2026-12-10T12:00:00Z",
        now=NOW,
    )
    created = _query(seen[0])["created"][0]
    # GitHub's created filter is date-granular; the window floors to the prior
    # calendar day so completions landing after the cursor are not missed.
    assert created == ">=2026-12-09"


@pytest.mark.asyncio
async def test_gitlab_resolve_workflow_config_matches_base_signature() -> None:
    async def handler(_method: str, url: str, _body: Any) -> httpx.Response:
        if "ref=missing" in url:
            return _response(404, json_body={"message": "404 Not found"})
        return _response(text="stages:\n  - test\n")

    adapter = _gitlab_adapter(handler)
    configs = await adapter.resolve_workflow_config(
        cast(Any, None), _gl_ctx(), repo_full_name="acme/widgets", ref="main", now=NOW
    )
    assert configs == {".gitlab-ci.yml": "stages:\n  - test\n"}
    missing = await adapter.resolve_workflow_config(
        cast(Any, None), _gl_ctx(), repo_full_name="acme/widgets", ref="missing", now=NOW
    )
    assert missing == {}


@pytest.mark.asyncio
async def test_gitlab_artifact_metadata_and_remote_checks_paginate() -> None:
    async def handler(_method: str, url: str, _body: Any) -> httpx.Response:
        parsed = urlparse(url)
        page = _query(url).get("page", ["1"])[0]
        if parsed.path.endswith("/jobs"):
            job = (
                {"id": 11, "artifacts": [{"file_type": "archive", "filename": "a.zip"}]}
                if page == "1"
                else {"id": 12, "artifacts": [{"file_type": "archive", "filename": "b.zip"}]}
            )
            headers = {"x-next-page": "2"} if page == "1" else {"x-next-page": ""}
            return _response(json_body=[job], headers=headers)
        if parsed.path.endswith("/statuses"):
            item = (
                {"id": 21, "name": "pipe/a", "status": "success", "allow_failure": False}
                if page == "1"
                else {"id": 22, "name": "pipe/b", "status": "failed", "allow_failure": True}
            )
            headers = {"x-next-page": "2"} if page == "1" else {"x-next-page": ""}
            return _response(json_body=[item], headers=headers)
        raise AssertionError(f"unexpected url {url}")

    adapter = _gitlab_adapter(handler)
    artifacts = await adapter.get_artifact_metadata(
        cast(Any, None), _gl_ctx(), repo_full_name="acme/widgets", external_run_id="77", now=NOW
    )
    assert [a.name for a in artifacts] == ["a.zip", "b.zip"]
    checks = await adapter.get_remote_checks(
        cast(Any, None), _gl_ctx(), repo_full_name="acme/widgets", head_sha="a" * 40, now=NOW
    )
    assert [c.name for c in checks] == ["pipe/a", "pipe/b"]
    assert checks[1].required is False


@pytest.mark.asyncio
async def test_gitlab_push_rechecks_branch_tip_immediately_before_commit() -> None:
    branch_gets = 0
    commits_posted = False

    async def handler(method: str, url: str, _body: Any) -> httpx.Response:
        nonlocal branch_gets, commits_posted
        parsed = urlparse(url)
        if method == "GET" and "/repository/branches/" in parsed.path:
            branch_gets += 1
            # The tip moves after the first read (e.g. while per-file existence
            # probes run); the pre-commit recheck must catch the CAS failure.
            tip = "p" * 40 if branch_gets == 1 else "m" * 40
            return _response(json_body={"commit": {"id": tip}})
        if method == "GET" and "/repository/files/" in parsed.path:
            return _response(404, json_body={"message": "404 Not found"})
        if method == "POST" and parsed.path.endswith("/repository/commits"):
            commits_posted = True
            return _response(json_body={"id": "n" * 40})
        raise AssertionError(f"unexpected {method} {url}")

    adapter = _gitlab_adapter(handler)
    with pytest.raises(ProviderError) as excinfo:
        await adapter.push_commit(
            cast(Any, None),
            _gl_ctx(),
            repo_full_name="acme/widgets",
            branch_name="red2pr/fix-1",
            expected_parent_sha="p" * 40,
            commit_message="fix: x",
            file_changes={"app.py": "x = 1\n"},
            now=NOW,
        )
    assert excinfo.value.code == "STALE_SHA"
    assert commits_posted is False


@pytest.mark.asyncio
async def test_gitlab_push_rejects_commit_whose_parent_moved() -> None:
    async def handler(method: str, url: str, _body: Any) -> httpx.Response:
        parsed = urlparse(url)
        if method == "GET" and "/repository/branches/" in parsed.path:
            return _response(json_body={"commit": {"id": "p" * 40}})
        if method == "GET" and "/repository/files/" in parsed.path:
            return _response(404, json_body={"message": "404 Not found"})
        if method == "POST" and parsed.path.endswith("/repository/commits"):
            return _response(json_body={"id": "n" * 40, "parent_ids": ["m" * 40]}, status=201)
        raise AssertionError(f"unexpected {method} {url}")

    adapter = _gitlab_adapter(handler)
    with pytest.raises(ProviderError) as excinfo:
        await adapter.push_commit(
            cast(Any, None),
            _gl_ctx(),
            repo_full_name="acme/widgets",
            branch_name="red2pr/fix-1",
            expected_parent_sha="p" * 40,
            commit_message="fix: x",
            file_changes={"app.py": "x = 1\n"},
            now=NOW,
        )
    assert excinfo.value.code == "STALE_SHA"


def _telegram_settings(mode: str, base_url: str) -> TelegramBotSettings:
    return TelegramBotSettings(
        bot_id="primary",
        username="red2pr_test_bot",
        mode=mode,
        public_base_url=base_url,
        token="12345:" + "A" * 32,
        webhook_secret="w" * 40,
    )


def test_telegram_polling_allows_loopback_http_but_webhook_requires_https() -> None:
    _telegram_settings("polling", "http://127.0.0.1:8080")
    _telegram_settings("polling", "https://control.example")
    _telegram_settings("webhook", "https://control.example")
    with pytest.raises(ValueError, match="HTTPS"):
        _telegram_settings("polling", "http://control.example")
    with pytest.raises(ValueError, match="HTTPS"):
        _telegram_settings("webhook", "http://127.0.0.1:8080")


def _smtp_request() -> NotificationSendRequest:
    return NotificationSendRequest(
        workspace_id="ws-1",
        delivery_id="delivery-1",
        event_id="event-1",
        correlation_id="corr-1",
        channel="email",
        address="owner@example.test",
        secret_ref="secret-ref",
        title="Alert",
        body="Body",
        severity="error",
        deep_link=None,
        request_digest="d" * 64,
        event_type="instance.backup.failed",
    )


class _SmtpEgressStub:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def evaluate_and_resolve(self, *, adapter: str, url: httpx.URL) -> object:
        assert adapter == "smtp"
        self.calls.append(url.host)
        return type("Endpoint", (), {"pinned_ips": [ipaddress.ip_address("192.0.2.10")]})()


class _SmtpStub:
    def __init__(self, host: str, actual_port: int, **kwargs: object) -> None:
        self.host = host
        self.port = actual_port

    def ehlo(self) -> None: ...
    def has_extn(self, name: str) -> bool:
        return name == "starttls"

    def starttls(self, *, context: object) -> None: ...
    def login(self, username: str, password: str) -> None: ...
    def send_message(
        self, _message: object, *, from_addr: str, to_addrs: list[str]
    ) -> dict[str, Any]:
        return {}

    def close(self) -> None: ...


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tls_mode", "port", "transport_name"),
    [
        ("starttls", 25, "_PinnedSMTP"),
        ("starttls", 587, "_PinnedSMTP"),
        ("ssl", 465, "_PinnedSMTPSSL"),
        ("ssl", 994, "_PinnedSMTPSSL"),
    ],
)
async def test_smtp_accepts_registered_tls_ports(
    monkeypatch: pytest.MonkeyPatch, tls_mode: str, port: int, transport_name: str
) -> None:
    monkeypatch.setattr(smtp_adapter, transport_name, _SmtpStub)

    async def resolve(_request: NotificationSendRequest) -> bytes:
        return json.dumps(
            {
                "host": "mail.example.test",
                "port": port,
                "sender": "alerts@example.test",
                "tls_mode": tls_mode,
            }
        ).encode()

    adapter = SmtpNotificationAdapter(
        resolve_secret=resolve, egress_policy=cast(Any, _SmtpEgressStub())
    )
    result = await adapter.deliver(_smtp_request())
    assert result.http_status == 250
    assert result.error_code is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tls_mode", "port"),
    [("starttls", 465), ("ssl", 587), ("starttls", 8025), ("ssl", 2525)],
)
async def test_smtp_rejects_tls_mode_port_mismatch(
    monkeypatch: pytest.MonkeyPatch, tls_mode: str, port: int
) -> None:
    monkeypatch.setattr(smtp_adapter, "_PinnedSMTP", _SmtpStub)
    monkeypatch.setattr(smtp_adapter, "_PinnedSMTPSSL", _SmtpStub)

    async def resolve(_request: NotificationSendRequest) -> bytes:
        return json.dumps(
            {
                "host": "mail.example.test",
                "port": port,
                "sender": "alerts@example.test",
                "tls_mode": tls_mode,
            }
        ).encode()

    adapter = SmtpNotificationAdapter(
        resolve_secret=resolve, egress_policy=cast(Any, _SmtpEgressStub())
    )
    result = await adapter.deliver(_smtp_request())
    assert result.http_status == 400
    assert result.error_code == "invalid_smtp_config"


def test_purge_path_validator_is_shared_and_confined(tmp_path: Path) -> None:
    from py_contracts.purge_path import UnsafePurgePath, validate_owned_purge_path
    from red2pr_cli.commands import _validate_purge_path
    from red2pr_control.operations.uninstall import validate_purge_path

    root = tmp_path / "data"
    child = root / "cache"
    child.mkdir(parents=True)

    assert validate_owned_purge_path(child, owned_roots=(root,)) == child.resolve()
    assert validate_owned_purge_path(root, owned_roots=(root,)) == root.resolve()
    # Both runtime copies delegate to the same canonical validator.
    assert _validate_purge_path(child, (root,)) == child.resolve()
    assert validate_purge_path(child, owned_roots=(root,)) == child.resolve()

    with pytest.raises(UnsafePurgePath):
        validate_owned_purge_path(tmp_path, owned_roots=(root,))
    with pytest.raises(UnsafePurgePath):
        validate_owned_purge_path(Path.home(), owned_roots=(Path.home(),))

    link = root / "link"
    link.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(UnsafePurgePath):
        validate_owned_purge_path(link / "child", owned_roots=(root,))

    # The checkpoint KeyRing type stays importable for doctor probes.
    assert KeyRing().get("missing") is None
