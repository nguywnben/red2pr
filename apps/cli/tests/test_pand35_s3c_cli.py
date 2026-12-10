"""PAND-35 (S3C) CLI completion evidence: flag parsing, Origin+CSRF cookie,
docs/16 exit codes, RED2PR_DATA_DIR purge roots, and flags under the existing
ADR-045 eleven commands (worker drain, logs filters, backup --output,
doctor --config, status --reconcile).
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from py_contracts.primitives import parse_uuid7_timestamp_ms
from red2pr_cli import main as cli_main
from red2pr_cli.commands import CliResult, execute_command
from red2pr_cli.exit_codes import (
    AUTH_OR_STEP_UP,
    BACKUP_OR_RESTORE_INTEGRITY,
    CONFLICT,
    EXTERNAL_DEPENDENCY_BLOCKED,
    OK,
    PREREQUISITE_OR_SIGNATURE,
    RUNTIME_DEGRADED,
    USAGE_OR_CONFIG,
)

API = "https://control.example"


def _recorder(status: int = 200, payload: bytes = b'{"ok":true}'):
    calls: list[tuple[Any, ...]] = []

    def http_call(*args: Any) -> tuple[int, bytes]:
        calls.append(args)
        return status, payload

    return calls, http_call


def test_main_remainder_passes_flags_through(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_execute(command: str, *, args: Any = (), **_kwargs: Any) -> CliResult:
        seen["command"] = command
        seen["args"] = list(args)
        return CliResult(OK, "done")

    monkeypatch.setattr(cli_main, "execute_command", fake_execute)
    assert cli_main.main(["setup", "--bootstrap-link"]) == OK
    assert seen == {"command": "setup", "args": ["--bootstrap-link"]}
    assert cli_main.main(["restore", "--backup-id", "b-1", "--dry-run"]) == OK
    assert seen["args"] == ["--backup-id", "b-1", "--dry-run"]


def test_mutations_send_origin_and_matching_csrf_cookie() -> None:
    calls, http_call = _recorder(201, b'{"id":"backup-1"}')
    result = execute_command(
        "backup",
        environ={
            "RED2PR_API_URL": API,
            "RED2PR_SESSION_COOKIE": "red2pr_session=sess-1; red2pr_csrf=stale",
            "RED2PR_CSRF_TOKEN": "fresh-csrf",
        },
        http_call=http_call,
    )
    assert result.exit_code == OK
    headers = calls[0][3]
    assert headers["Origin"] == API
    assert headers["X-CSRF-Token"] == "fresh-csrf"
    cookie = headers["Cookie"]
    assert "red2pr_session=sess-1" in cookie
    assert "red2pr_csrf=fresh-csrf" in cookie
    assert "red2pr_csrf=stale" not in cookie


@pytest.mark.parametrize(
    ("http_status", "payload", "expected"),
    [
        (401, b'{"code":"unauthenticated"}', AUTH_OR_STEP_UP),
        (403, b'{"code":"forbidden"}', AUTH_OR_STEP_UP),
        (404, b'{"code":"not_found"}', PREREQUISITE_OR_SIGNATURE),
        (409, b'{"code":"worker_version_conflict"}', CONFLICT),
        (409, b'{"code":"backup_digest_mismatch"}', BACKUP_OR_RESTORE_INTEGRITY),
        (412, b'{"code":"precondition_failed"}', CONFLICT),
        (422, b'{"code":"validation"}', USAGE_OR_CONFIG),
        (500, b'{"code":"internal"}', RUNTIME_DEGRADED),
        (503, b'{"code":"signer_unavailable"}', EXTERNAL_DEPENDENCY_BLOCKED),
        (0, b"", RUNTIME_DEGRADED),
    ],
)
def test_exit_codes_align_with_docs16(http_status: int, payload: bytes, expected: int) -> None:
    _calls, http_call = _recorder(http_status, payload)
    result = execute_command(
        "status",
        environ={"RED2PR_API_URL": API, "RED2PR_CSRF_TOKEN": "csrf"},
        http_call=http_call,
    )
    assert result.exit_code == expected


def test_docs16_exit_values_are_stable() -> None:
    import red2pr_cli.exit_codes as codes

    assert codes.OK == 0
    assert codes.USAGE_OR_CONFIG == 2
    assert codes.AUTH_OR_STEP_UP == 3
    assert codes.PREREQUISITE_OR_SIGNATURE == 4
    assert codes.EXTERNAL_DEPENDENCY_BLOCKED == 5
    assert codes.BACKUP_OR_RESTORE_INTEGRITY == 6
    assert codes.RUNTIME_DEGRADED == 7
    assert codes.CONFLICT == 8


def test_purge_uses_red2pr_data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "red2pr_cli.commands._uninstall_services",
        lambda *_args: CliResult(OK, "Red2PR services would be removed."),
    )
    root = tmp_path / "data"
    target = root / "cache"
    target.mkdir(parents=True)
    preview = execute_command(
        "uninstall",
        args=("--purge", "--path", str(target), "--dry-run"),
        environ={"RED2PR_DATA_DIR": str(root)},
    )
    assert preview.exit_code == OK
    assert target.is_dir()
    # Purging an entire configured root warns explicitly (Security Low).
    root_preview = execute_command(
        "uninstall",
        args=("--purge", "--path", str(root), "--dry-run"),
        environ={"RED2PR_DATA_DIR": str(root)},
    )
    assert root_preview.exit_code == OK
    assert "entire configured Red2PR root" in root_preview.output


def test_worker_drain_posts_action_with_idempotency_key() -> None:
    calls, http_call = _recorder(202, b'{"state":"accepted"}')
    result = execute_command(
        "worker",
        args=("drain", "--worker-id", "worker-7", "--reason", "maintenance window"),
        environ={
            "RED2PR_API_URL": API,
            "RED2PR_SESSION_COOKIE": "red2pr_session=sess-1",
            "RED2PR_CSRF_TOKEN": "csrf-1",
        },
        http_call=http_call,
    )
    assert result.exit_code == OK
    url, method, body, headers = calls[0]
    assert url == f"{API}/api/v1/system/workers/worker-7/actions"
    assert method == "POST"
    assert json.loads(body) == {"action": "drain", "reason": "maintenance window"}
    assert headers["Origin"] == API
    parse_uuid7_timestamp_ms(headers["Idempotency-Key"])


def test_worker_drain_requires_id_and_reason_without_network() -> None:
    def boom(*_args: Any) -> tuple[int, bytes]:
        raise AssertionError("network must not be called")

    missing = execute_command(
        "worker",
        args=("drain",),
        environ={"RED2PR_API_URL": API, "RED2PR_CSRF_TOKEN": "csrf-1"},
        http_call=boom,
    )
    assert missing.exit_code == USAGE_OR_CONFIG
    unknown = execute_command(
        "worker",
        args=("explode",),
        environ={"RED2PR_API_URL": API, "RED2PR_CSRF_TOKEN": "csrf-1"},
        http_call=boom,
    )
    assert unknown.exit_code == USAGE_OR_CONFIG


def test_logs_since_and_component_filter(tmp_path: Path) -> None:
    log_root = tmp_path / "logs"
    log_root.mkdir()
    log_file = log_root / "control.log"
    log_file.write_text(
        "2026-12-10T09:00:00Z [api] old line\n"
        "  old continuation detail\n"
        "2026-12-10T13:00:00Z [api] new api line\n"
        "  api continuation detail\n"
        "2026-12-10T13:05:00Z [worker] new worker line\n"
        "untimestamped line\n",
        encoding="utf-8",
    )
    env = {"RED2PR_LOG_FILE": str(log_file), "RED2PR_LOG_DIRECTORY": str(log_root)}

    since = execute_command("logs", args=("--since", "2026-12-10T12:00:00Z"), environ=env)
    assert since.exit_code == OK
    assert "old line" not in since.output
    # Continuation lines inherit the previous entry's timestamp.
    assert "old continuation detail" not in since.output
    assert "api continuation detail" in since.output
    assert "new api line" in since.output

    component = execute_command("logs", args=("--component", "worker"), environ=env)
    assert component.exit_code == OK
    assert "new worker line" in component.output
    assert "new api line" not in component.output

    invalid = execute_command("logs", args=("--since", "not-a-date"), environ=env)
    assert invalid.exit_code == USAGE_OR_CONFIG


def test_backup_output_writes_receipt_file(tmp_path: Path) -> None:
    calls, http_call = _recorder(201, b'{"id":"backup-1","state":"succeeded"}')
    output_path = tmp_path / "receipts" / "backup.json"
    result = execute_command(
        "backup",
        args=("--output", str(output_path)),
        environ={"RED2PR_API_URL": API, "RED2PR_CSRF_TOKEN": "csrf-1"},
        http_call=http_call,
    )
    assert result.exit_code == OK
    assert json.loads(output_path.read_text(encoding="utf-8"))["id"] == "backup-1"
    if os.name == "posix":
        assert stat.S_IMODE(output_path.stat().st_mode) == 0o600
    assert "backup-1" in result.output
    assert calls[0][0].endswith("/api/v1/system/backups")


def test_doctor_config_flag_validates_yaml_before_network(tmp_path: Path) -> None:
    def boom(*_args: Any) -> tuple[int, bytes]:
        raise AssertionError("network must not be called")

    env = {"RED2PR_API_URL": API}
    missing = execute_command(
        "doctor", args=("--config", str(tmp_path / "nope.yaml")), environ=env, http_call=boom
    )
    assert missing.exit_code == USAGE_OR_CONFIG

    broken = tmp_path / "broken.yaml"
    broken.write_text("instance: [unclosed\n", encoding="utf-8")
    invalid = execute_command("doctor", args=("--config", str(broken)), environ=env, http_call=boom)
    assert invalid.exit_code == USAGE_OR_CONFIG

    good = tmp_path / "red2pr.yaml"
    good.write_text("instance:\n  public_base_url: https://control.example\n", encoding="utf-8")
    calls, http_call = _recorder(200, b'{"overall_state":"healthy","checks":[]}')
    valid = execute_command(
        "doctor", args=("--config", str(good)), environ=env, http_call=http_call
    )
    assert valid.exit_code == OK
    assert calls[0][0].endswith("/api/v1/system/doctor")


def test_status_reconcile_posts_with_idempotency_key() -> None:
    calls, http_call = _recorder(200, b'{"complete_recovery":true}')
    result = execute_command(
        "status",
        args=("--reconcile", "--workspace-id", "acme", "--connection-id", "conn-9"),
        environ={
            "RED2PR_API_URL": API,
            "RED2PR_SESSION_COOKIE": "red2pr_session=sess-1",
            "RED2PR_CSRF_TOKEN": "csrf-1",
        },
        http_call=http_call,
    )
    assert result.exit_code == OK
    url, method, _body, headers = calls[0]
    assert url == f"{API}/api/v1/workspaces/acme/integrations/conn-9/reconcile"
    assert method == "POST"
    parse_uuid7_timestamp_ms(headers["Idempotency-Key"])


def test_status_reconcile_requires_workspace_and_connection() -> None:
    def boom(*_args: Any) -> tuple[int, bytes]:
        raise AssertionError("network must not be called")

    result = execute_command(
        "status",
        args=("--reconcile",),
        environ={"RED2PR_API_URL": API, "RED2PR_CSRF_TOKEN": "csrf-1"},
        http_call=boom,
    )
    assert result.exit_code == USAGE_OR_CONFIG


def test_main_help_flag_prints_usage_without_executing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> CliResult:
        raise AssertionError("execute_command must not run for --help")

    monkeypatch.setattr(cli_main, "execute_command", boom)
    assert cli_main.main(["status", "--help"]) == OK
    assert "Usage: red2pr status" in capsys.readouterr().out


def test_uninstall_dry_run_succeeds_without_systemctl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("red2pr_cli.commands.shutil.which", lambda _: None)
    result = execute_command("uninstall", args=("--dry-run",))
    assert result.exit_code == OK
    assert "no" in result.output.lower() or "not" in result.output.lower()
