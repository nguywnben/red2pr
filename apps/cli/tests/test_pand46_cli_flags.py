"""PAND-46 (S9-Fix1) CLI regressions: `--flag=value` forms and help anywhere."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import red2pr_cli.main as cli_main
from red2pr_cli.commands import execute_command
from red2pr_cli.exit_codes import OK

API = "https://control.example.invalid"


def test_main_honors_help_anywhere_in_subcommand_args() -> None:
    assert cli_main.main(["doctor", "--config", "missing.yaml", "--help"]) == OK
    assert cli_main.main(["status", "--reconcile", "-h"]) == OK


def test_uninstall_purge_path_flag_value_form(tmp_path: Path) -> None:
    root = tmp_path / "data"
    target = root / "instance"
    target.mkdir(parents=True)
    result = execute_command(
        "uninstall",
        args=("--purge", f"--path={target}", "--dry-run"),
        environ={"RED2PR_DATA_DIR": str(root)},
    )
    assert result.exit_code == OK, result.output
    assert str(target) in result.output


def test_restore_backup_id_and_confirm_flag_value_forms() -> None:
    manifest_digest = "a" * 64
    plan_digest = "b" * 64
    calls: list[tuple[str, str, bytes | None]] = []

    def http_call(
        url: str, method: str, body: bytes | None, _headers: Mapping[str, str]
    ) -> tuple[int, bytes]:
        calls.append((url, method, body))
        if url.endswith("/api/v1/system/restore/dry-run"):
            return (
                200,
                json.dumps(
                    {
                        "manifest_digest": manifest_digest,
                        "plan_digest": plan_digest,
                        "compatible": True,
                    }
                ).encode(),
            )
        return 200, b"{}"

    result = execute_command(
        "restore",
        args=(
            "--backup-id=b-1",
            f"--confirm-manifest-digest={manifest_digest}",
            f"--confirm-plan-digest={plan_digest}",
        ),
        environ={
            "RED2PR_API_URL": API,
            "RED2PR_CSRF_TOKEN": "fresh-csrf",
            "RED2PR_SESSION_COOKIE": "red2pr_session=sess-1",
        },
        http_call=http_call,
    )
    assert result.exit_code == OK, result.output
    assert len(calls) == 2
    dry_url, _method, dry_body = calls[0]
    assert dry_url.endswith("/api/v1/system/restore/dry-run")
    assert dry_body is not None
    assert json.loads(dry_body.decode())["backup_id"] == "b-1"
    restore_url, _method2, restore_body = calls[1]
    assert restore_url.endswith("/api/v1/system/restore")
    assert restore_body is not None
    payload: dict[str, Any] = json.loads(restore_body.decode())
    assert payload["backup_id"] == "b-1"
    assert payload["manifest_digest"] == manifest_digest
    assert payload["plan_digest"] == plan_digest


def test_restore_dry_run_backup_id_flag_value_form() -> None:
    calls: list[tuple[str, bytes | None]] = []

    def http_call(url: str, _method: str, body: bytes | None, _h: Mapping[str, str]) -> Any:
        calls.append((url, body))
        return 200, b'{"compatible": true}'

    result = execute_command(
        "restore",
        args=("--backup-id=b-2", "--dry-run"),
        environ={
            "RED2PR_API_URL": API,
            "RED2PR_CSRF_TOKEN": "fresh-csrf",
            "RED2PR_SESSION_COOKIE": "red2pr_session=sess-1",
        },
        http_call=http_call,
    )
    assert result.exit_code == OK, result.output
    assert len(calls) == 1
    assert calls[0][0].endswith("/api/v1/system/restore/dry-run")
    assert calls[0][1] is not None
    assert json.loads(calls[0][1].decode())["backup_id"] == "b-2"
