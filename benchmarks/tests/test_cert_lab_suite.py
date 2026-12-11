"""OS cert-lab harness states: PASS/BLOCKED/NOT_RUN/FAIL (PAND-48).

Unit coverage for ``deploy/cert_lab/run_os_cert_suite.py``: the PASS
branch must be reachable only via an approved ``--execute-install``
run with an explicit install command and zero non-PASS steps, while
dry-run / unapproved / missing-command runs stay fail-closed. The
``win11-wsl2`` profile must syntax-check ``install.ps1`` when ``pwsh``
is available and honestly report ``NOT_RUN`` when it is absent.
The subprocess-level gating contract lives in ``test_s7a_harnesses.py``.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CERT_RUNNER = REPO_ROOT / "deploy" / "cert_lab" / "run_os_cert_suite.py"

_spec = importlib.util.spec_from_file_location("red2pr_os_cert_suite", CERT_RUNNER)
assert _spec is not None and _spec.loader is not None
cert_lab = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = cert_lab
_spec.loader.exec_module(cert_lab)

INSTALL_OK = [sys.executable, "-c", "pass"]
INSTALL_FAIL = [sys.executable, "-c", "raise SystemExit(3)"]


def _fake_which(*, pwsh: bool) -> Any:
    def _which(name: str) -> str | None:
        if name == "pwsh":
            return "/fake/pwsh" if pwsh else None
        return f"/fake/{name}"

    return _which


@pytest.fixture
def _all_probes_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cert_lab.shutil, "which", _fake_which(pwsh=True))
    monkeypatch.setattr(cert_lab, "_run_text", lambda argv, timeout=30: (0, "ok"))


def _step(report: dict[str, Any], step_id: str) -> dict[str, str]:
    matches = [s for s in report["steps"] if s["id"] == step_id]
    assert len(matches) == 1, report["steps"]
    step: dict[str, str] = matches[0]
    return step


def test_cert_lab_pass_requires_explicit_install_command_success(
    _all_probes_ok: None,
) -> None:
    report = cert_lab.build_report(
        "ubuntu2404",
        dry_run=False,
        execute_install=True,
        install_command=INSTALL_OK,
    )
    assert _step(report, "install_lifecycle")["status"] == "PASS"
    assert all(s["status"] == "PASS" for s in report["steps"]), report["steps"]
    assert report["overall"] == "PASS"
    assert cert_lab.validate_report(report) == []


def test_cert_lab_execute_without_command_stays_blocked(_all_probes_ok: None) -> None:
    report = cert_lab.build_report(
        "ubuntu2404",
        dry_run=False,
        execute_install=True,
        install_command=None,
    )
    assert _step(report, "install_lifecycle")["status"] == "BLOCKED"
    assert report["overall"] == "BLOCKED"


def test_cert_lab_approved_without_execute_stays_blocked(_all_probes_ok: None) -> None:
    report = cert_lab.build_report(
        "ubuntu2404",
        dry_run=False,
        execute_install=False,
        install_command=INSTALL_OK,
    )
    assert _step(report, "install_lifecycle")["status"] == "BLOCKED"
    assert report["overall"] == "BLOCKED"


def test_cert_lab_dry_run_is_not_run_even_with_command(_all_probes_ok: None) -> None:
    report = cert_lab.build_report(
        "ubuntu2404",
        dry_run=True,
        execute_install=True,
        install_command=INSTALL_OK,
    )
    assert _step(report, "install_lifecycle")["status"] == "NOT_RUN"
    assert report["overall"] == "NOT_RUN"


def test_cert_lab_failing_install_command_fails_report(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cert_lab.shutil, "which", _fake_which(pwsh=True))

    def _run(argv: list[str], timeout: int = 30) -> tuple[int, str]:
        if argv == INSTALL_FAIL:
            return 3, "install exploded"
        return 0, "ok"

    monkeypatch.setattr(cert_lab, "_run_text", _run)
    report = cert_lab.build_report(
        "ubuntu2404",
        dry_run=False,
        execute_install=True,
        install_command=INSTALL_FAIL,
    )
    assert _step(report, "install_lifecycle")["status"] == "FAIL"
    assert report["overall"] == "FAIL"


def test_cert_lab_win11_pwsh_absent_is_not_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cert_lab.shutil, "which", _fake_which(pwsh=False))
    monkeypatch.setattr(cert_lab, "_run_text", lambda argv, timeout=30: (0, "ok"))
    report = cert_lab.build_report("win11-wsl2", dry_run=True, execute_install=False)
    step = _step(report, "installer_ps_syntax")
    assert step["status"] == "NOT_RUN"
    assert report["overall"] == "NOT_RUN"


def test_cert_lab_win11_pwsh_syntax_checked_when_available(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cert_lab.shutil, "which", _fake_which(pwsh=True))
    seen: list[list[str]] = []

    def _run(argv: list[str], timeout: int = 30) -> tuple[int, str]:
        seen.append(list(argv))
        return 0, "ok"

    monkeypatch.setattr(cert_lab, "_run_text", _run)
    report = cert_lab.build_report("win11-wsl2", dry_run=True, execute_install=False)
    assert _step(report, "installer_ps_syntax")["status"] == "PASS"
    pwsh_calls = [argv for argv in seen if argv and argv[0] == "/fake/pwsh"]
    assert len(pwsh_calls) == 1, seen
    joined = " ".join(pwsh_calls[0])
    assert "ParseFile" in joined
    assert "install.ps1" in joined


def test_cert_lab_win11_pwsh_syntax_failure_fails_report(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cert_lab.shutil, "which", _fake_which(pwsh=True))

    def _run(argv: list[str], timeout: int = 30) -> tuple[int, str]:
        if argv and argv[0] == "/fake/pwsh":
            return 1, "parse error"
        return 0, "ok"

    monkeypatch.setattr(cert_lab, "_run_text", _run)
    report = cert_lab.build_report("win11-wsl2", dry_run=True, execute_install=False)
    assert _step(report, "installer_ps_syntax")["status"] == "FAIL"
    assert report["overall"] == "FAIL"
