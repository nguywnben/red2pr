"""OS cert-lab harness states: PASS/BLOCKED/NOT_RUN/FAIL (PAND-48, PAND-60).

Unit coverage for ``deploy/cert_lab/run_os_cert_suite.py``: the PASS
branch must be reachable only via an approved ``--execute-install``
run whose lifecycle succeeds and every step passes, while dry-run /
unapproved / wrong-host runs stay fail-closed. PAND-60 adds the
self-driving contract: with no operator-supplied command the C2
published-upgrade driver is resolved per profile (Linux direct,
Windows via WSL2, macOS after a prerequisite probe) and executed on
the host itself; physical variants on the wrong host stay BLOCKED.
The ``win11-wsl2`` profile must syntax-check ``install.ps1`` when
``pwsh`` is available and honestly report ``NOT_RUN`` when it is
absent. The subprocess-level gating contract lives in
``test_s7a_harnesses.py``.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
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
FIXTURE_DRIVER = REPO_ROOT / "deploy" / "cert_lab" / "fixtures" / "lifecycle-driver-fixture.sh"
C2_DRIVER_NAME = "published_upgrade_rehearsal.sh"


def _fake_which(*, pwsh: bool, missing: tuple[str, ...] = ()) -> Any:
    def _which(name: str) -> str | None:
        if name in missing:
            return None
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
    assert report["install_source"] == cert_lab.EXPLICIT_COMMAND_SOURCE
    assert cert_lab.validate_report(report) == []


def test_cert_lab_self_driving_default_runs_c2_driver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PAND-60: no operator command -> the C2 driver runs on this host."""
    monkeypatch.setattr(cert_lab.shutil, "which", _fake_which(pwsh=True))
    seen: list[list[str]] = []

    def _run(argv: list[str], timeout: int = 30) -> tuple[int, str]:
        seen.append(list(argv))
        return 0, "ok"

    monkeypatch.setattr(cert_lab, "_run_text", _run)
    report = cert_lab.build_report(
        "ubuntu2404",
        dry_run=False,
        execute_install=True,
        install_command=None,
    )
    assert _step(report, "install_lifecycle")["status"] == "PASS"
    assert report["overall"] == "PASS"
    assert report["install_source"] == cert_lab.SELF_DRIVING_SOURCE
    assert C2_DRIVER_NAME in report["lifecycle_command"]
    driver_calls = [a for a in seen if a and a[-1].endswith(C2_DRIVER_NAME)]
    assert len(driver_calls) == 1, seen
    assert driver_calls[0][0] == "/fake/bash"


def test_cert_lab_self_driving_candidate_dir_forwarded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cert_lab.shutil, "which", _fake_which(pwsh=True))
    seen: list[list[str]] = []

    def _run(argv: list[str], timeout: int = 30) -> tuple[int, str]:
        seen.append(list(argv))
        return 0, "ok"

    monkeypatch.setattr(cert_lab, "_run_text", _run)
    report = cert_lab.build_report(
        "distributed-linux",
        dry_run=False,
        execute_install=True,
        candidate_dir=REPO_ROOT / "candidate-bundle",
    )
    assert _step(report, "install_lifecycle")["status"] == "PASS"
    assert "--candidate-dir" in report["lifecycle_command"]
    assert "candidate-bundle" in report["lifecycle_command"]
    driver_calls = [a for a in seen if "--candidate-dir" in a]
    assert len(driver_calls) == 1, seen


def test_cert_lab_execute_without_command_on_wrong_host_stays_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Linux profiles never fabricate a run on a non-Linux host."""
    monkeypatch.setattr(cert_lab.shutil, "which", _fake_which(pwsh=True))
    monkeypatch.setattr(cert_lab, "_run_text", lambda argv, timeout=30: (0, "ok"))
    monkeypatch.setattr(cert_lab.platform, "system", lambda: "Windows")
    report = cert_lab.build_report(
        "ubuntu2404",
        dry_run=False,
        execute_install=True,
        install_command=None,
    )
    assert _step(report, "install_lifecycle")["status"] == "BLOCKED"
    assert report["overall"] == "BLOCKED"
    assert report["lifecycle_command"] == ""


def test_cert_lab_win_execute_on_linux_stays_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cert_lab.shutil, "which", _fake_which(pwsh=True))
    monkeypatch.setattr(cert_lab, "_run_text", lambda argv, timeout=30: (0, "ok"))
    monkeypatch.setattr(cert_lab.platform, "system", lambda: "Linux")
    report = cert_lab.build_report(
        "win11-wsl2", dry_run=False, execute_install=True, install_command=None
    )
    step = _step(report, "install_lifecycle")
    assert step["status"] == "BLOCKED"
    assert "Windows host" in step["detail"]
    assert report["overall"] == "BLOCKED"
    assert report["install_source"] == f"{cert_lab.SELF_DRIVING_SOURCE}-wsl2"


def test_cert_lab_mac_execute_on_linux_stays_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cert_lab.shutil, "which", _fake_which(pwsh=True))
    monkeypatch.setattr(cert_lab, "_run_text", lambda argv, timeout=30: (0, "ok"))
    monkeypatch.setattr(cert_lab.platform, "system", lambda: "Linux")
    report = cert_lab.build_report(
        "macos15-arm64", dry_run=False, execute_install=True, install_command=None
    )
    step = _step(report, "install_lifecycle")
    assert step["status"] == "BLOCKED"
    assert "macOS host" in step["detail"]
    assert report["overall"] == "BLOCKED"
    assert report["install_source"] == f"{cert_lab.SELF_DRIVING_SOURCE}-macos"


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


def test_cert_lab_win_on_windows_resolves_wsl_argv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On a Windows host the WSL2 variant maps the C2 driver via wslpath."""
    monkeypatch.setattr(cert_lab.shutil, "which", _fake_which(pwsh=True))
    monkeypatch.setattr(cert_lab.platform, "system", lambda: "Windows")
    seen: list[list[str]] = []

    def _run(argv: list[str], timeout: int = 30) -> tuple[int, str]:
        seen.append(list(argv))
        if "wslpath" in argv:
            return 0, "/mnt/c/work/red2pr/apps/cli/tests/published_upgrade_rehearsal.sh"
        return 0, "ok"

    monkeypatch.setattr(cert_lab, "_run_text", _run)
    report = cert_lab.build_report(
        "win11-wsl2", dry_run=False, execute_install=True, install_command=None
    )
    assert _step(report, "install_lifecycle")["status"] == "PASS"
    assert report["install_source"] == f"{cert_lab.SELF_DRIVING_SOURCE}-wsl2"
    driver_calls = [a for a in seen if a[:3] == ["/fake/wsl.exe", "--exec", "bash"]]
    assert len(driver_calls) == 1, seen
    assert driver_calls[0][-1].endswith(C2_DRIVER_NAME)


def test_cert_lab_win_on_windows_without_wsl_stays_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        cert_lab.shutil, "which", _fake_which(pwsh=True, missing=("wsl.exe", "wsl"))
    )
    monkeypatch.setattr(cert_lab, "_run_text", lambda argv, timeout=30: (0, "ok"))
    monkeypatch.setattr(cert_lab.platform, "system", lambda: "Windows")
    report = cert_lab.build_report(
        "win11-wsl2", dry_run=False, execute_install=True, install_command=None
    )
    step = _step(report, "install_lifecycle")
    assert step["status"] == "BLOCKED"
    assert "wsl.exe absent" in step["detail"]


def test_cert_lab_mac_on_macos_missing_prereq_stays_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cert_lab.shutil, "which", _fake_which(pwsh=True, missing=("cosign",)))
    monkeypatch.setattr(cert_lab, "_run_text", lambda argv, timeout=30: (0, "ok"))
    monkeypatch.setattr(cert_lab.platform, "system", lambda: "Darwin")
    report = cert_lab.build_report(
        "macos15-arm64", dry_run=False, execute_install=True, install_command=None
    )
    step = _step(report, "install_lifecycle")
    assert step["status"] == "BLOCKED"
    assert "cosign" in step["detail"]


def test_cert_lab_mac_on_macos_resolves_c2_driver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cert_lab.shutil, "which", _fake_which(pwsh=True))
    monkeypatch.setattr(cert_lab, "_run_text", lambda argv, timeout=30: (0, "ok"))
    monkeypatch.setattr(cert_lab.platform, "system", lambda: "Darwin")
    report = cert_lab.build_report(
        "macos15-arm64", dry_run=False, execute_install=True, install_command=None
    )
    assert _step(report, "install_lifecycle")["status"] == "PASS"
    assert report["overall"] == "PASS"
    assert report["install_source"] == f"{cert_lab.SELF_DRIVING_SOURCE}-macos"
    assert C2_DRIVER_NAME in report["lifecycle_command"]


def test_cert_lab_missing_explicit_driver_stays_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cert_lab.shutil, "which", _fake_which(pwsh=True))
    monkeypatch.setattr(cert_lab, "_run_text", lambda argv, timeout=30: (0, "ok"))
    report = cert_lab.build_report(
        "ubuntu2404",
        dry_run=False,
        execute_install=True,
        lifecycle_driver=Path("/nonexistent/cert-lab-driver.sh"),
    )
    step = _step(report, "install_lifecycle")
    assert step["status"] == "BLOCKED"
    assert "not found" in step["detail"]
    assert report["install_source"] == cert_lab.EXPLICIT_DRIVER_SOURCE


def _patch_real_bash_and_fake_docker(monkeypatch: pytest.MonkeyPatch) -> None:
    """Real bash (fixture executes for real); docker faked present."""
    real_which = shutil.which

    def _which(name: str) -> str | None:
        found = real_which(name)
        if found is not None:
            return found
        return "/fake/docker" if name == "docker" else None

    monkeypatch.setattr(cert_lab.shutil, "which", _which)


def test_cert_lab_fixture_driver_real_execution_passes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Real subprocess execution of the fixture driver (CI container path)."""
    _patch_real_bash_and_fake_docker(monkeypatch)
    monkeypatch.setenv(cert_lab.APPROVAL_ENV, "owner-ticket-fixture")
    monkeypatch.delenv("CERT_LAB_FIXTURE_FAIL", raising=False)
    assert FIXTURE_DRIVER.is_file()
    rc = cert_lab.main(
        [
            "--profile",
            "ubuntu2404",
            "--execute-install",
            "--lifecycle-driver",
            str(FIXTURE_DRIVER),
        ]
    )
    report = json.loads(capsys.readouterr().out)
    assert rc == 0, report
    assert report["overall"] == "PASS"
    assert report["install_source"] == cert_lab.EXPLICIT_DRIVER_SOURCE
    assert "lifecycle-driver-fixture.sh" in report["lifecycle_command"]
    assert "owner-ticket-fixture" not in json.dumps(report)


def test_cert_lab_fixture_driver_failure_fails_report(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_real_bash_and_fake_docker(monkeypatch)
    monkeypatch.setenv(cert_lab.APPROVAL_ENV, "owner-ticket-fixture")
    monkeypatch.setenv("CERT_LAB_FIXTURE_FAIL", "1")
    rc = cert_lab.main(
        [
            "--profile",
            "ubuntu2404",
            "--execute-install",
            "--lifecycle-driver",
            str(FIXTURE_DRIVER),
        ]
    )
    report = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert _step(report, "install_lifecycle")["status"] == "FAIL"
    assert report["overall"] == "FAIL"


def test_cert_lab_main_rejects_ambiguous_lifecycle_sources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(cert_lab.APPROVAL_ENV, "owner-ticket-fixture")
    assert (
        cert_lab.main(
            [
                "--profile",
                "ubuntu2404",
                "--execute-install",
                "--install-command",
                "true",
                "--lifecycle-driver",
                str(FIXTURE_DRIVER),
            ]
        )
        == 2
    )
    assert (
        cert_lab.main(
            [
                "--profile",
                "ubuntu2404",
                "--execute-install",
                "--install-command",
                "true",
                "--candidate-dir",
                "candidate-bundle",
            ]
        )
        == 2
    )


def test_cert_lab_report_never_contains_approval_value(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(cert_lab.APPROVAL_ENV, "super-secret-approval-value")
    rc = cert_lab.main(["--profile", "ubuntu2404", "--dry-run"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "super-secret-approval-value" not in out
    report = json.loads(out)
    assert report["approval_present"] is True
    assert report["install_source"] == cert_lab.SELF_DRIVING_SOURCE
