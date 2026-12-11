"""S7A harness gates: verifier modes, cert-lab gating, live-cert gating."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
VERIFIER_PATH = REPO_ROOT / "deploy" / "security" / "verify_release_readiness.py"
CERT_RUNNER = REPO_ROOT / "deploy" / "cert_lab" / "run_os_cert_suite.py"


def _load_verifier() -> Any:
    spec = importlib.util.spec_from_file_location("red2pr_verify_s7a", VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_verifier_ci_mode_passes() -> None:
    verifier = _load_verifier()
    checks = verifier.run_ci_checks()
    failing = [c.name for c in checks if not c.passed]
    assert failing == [], failing
    assert verifier.main(["--mode", "ci"]) == 0


def test_verifier_rc_mode_refuses_without_owner_gates(capsys: pytest.CaptureFixture[str]) -> None:
    verifier = _load_verifier()
    assert verifier.main(["--mode", "rc"]) == 1
    out = capsys.readouterr().out
    assert "PRODUCTION_READY: REFUSED" in out
    assert verifier.main(["--mode", "rc", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "PRODUCTION_READY: REFUSED"
    assert payload["passed"] is False


def test_verifier_strict_alias_is_rc() -> None:
    verifier = _load_verifier()
    assert verifier.main(["--strict"]) == 1


def test_cert_lab_dry_run_report_valid() -> None:
    proc = subprocess.run(  # noqa: S603 - fixed argv, shell=False
        [sys.executable, str(CERT_RUNNER), "--profile", "ubuntu2404", "--dry-run"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads(proc.stdout)
    assert report["profile"] == "ubuntu2404"
    assert "steps" in report and "overall" in report
    assert {s["id"] for s in report["steps"]} >= {"host_probe", "schema_check"}


def test_cert_lab_live_requires_approval() -> None:
    env = {k: v for k, v in os.environ.items() if k != "RED2PR_CERT_LAB_APPROVAL_ID"}
    proc = subprocess.run(  # noqa: S603 - fixed argv, shell=False
        [sys.executable, str(CERT_RUNNER), "--profile", "ubuntu2404"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=env,
    )
    assert proc.returncode == 2
    assert "RED2PR_CERT_LAB_APPROVAL_ID" in proc.stderr


def test_live_cert_files_skip_without_approval() -> None:
    """Collected live-cert tests must skip (not fail) without approval."""
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "apps/control-plane/tests/live_cert",
            "-q",
            "--collect-only",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env={k: v for k, v in os.environ.items() if k != "RED2PR_LIVE_CERT_APPROVAL_ID"},
    )
    assert proc.returncode == 0, proc.stderr[-500:]
    assert "test_live_github_e2e" in proc.stdout
    assert "test_live_notifications_6ch" in proc.stdout
