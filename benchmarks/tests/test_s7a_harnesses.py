"""S7A harness gates: verifier modes, cert-lab gating, live-cert gating."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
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
    statuses = verifier._ledger_statuses()
    all_pass = len(statuses) == 15 and all(s == "PASS" for s in statuses.values())
    rc = verifier.main(["--mode", "rc"])
    out = capsys.readouterr().out
    if all_pass:
        # Scope-qualified verdicts (PAND-49): a pass with active HIGH
        # exceptions is RC_VERIFIED_WITH_EXCEPTIONS, never the bare
        # PRODUCTION_READY string; a refusal never contains it at all.
        assert rc in {0, 1}
        if rc == 0:
            if verifier._ledger_exceptions():
                assert "RC_VERIFIED_WITH_EXCEPTIONS" in out
                assert "PRODUCTION_READY" not in out
            else:
                assert "PRODUCTION_READY" in out
        else:
            assert "RC_READINESS_REFUSED" in out
            assert "PRODUCTION_READY" not in out
    else:
        assert rc == 1
        assert "RC_READINESS_REFUSED" in out
        assert "PRODUCTION_READY" not in out
    assert verifier.main(["--mode", "rc", "--json"]) == rc
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is (rc == 0)


def test_verifier_strict_alias_is_rc(capsys: pytest.CaptureFixture[str]) -> None:
    verifier = _load_verifier()
    assert verifier.main(["--strict"]) == verifier.main(["--mode", "rc"])
    capsys.readouterr()


def test_verifier_rejects_symbolic_digest_and_naive_expiry() -> None:
    """PAND-51: symbolic digests and naive expiries fail closed."""
    verifier = _load_verifier()
    now = datetime.now(tz=UTC)
    future = now + timedelta(days=7)
    digest = "a" * 64
    for scoped, current in (("HEAD", "HEAD"), (digest, "HEAD"), ("HEAD", digest)):
        blocked, _reasons = verifier.evaluate_release_exception(
            severity="HIGH",
            expires_at=future,
            scoped_artifact_digest=scoped,
            current_artifact_digest=current,
            owner="owner",
            mitigation="mitigation",
            now=now,
        )
        assert blocked is True, (scoped, current)
    blocked, reasons = verifier.evaluate_release_exception(
        severity="HIGH",
        expires_at=datetime(2999, 1, 1),
        scoped_artifact_digest=digest,
        current_artifact_digest=digest,
        owner="owner",
        mitigation="mitigation",
        now=now,
    )
    assert blocked is True
    assert "exception_expired" in reasons
    # Live RC exception check: explicit symbolic current digest blocks.
    # PAND-147 retire-waiver readiness: synthetic exception fixture
    # instead of assuming the live ledger carries records (G4 retires
    # the permanent Wave 2-3 waivers under ADR-062).
    scoped = "a" * 64
    fixture_now = datetime.now(tz=UTC)
    verifier._ledger_exceptions = lambda: [
        {
            "severity": "HIGH",
            "digest": scoped,
            "expires": (fixture_now + timedelta(days=7)).isoformat(),
            "issued": (fixture_now - timedelta(days=1)).isoformat(),
            "owner": "owner",
            "mitigation": "mitigation",
        }
    ]
    assert verifier._check_rc_exceptions(current_digest=scoped).passed is True
    assert verifier._check_rc_exceptions(current_digest="HEAD").passed is False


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
    """Live-cert tests run and skip (approval unset) — not just collect."""
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "apps/control-plane/tests/live_cert",
            "-q",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
        env={k: v for k, v in os.environ.items() if k != "RED2PR_LIVE_CERT_APPROVAL_ID"},
    )
    assert proc.returncode == 0, proc.stderr[-500:]
    assert "skipped" in proc.stdout


def test_cert_lab_approved_but_not_executed_exits_nonzero() -> None:
    """Approval without --execute-install reports BLOCKED and exits 1."""
    env = {**os.environ, "RED2PR_CERT_LAB_APPROVAL_ID": "owner-ticket-fixture"}
    proc = subprocess.run(  # noqa: S603 - fixed argv, shell=False
        [sys.executable, str(CERT_RUNNER), "--profile", "ubuntu2404"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=env,
    )
    assert proc.returncode == 1
    report = json.loads(proc.stdout)
    assert report["overall"] == "BLOCKED"
