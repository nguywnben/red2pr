"""PAND-163 (K1) mutation-sensitive regressions for the four I4 carries.

1. Teardown validates the exact interpreter + ``scripts/dev_stack.py``
   identity before any teardown mutation or signal (wrong interpreter,
   script-as-argument, foreign script, garbage pid file all refuse with
   zero ``gh`` calls and zero signals).
2. The LIVE gate enforces the same disposable-repo / workspace-slug
   validation as ``check-env`` (protected repo and hostile slug refuse).
3. ``collect_evidence`` recomputes ``overall`` / ``product_e2e_pass``
   from validated legs and refuses inconsistent or incomplete evidence
   instead of trusting stored verdict fields.
4. ``ProductReport.overall`` is PASS only for a non-empty all-PASS LIVE
   leg set; an empty leg set is BLOCKED, never PASS.

Each test names the mutation it kills (accept-instead-of-refuse,
trust-stored-overall, drop-non-empty-check, skip-interpreter-validation,
bypass-slug/repo-parity). No network, no credentials: subprocess and
``os.kill`` run only against monkeypatched doubles.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Sequence
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from product_e2e_env import REPO_ROOT, collect_evidence, execute_teardown
from product_e2e_orchestrator import (
    PRODUCT_LEG_IDS,
    ProductE2EConfig,
    ProductLegResult,
    ProductReport,
    product_gate_problems,
)

CANDIDATE_SHA = "3775e3e2e50831870fa4de611514400ba5937f45"
_FOREIGN_SCRIPT = "/" + "tmp/dev_stack.py"  # not a literal: avoids S108
FAKE_PID = 987654

LIVE_CREDS: dict[str, bool] = {
    "has_bootstrap_token": True,
    "has_owner_login": False,
    "has_github_app_credentials": True,
    "has_webhook_secret": True,
    "has_meta_api_key": True,
}


def _live_config(**overrides: object) -> ProductE2EConfig:
    kwargs: dict[str, Any] = {
        "mode": "LIVE",
        "approval_id": "owner-ticket-163",
        "stack_url": "https://stack.example.test",
        "workspace_slug": "cert-e2e",
        "candidate_sha": CANDIDATE_SHA,
        "repo_full_name": "cert-owner/cert-repo",
        "required_checks": ("cert-ci", "cert-unit"),
        "spend_cap_usd": Decimal("5.00"),
        "deadline_seconds": 60.0,
        "poll_interval_seconds": 5.0,
        **LIVE_CREDS,
    }
    kwargs.update(overrides)
    return ProductE2EConfig(**kwargs)


# -- Carry 4: non-empty all-PASS enforcement for ProductReport.overall ----


def test_overall_empty_leg_set_never_passes() -> None:
    """Mutation killed: dropping the non-empty check (empty -> PASS)."""
    empty_live = ProductReport("LIVE", "run-empty", [])
    assert empty_live.overall == "BLOCKED"
    assert empty_live.product_e2e_pass is False
    assert empty_live.to_dict()["overall"] == "BLOCKED"
    empty_dress = ProductReport("DRESS_REHEARSAL", "run-empty-dress", [])
    assert empty_dress.overall == "BLOCKED"
    assert empty_dress.product_e2e_pass is False


def test_overall_requires_nonempty_all_pass_live() -> None:
    """Mutation killed: PASS on any non-PASS remainder; dress/gate PASS."""
    all_pass = ProductReport("LIVE", "r1", [ProductLegResult("a", "PASS")])
    assert all_pass.overall == "PASS"
    assert all_pass.product_e2e_pass is True

    mixed = ProductReport(
        "LIVE", "r2", [ProductLegResult("a", "PASS"), ProductLegResult("b", "NOT_RUN")]
    )
    assert mixed.overall == "BLOCKED"
    assert mixed.product_e2e_pass is False

    failed = ProductReport(
        "LIVE", "r3", [ProductLegResult("a", "PASS"), ProductLegResult("b", "FAIL")]
    )
    assert failed.overall == "FAIL"
    assert failed.product_e2e_pass is False

    dress = ProductReport("DRESS_REHEARSAL", "r4", [ProductLegResult("a", "PASS")])
    assert dress.overall == "BLOCKED"
    assert dress.product_e2e_pass is False

    gate_blocked = ProductReport("LIVE", "r5", [ProductLegResult("a", "PASS")], gate_blocked=True)
    assert gate_blocked.overall == "BLOCKED"
    assert gate_blocked.product_e2e_pass is False


# -- Carry 2: LIVE gate parity with disposable-repo / slug validation ----


def test_live_gate_parity_workspace_slug() -> None:
    """Mutation killed: LIVE gate checks slug only for emptiness."""
    for bad_slug in ("../admin?x=1", "bad slug", "-leading-dash", "a/b", "a?b"):
        problems = product_gate_problems(
            _live_config(workspace_slug=bad_slug), LIVE_CREDS, in_ci=False
        )
        assert any("workspace slug" in p for p in problems), (bad_slug, problems)
    assert product_gate_problems(_live_config(), LIVE_CREDS, in_ci=False) == []


def test_live_gate_parity_disposable_repo() -> None:
    """Mutation killed: LIVE gate checks repo only for emptiness."""
    for bad_repo in (
        "nguywnben/red2pr",
        "NGUYWNBen/Red2Pr",
        "noslash",
        "bad owner/repo",
        "owner/repo/extra",
    ):
        problems = product_gate_problems(
            _live_config(repo_full_name=bad_repo), LIVE_CREDS, in_ci=False
        )
        assert any("disposable" in p.lower() or "product repository" in p for p in problems), (
            bad_repo,
            problems,
        )
    assert product_gate_problems(_live_config(), LIVE_CREDS, in_ci=False) == []


# -- Carry 3: evidence collector recomputes and refuses --------------------

_GATE_IDS = {"LIVE": "live_gate", "DRESS_REHEARSAL": "dress_rehearsal_gate"}


def _product_payload(
    *,
    mode: str = "LIVE",
    gate_status: str = "PASS",
    leg_status: str = "PASS",
    leg_overrides: dict[str, str] | None = None,
    overall: str = "PASS",
    passed: bool = True,
) -> dict[str, Any]:
    overrides = leg_overrides or {}
    legs: list[dict[str, Any]] = [
        {
            "id": _GATE_IDS[mode],
            "status": gate_status,
            "detail": "gate",
            "evidence": {},
            "evidence_level": "product_e2e",
        }
    ]
    for leg_id in PRODUCT_LEG_IDS:
        legs.append(
            {
                "id": leg_id,
                "status": overrides.get(leg_id, leg_status),
                "detail": "ok",
                "evidence": {},
                "evidence_level": "product_e2e",
            }
        )
    return {
        "schema_version": "product-e2e-evidence.v1",
        "evidence_level": "product_e2e",
        "mode": mode,
        "run_id": "run-163",
        "candidate_sha": CANDIDATE_SHA,
        "overall": overall,
        "product_e2e_pass": passed,
        "legs": legs,
    }


def _write_payload(tmp_path: Path, payload: dict[str, Any]) -> Path:
    path = tmp_path / "product.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _assert_refused(tmp_path: Path, payload: dict[str, Any]) -> None:
    state_dir = tmp_path / "state"
    with pytest.raises(ValueError):
        collect_evidence(_write_payload(tmp_path, payload), state_dir)
    # Refusal is fail-closed: no redacted copy, no manifest written.
    assert not (state_dir / "evidence-manifest.json").exists()
    assert not (state_dir / "product-e2e-evidence.redacted.json").exists()


def test_collect_evidence_accepts_honest_verdicts(tmp_path: Path) -> None:
    """Positive controls: honest LIVE PASS / FAIL / DRESS / gate shapes."""
    live_pass = _product_payload()
    manifest = collect_evidence(_write_payload(tmp_path, live_pass), tmp_path / "s1")
    assert manifest["overall"] == "PASS"
    assert manifest["product_e2e_pass"] is True
    assert manifest["candidate_sha"] == CANDIDATE_SHA

    live_fail = _product_payload(
        leg_overrides={"evidence_crosscheck": "FAIL"}, overall="FAIL", passed=False
    )
    manifest = collect_evidence(_write_payload(tmp_path, live_fail), tmp_path / "s2")
    assert manifest["overall"] == "FAIL"
    assert manifest["product_e2e_pass"] is False

    dress = _product_payload(mode="DRESS_REHEARSAL", overall="BLOCKED", passed=False)
    manifest = collect_evidence(_write_payload(tmp_path, dress), tmp_path / "s3")
    assert manifest["overall"] == "BLOCKED"
    assert manifest["product_e2e_pass"] is False

    gate_blocked = _product_payload(
        gate_status="FAIL", leg_status="NOT_RUN", overall="BLOCKED", passed=False
    )
    manifest = collect_evidence(_write_payload(tmp_path, gate_blocked), tmp_path / "s4")
    assert manifest["overall"] == "BLOCKED"
    assert manifest["product_e2e_pass"] is False


def test_collect_evidence_refuses_tampered_verdicts(tmp_path: Path) -> None:
    """Mutations killed: trusting stored overall / stored product_e2e_pass."""
    # Stored overall PASS contradicts a FAIL leg.
    _assert_refused(
        tmp_path,
        _product_payload(leg_overrides={"evidence_crosscheck": "FAIL"}),
    )
    # Stored pass True with correct overall FAIL still contradicts legs.
    _assert_refused(
        tmp_path,
        _product_payload(
            leg_overrides={"evidence_crosscheck": "FAIL"}, overall="FAIL", passed=True
        ),
    )
    # Isolated overall tamper: pass is honest False, overall claims PASS.
    # (Kills a mutation that trusts stored overall alone.)
    _assert_refused(
        tmp_path,
        _product_payload(
            leg_overrides={"evidence_crosscheck": "FAIL"}, overall="PASS", passed=False
        ),
    )
    # DRESS all-PASS stored as PASS/True: dress can never be product PASS.
    _assert_refused(tmp_path, _product_payload(mode="DRESS_REHEARSAL", overall="PASS", passed=True))
    # Non-bool stored verdict (1 == True in Python) must not slip through.
    payload = _product_payload()
    payload["product_e2e_pass"] = 1
    _assert_refused(tmp_path, payload)


def test_collect_evidence_refuses_incomplete_or_malformed(tmp_path: Path) -> None:
    """Mutations killed: skipping leg-set validation; adapter leg admixture."""
    missing_leg = _product_payload()
    missing_leg["legs"] = missing_leg["legs"][:-1]
    _assert_refused(tmp_path, missing_leg)

    empty_legs = _product_payload()
    empty_legs["legs"] = []
    _assert_refused(tmp_path, empty_legs)

    no_legs = _product_payload()
    del no_legs["legs"]
    _assert_refused(tmp_path, no_legs)

    duplicate = _product_payload()
    duplicate["legs"][3]["id"] = duplicate["legs"][2]["id"]
    _assert_refused(tmp_path, duplicate)

    unknown_status = _product_payload()
    unknown_status["legs"][1]["status"] = "MAYBE"
    _assert_refused(tmp_path, unknown_status)

    missing_status = _product_payload()
    del missing_status["legs"][1]["status"]
    _assert_refused(tmp_path, missing_status)

    adapter_leg = _product_payload()
    adapter_leg["legs"][1]["evidence_level"] = "adapter"
    _assert_refused(tmp_path, adapter_leg)

    bad_mode = _product_payload()
    bad_mode["mode"] = "ADAPTER"
    _assert_refused(tmp_path, bad_mode)

    bad_sha = _product_payload()
    bad_sha["candidate_sha"] = "not-a-sha"
    _assert_refused(tmp_path, bad_sha)

    unhashable_status = _product_payload()
    unhashable_status["legs"][1]["status"] = []
    _assert_refused(tmp_path, unhashable_status)

    unhashable_mode = _product_payload()
    unhashable_mode["mode"] = []
    _assert_refused(tmp_path, unhashable_mode)


def test_env_leg_id_mirror_matches_orchestrator() -> None:
    """The collector's leg-id copy must not drift from the orchestrator."""
    import product_e2e_env

    assert tuple(product_e2e_env.PRODUCT_EVIDENCE_LEG_IDS) == tuple(PRODUCT_LEG_IDS)


# -- Carry 1: strict interpreter + script validation before teardown -------


def _fake_gh(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    calls: list[list[str]] = []

    def fake_run(
        argv: Sequence[str], *, cwd: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        args = list(argv)
        calls.append(args)
        if args[:3] == ["gh", "pr", "list"]:
            return subprocess.CompletedProcess(args, 0, "[]", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr("product_e2e_env._run", fake_run)
    monkeypatch.setattr("product_e2e_env.shutil.which", lambda _name: "/bin/true")
    return calls


def _fake_proc(monkeypatch: pytest.MonkeyPatch, argv: Sequence[str], cwd: Path) -> None:
    monkeypatch.setattr("product_e2e_env._proc_cmdline", lambda _pid: (list(argv), cwd))


def _capture_kill(monkeypatch: pytest.MonkeyPatch) -> list[tuple[int, int]]:
    kills: list[tuple[int, int]] = []
    monkeypatch.setattr("os.kill", lambda pid, sig: kills.append((pid, sig)))
    return kills


def _pid_file(tmp_path: Path, text: str = f"{FAKE_PID}\n") -> Path:
    pid_file = tmp_path / "stack.pid"
    pid_file.write_text(text, encoding="ascii")
    return pid_file


def _teardown(tmp_path: Path, pid_file: Path | None) -> dict[str, Any]:
    return execute_teardown(
        "cert-owner/cert-repo",
        confirm_disposable="cert-owner/cert-repo",
        delete_repo=False,
        pid_file=pid_file,
        state_dir=tmp_path / "state",
    )


def test_dev_stack_cmdline_strict_identity() -> None:
    """Mutation killed: any-element dev_stack match (old _argv_has_dev_stack)."""
    from product_e2e_env import _argv_has_dev_stack

    script = str(REPO_ROOT / "scripts" / "dev_stack.py")
    assert _argv_has_dev_stack(["python", "scripts/dev_stack.py", "up"], cwd=REPO_ROOT)
    assert _argv_has_dev_stack(["python3.12", script, "up"], cwd=Path("/" + "tmp"))
    assert _argv_has_dev_stack(["python", "dev_stack.py"], cwd=REPO_ROOT / "scripts")
    assert _argv_has_dev_stack(["uv", "run", "python", "scripts/dev_stack.py", "up"], cwd=REPO_ROOT)
    # Wrong interpreter running the right script by name: old check accepted.
    assert not _argv_has_dev_stack(["vim", "scripts/dev_stack.py"], cwd=REPO_ROOT)
    # Right interpreter, script only as a later argument: old check accepted.
    assert not _argv_has_dev_stack(["python", "evil.py", "scripts/dev_stack.py"], cwd=REPO_ROOT)
    assert not _argv_has_dev_stack(["python3", _FOREIGN_SCRIPT], cwd=REPO_ROOT)
    assert not _argv_has_dev_stack(["python", "dev_stack.py"], cwd=REPO_ROOT)
    assert not _argv_has_dev_stack(["python3.12-config", "scripts/dev_stack.py"], cwd=REPO_ROOT)
    assert not _argv_has_dev_stack([], cwd=REPO_ROOT)


def test_teardown_signals_only_exact_dev_stack_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _fake_gh(monkeypatch)
    _fake_proc(monkeypatch, ["python3.12", "scripts/dev_stack.py", "up"], REPO_ROOT)
    kills = _capture_kill(monkeypatch)
    facts = _teardown(tmp_path, _pid_file(tmp_path))
    assert facts["signalled_stack_pid"] == FAKE_PID
    assert kills == [(FAKE_PID, 15)]
    assert any(c[:3] == ["gh", "repo", "archive"] for c in calls)


def test_teardown_refuses_wrong_identity_before_any_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mutation killed: skipping interpreter validation before teardown.

    Refusal must precede every ``gh`` mutation, not just the signal.
    """
    bad_argvs: list[list[str]] = [
        ["vim", "scripts/dev_stack.py"],
        ["python", "evil.py", "scripts/dev_stack.py"],
        ["python3", _FOREIGN_SCRIPT],
        ["echo", "mentioning dev_stack.py in prose"],
        [],
    ]
    for argv in bad_argvs:
        calls = _fake_gh(monkeypatch)
        _fake_proc(monkeypatch, argv, REPO_ROOT)
        kills = _capture_kill(monkeypatch)
        with pytest.raises(ValueError, match="refusing to signal"):
            _teardown(tmp_path, _pid_file(tmp_path))
        assert calls == [], argv
        assert kills == [], argv


def test_teardown_refuses_garbage_pid_file_before_any_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _fake_gh(monkeypatch)
    kills = _capture_kill(monkeypatch)
    with pytest.raises(ValueError, match="pid"):
        _teardown(tmp_path, _pid_file(tmp_path, "not-a-pid\n"))
    assert calls == []
    assert kills == []


def test_teardown_revalidates_identity_immediately_before_signal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mutation killed: validate-once-then-kill-later (pid reuse window)."""
    calls = _fake_gh(monkeypatch)
    reads = {"n": 0}

    def flaky_proc(_pid: int) -> tuple[list[str], Path]:
        reads["n"] += 1
        if reads["n"] == 1:
            return ["python", "scripts/dev_stack.py", "up"], REPO_ROOT
        return ["python", "evil.py"], REPO_ROOT

    monkeypatch.setattr("product_e2e_env._proc_cmdline", flaky_proc)
    kills = _capture_kill(monkeypatch)
    with pytest.raises(ValueError, match="refusing to signal"):
        _teardown(tmp_path, _pid_file(tmp_path))
    assert kills == []
    assert calls  # pre-validation passed, so gh steps ran before the re-check
