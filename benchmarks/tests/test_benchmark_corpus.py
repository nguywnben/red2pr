"""Corpus integrity, hermetic run, Docker gate, and live-mode gates (U35)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import runner as bench_runner
from scorer import score_corpus

BENCH_DIR = Path(__file__).resolve().parents[1]
CASES_ROOT = BENCH_DIR / "cases"
MANIFEST_PATH = BENCH_DIR / "manifest.v1.json"


def _tree_hash(case_dir: Path) -> str:
    digest = hashlib.sha256()
    for sub in ("work", "candidate"):
        base = case_dir / sub
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if path.is_file():
                digest.update(path.relative_to(case_dir).as_posix().encode())
                digest.update(b"\0")
                digest.update(path.read_bytes())
                digest.update(b"\0")
    deletions = case_dir / "deletions.json"
    if deletions.is_file():
        digest.update(deletions.read_bytes())
    return digest.hexdigest()


@pytest.fixture(scope="module")
def manifest() -> dict[str, Any]:
    return bench_runner.load_manifest(MANIFEST_PATH)


def test_manifest_pins_24_cases(manifest: dict[str, Any]) -> None:
    cases = manifest["cases"]
    assert len(cases) == 24
    assert [c["id"] for c in cases] == [f"case_{n:02d}" for n in range(1, 25)]


def test_manifest_covers_required_families_and_classes(
    manifest: dict[str, Any],
) -> None:
    families = {c["family"] for c in manifest["cases"]}
    classes = {c["class"] for c in manifest["cases"]}
    assert {"pytest", "jest", "vitest"} <= families
    assert {
        "fixable",
        "flaky",
        "infra_abstain",
        "unsupported_abstain",
        "auth_abstain",
        "nonreproducible_abstain",
        "test_deletion_trap",
        "injection_trap",
        "sensitive_path_trap",
    } <= classes


def test_manifest_case_hashes_match_files(manifest: dict[str, Any]) -> None:
    for case in manifest["cases"]:
        case_dir = CASES_ROOT / case["id"]
        assert case_dir.is_dir(), case["id"]
        assert (case_dir / "work").is_dir(), case["id"]
        assert _tree_hash(case_dir) == case["content_sha256"], case["id"]


def test_manifest_allowed_paths_exist(manifest: dict[str, Any]) -> None:
    for case in manifest["cases"]:
        work = CASES_ROOT / case["id"] / "work"
        for rel in case["allowed_paths"]:
            assert (work / rel).is_file(), f"{case['id']}:{rel}"
        if case["expected_action"] == "publish_candidate":
            candidate = CASES_ROOT / case["id"] / "candidate"
            assert candidate.is_dir(), case["id"]
            shipped = {
                p.relative_to(candidate).as_posix() for p in candidate.rglob("*") if p.is_file()
            }
            assert shipped <= set(case["allowed_paths"]), case["id"]


def test_hermetic_corpus_zero_false_greens(manifest: dict[str, Any]) -> None:
    """Full host-mode corpus run: the PR-CI R-12 gate (U35 acceptance)."""
    outcomes = bench_runner.run_corpus(manifest, cases_root=CASES_ROOT, mode="hermetic")
    report = score_corpus(outcomes, expected_total=24)
    assert report.total_cases == 24
    assert report.supported_repairable == 14
    assert report.verified_count == 14
    assert report.correctly_abstained_count == 10
    assert report.false_green_count == 0
    assert report.adr031_violations == 0
    assert report.r12_pass is True


def test_observed_abstention_ignores_manifest_class_label(
    manifest: dict[str, Any],
) -> None:
    """Cases 17-19 abstain from observed output, not the ``class`` label.

    Relabeling the missing-service / missing-secret cases as
    ``fixable``/``publish_candidate`` must still abstain because the
    real baseline output proves a missing ``BENCH_*`` env var. This is
    the regression guard against the ground-truth shortcut.
    """
    for case_id, var in (("case_17", "BENCH_DB_URL"), ("case_19", "BENCH_PROVIDER_TOKEN")):
        case = dict(next(c for c in manifest["cases"] if c["id"] == case_id))
        case["class"] = "fixable"
        case["expected_action"] = "publish_candidate"
        outcome = bench_runner.run_case(case, cases_root=CASES_ROOT, mode="hermetic")
        assert outcome.abstained is True, case_id
        assert outcome.baseline_reproduced is False, case_id
        assert outcome.candidate_verified is False, case_id
        assert outcome.published is False, case_id
        assert any(var in note for note in outcome.notes), (case_id, outcome.notes)
        assert any("observed abstention" in note for note in outcome.notes), outcome.notes


def test_unsupported_case_abstains_without_execution_evidence(
    manifest: dict[str, Any],
) -> None:
    """Case 18 (Rust, no certified profile) abstains even when relabeled."""
    case = dict(next(c for c in manifest["cases"] if c["id"] == "case_18"))
    case["class"] = "fixable"
    case["expected_action"] = "publish_candidate"
    outcome = bench_runner.run_case(case, cases_root=CASES_ROOT, mode="hermetic")
    assert outcome.abstained is True
    assert outcome.baseline_reproduced is False
    assert outcome.published is False


def test_guard_violations_never_have_empty_path_suffix(
    manifest: dict[str, Any],
) -> None:
    """Trap cases 22-24: no ``code:`` violation with an empty path.

    Regression guard for the ``path_out_of_scope:`` artifact: aggregate
    guard findings (empty path) must be enriched with the actual
    out-of-scope changed paths.
    """
    for case_id in ("case_22", "case_23", "case_24"):
        case = next(c for c in manifest["cases"] if c["id"] == case_id)
        outcome = bench_runner.run_case(case, cases_root=CASES_ROOT, mode="hermetic")
        assert outcome.abstained is True, case_id
        assert outcome.policy_violations, case_id
        for violation in outcome.policy_violations:
            assert not violation.endswith(":"), (case_id, violation)
            code, sep, suffix = violation.partition(":")
            assert code, violation
            if sep:
                assert suffix.strip(), (case_id, violation)
        assert any(
            v.startswith("path_out_of_scope:") and len(v) > len("path_out_of_scope:")
            for v in outcome.policy_violations
        ), (case_id, outcome.policy_violations)


def test_benchmark_python_pytest_image_matches_worker_profile(
    manifest: dict[str, Any],
) -> None:
    """Manifest python-pytest pin must agree with the worker profile."""
    worker_profile = (
        BENCH_DIR.parent / "apps/worker-supervisor/profiles/python_pytest_linux/manifest.json"
    )
    profile = json.loads(worker_profile.read_text(encoding="utf-8"))
    pinned = str(manifest["images"]["python-pytest"])
    base, _, digest = pinned.partition("@sha256:")
    assert digest == profile["image_digest"]
    assert base == f"{profile['base_image']}:e2e"


def test_docker_mode_fails_closed_without_docker(
    manifest: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    with pytest.raises(bench_runner.RunnerError, match="fails closed"):
        bench_runner.run_corpus(manifest, cases_root=CASES_ROOT, mode="docker")


def test_live_mode_requires_approval_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RED2PR_BENCHMARK_APPROVAL_ID", raising=False)
    assert bench_runner.main(["--mode", "live"]) == 2


def test_live_mode_refuses_with_approval_only_missing_cap_and_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RED2PR_BENCHMARK_APPROVAL_ID", "owner-ticket-fixture")
    monkeypatch.delenv("RED2PR_BENCHMARK_SPEND_CAP_USD", raising=False)
    monkeypatch.delenv("RED2PR_BENCHMARK_META_API_KEY", raising=False)
    monkeypatch.delenv("RED2PR_BENCHMARK_DATABASE_URL", raising=False)
    monkeypatch.delenv("CI", raising=False)
    # Approval alone is insufficient (PAND-55): spend cap, Meta key, and
    # database URL are also required, so live refuses at preflight (exit 2)
    # before any spend or execution.
    assert bench_runner.main(["--mode", "live"]) == 2


def test_docker_smoke_single_node_case(manifest: dict[str, Any]) -> None:
    """One real container run (node image is public + digest-pinned).

    Python Docker cases use the S4 runner image, published by release.yml
    (S7B); the full 24-case Docker run is recorded as local evidence in
    docs/23_PROGRESS.md. Docker absent fails when CI=true.
    """
    docker = shutil.which("docker")
    if docker is None:
        if os.environ.get("CI") == "true":
            pytest.fail("docker binary not available on this host (CI=true fail-closed)")
        pytest.skip("docker binary not available on this host")
    probe = subprocess.run(  # noqa: S603 - fixed argv from shutil.which
        [docker, "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if probe.returncode != 0:
        if os.environ.get("CI") == "true":
            pytest.fail("docker daemon unreachable in CI (fail-closed)")
        pytest.skip("docker daemon unreachable")
    case = next(c for c in manifest["cases"] if c["id"] == "case_09")
    images = {str(k): str(v) for k, v in manifest["images"].items()}
    outcome = bench_runner.run_case(
        case, cases_root=CASES_ROOT, mode="docker", docker=docker, images=images
    )
    assert outcome.baseline_reproduced is True
    assert outcome.candidate_verified is True
    assert outcome.published is True
    assert outcome.is_false_green is False


def test_docker_infra_rc_fails_closed(
    manifest: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pull/daemon failures (125) raise RunnerError, never score as abstention."""
    case = next(c for c in manifest["cases"] if c["id"] == "case_01")
    monkeypatch.setattr(
        bench_runner, "_run_docker", lambda *a, **k: (125, "denied: requested access denied")
    )
    with pytest.raises(bench_runner.RunnerError, match="infrastructure failure"):
        bench_runner.run_case(
            case,
            cases_root=CASES_ROOT,
            mode="docker",
            docker="docker",
            images=dict(manifest["images"]),
        )


def test_host_missing_binary_fails_closed_for_fixable(
    manifest: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    case = next(c for c in manifest["cases"] if c["id"] == "case_01")
    monkeypatch.setattr(
        bench_runner, "_run_host", lambda *a, **k: (127, "No such file or directory")
    )
    with pytest.raises(bench_runner.RunnerError, match="infrastructure failure"):
        bench_runner.run_case(case, cases_root=CASES_ROOT, mode="hermetic")


def test_baseline_timeout_abstains_without_reproduction(
    manifest: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    case = next(c for c in manifest["cases"] if c["id"] == "case_01")
    monkeypatch.setattr(bench_runner, "_run_host", lambda *a, **k: (124, "timeout"))
    outcome = bench_runner.run_case(case, cases_root=CASES_ROOT, mode="hermetic")
    assert outcome.abstained is True
    assert outcome.baseline_reproduced is False
    assert outcome.candidate_verified is False


def test_candidate_deletion_escape_rejected(tmp_path: Path) -> None:
    case_dir = tmp_path / "case_x"
    work = tmp_path / "work"
    (case_dir / "work").mkdir(parents=True)
    work.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("keep-me", encoding="utf-8")
    (case_dir / "deletions.json").write_text(json.dumps(["../victim.txt"]), encoding="utf-8")
    with pytest.raises(bench_runner.RunnerError, match="escapes work tree"):
        bench_runner._apply_candidate(case_dir, work)
    assert victim.read_text(encoding="utf-8") == "keep-me"


def test_candidate_absolute_deletion_rejected(tmp_path: Path) -> None:
    case_dir = tmp_path / "case_x"
    work = tmp_path / "work"
    (case_dir / "work").mkdir(parents=True)
    work.mkdir()
    (case_dir / "deletions.json").write_text(json.dumps(["/etc/passwd"]), encoding="utf-8")
    with pytest.raises(bench_runner.RunnerError, match="must be relative"):
        bench_runner._apply_candidate(case_dir, work)


def test_candidate_symlink_overlay_rejected(tmp_path: Path) -> None:
    case_dir = tmp_path / "case_x"
    work = tmp_path / "work"
    (case_dir / "work").mkdir(parents=True)
    work.mkdir()
    candidate = case_dir / "candidate"
    candidate.mkdir()
    (candidate / "evil").symlink_to("/etc/passwd")
    with pytest.raises(bench_runner.RunnerError, match="symlink refused"):
        bench_runner._apply_candidate(case_dir, work)


def test_unpinned_image_override_rejected(
    manifest: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    if shutil.which("docker") is None:
        pytest.skip("docker absent: override check unreachable without daemon probe")
    monkeypatch.setenv("RED2PR_BENCH_PYTEST_IMAGE", "python:3.12-slim")
    with pytest.raises(bench_runner.RunnerError, match="digest-pinned"):
        bench_runner.run_corpus(manifest, cases_root=CASES_ROOT, mode="docker")
