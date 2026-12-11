"""Corpus integrity, hermetic run, Docker gate, and live-mode gates (U35)."""

from __future__ import annotations

import hashlib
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


def test_docker_mode_fails_closed_without_docker(
    manifest: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    with pytest.raises(bench_runner.RunnerError, match="fails closed"):
        bench_runner.run_corpus(manifest, cases_root=CASES_ROOT, mode="docker")


def test_live_mode_requires_approval_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RED2PR_BENCHMARK_APPROVAL_ID", raising=False)
    assert bench_runner.main(["--mode", "live"]) == 2


def test_live_mode_fails_closed_even_with_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RED2PR_BENCHMARK_APPROVAL_ID", "owner-ticket-fixture")
    # Approval alone is insufficient: no configured Meta connection in the
    # harness process, so live mode must fail closed (exit 3), never pass.
    assert bench_runner.main(["--mode", "live"]) == 3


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
