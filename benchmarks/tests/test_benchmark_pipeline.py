"""Pipeline/live/plan gates for the R-12 benchmark runner (PAND-55, C3).

Covers the zero-network ``--plan`` preflight, the approval+cap+key+DSN live
refusal matrix (live must never spend or run in CI), and the full
pipeline-wired corpus gate: all 24 cases through the real
``RuntimePipelineCoordinator`` composition on PostgreSQL 16 with a
deterministic TLS Meta double (PIPELINE_HERMETIC), stopping before
publication.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import runner as bench_runner
from scorer import score_corpus

BENCH_DIR = Path(__file__).resolve().parents[1]
CASES_ROOT = BENCH_DIR / "cases"
MANIFEST_PATH = BENCH_DIR / "manifest.v1.json"

_BENCH_ENV = (
    "RED2PR_BENCHMARK_APPROVAL_ID",
    "RED2PR_BENCHMARK_SPEND_CAP_USD",
    "RED2PR_BENCHMARK_META_API_KEY",
    "RED2PR_BENCHMARK_DATABASE_URL",
    "CI",
)


@pytest.fixture(scope="module")
def manifest() -> dict[str, Any]:
    return bench_runner.load_manifest(MANIFEST_PATH)


def _clear_bench_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _BENCH_ENV:
        monkeypatch.delenv(name, raising=False)


def _plan_payload(capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    out = capsys.readouterr().out
    payload: dict[str, Any] = json.loads(out)
    return payload


def test_plan_pipeline_zero_network(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_bench_env(monkeypatch)
    assert bench_runner.main(["--mode", "pipeline", "--plan"]) == 0
    payload = _plan_payload(capsys)
    assert payload["mode"] == "pipeline"
    assert payload["plan"] is True
    assert payload["total_cases"] == 24
    assert len(payload["cases"]) == 24
    assert payload["ready"] is True
    assert payload["missing"] == []
    assert "none" in payload["network"]


def test_plan_hermetic_zero_network(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_bench_env(monkeypatch)
    assert bench_runner.main(["--mode", "hermetic", "--plan"]) == 0
    payload = _plan_payload(capsys)
    assert payload["mode"] == "hermetic"
    assert payload["total_cases"] == 24
    assert "none" in payload["network"]


def test_plan_live_reports_missing_without_spend(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_bench_env(monkeypatch)
    assert bench_runner.main(["--mode", "live", "--plan"]) == 0
    payload = _plan_payload(capsys)
    assert payload["mode"] == "live"
    assert payload["ready"] is False
    assert "RED2PR_BENCHMARK_APPROVAL_ID" in payload["missing"]
    assert "RED2PR_BENCHMARK_SPEND_CAP_USD" in payload["missing"]
    assert "RED2PR_BENCHMARK_META_API_KEY" in payload["missing"]
    assert "RED2PR_BENCHMARK_DATABASE_URL" in payload["missing"]


def test_plan_live_ready_when_all_env_present(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _clear_bench_env(monkeypatch)
    monkeypatch.setenv("RED2PR_BENCHMARK_APPROVAL_ID", "owner-ticket-fixture")
    monkeypatch.setenv("RED2PR_BENCHMARK_SPEND_CAP_USD", "60")
    monkeypatch.setenv("RED2PR_BENCHMARK_META_API_KEY", "meta-fixture-key")
    monkeypatch.setenv(
        "RED2PR_BENCHMARK_DATABASE_URL", "postgresql+psycopg://u:p@127.0.0.1:5432/db"
    )
    assert bench_runner.main(["--mode", "live", "--plan"]) == 0
    # Capture stdout exactly once: assert on the same text parsed as
    # JSON, so a secret echo cannot hide behind an empty second drain.
    out = capsys.readouterr().out
    assert "meta-fixture-key" not in out
    assert "owner-ticket-fixture" not in out
    payload: dict[str, Any] = json.loads(out)
    assert payload["ready"] is True
    assert payload["missing"] == []


def test_subset_run_cannot_pass_full_corpus_gate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """--case subsets are debugging aids: scored against all 24 cases.

    Regression (review): a subset previously scored with
    expected_total=len(selected), so `--mode hermetic --case case_01`
    printed r12_pass=True and exited 0.
    """
    _clear_bench_env(monkeypatch)
    output = tmp_path / "subset.json"
    rc = bench_runner.main(["--mode", "hermetic", "--case", "case_01", "--output", str(output)])
    assert rc == 1
    payload: dict[str, Any] = json.loads(output.read_text(encoding="utf-8"))
    report = payload["report"]
    assert report["total_cases"] == 1
    assert report["verified_count"] == 1
    assert report["r12_pass"] is False


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"RED2PR_BENCHMARK_APPROVAL_ID": "ticket"},
        {"RED2PR_BENCHMARK_APPROVAL_ID": "ticket", "RED2PR_BENCHMARK_SPEND_CAP_USD": "60"},
        {"RED2PR_BENCHMARK_APPROVAL_ID": "ticket", "RED2PR_BENCHMARK_META_API_KEY": "key"},
        {
            "RED2PR_BENCHMARK_APPROVAL_ID": "ticket",
            "RED2PR_BENCHMARK_SPEND_CAP_USD": "60",
            "RED2PR_BENCHMARK_META_API_KEY": "key",
        },
        {
            "RED2PR_BENCHMARK_APPROVAL_ID": "ticket",
            "RED2PR_BENCHMARK_SPEND_CAP_USD": "not-a-number",
            "RED2PR_BENCHMARK_META_API_KEY": "key",
            "RED2PR_BENCHMARK_DATABASE_URL": "postgresql+psycopg://u:p@127.0.0.1:5432/db",
        },
        {
            "RED2PR_BENCHMARK_APPROVAL_ID": "ticket",
            "RED2PR_BENCHMARK_SPEND_CAP_USD": "0",
            "RED2PR_BENCHMARK_META_API_KEY": "key",
            "RED2PR_BENCHMARK_DATABASE_URL": "postgresql+psycopg://u:p@127.0.0.1:5432/db",
        },
        {
            "RED2PR_BENCHMARK_APPROVAL_ID": "ticket",
            "RED2PR_BENCHMARK_SPEND_CAP_USD": "-5",
            "RED2PR_BENCHMARK_META_API_KEY": "key",
            "RED2PR_BENCHMARK_DATABASE_URL": "postgresql+psycopg://u:p@127.0.0.1:5432/db",
        },
        {
            "RED2PR_BENCHMARK_APPROVAL_ID": "ticket",
            "RED2PR_BENCHMARK_SPEND_CAP_USD": "121",
            "RED2PR_BENCHMARK_META_API_KEY": "key",
            "RED2PR_BENCHMARK_DATABASE_URL": "postgresql+psycopg://u:p@127.0.0.1:5432/db",
        },
        {
            "RED2PR_BENCHMARK_APPROVAL_ID": "ticket",
            "RED2PR_BENCHMARK_SPEND_CAP_USD": "1e999",
            "RED2PR_BENCHMARK_META_API_KEY": "key",
            "RED2PR_BENCHMARK_DATABASE_URL": "postgresql+psycopg://u:p@127.0.0.1:5432/db",
        },
    ],
)
def test_live_execution_refused_without_full_preflight(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str]
) -> None:
    _clear_bench_env(monkeypatch)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert bench_runner.main(["--mode", "live"]) == 2


@pytest.mark.parametrize("ci_value", ["true", "True", "TRUE", "1", "yes"])
def test_live_execution_refused_in_ci(monkeypatch: pytest.MonkeyPatch, ci_value: str) -> None:
    _clear_bench_env(monkeypatch)
    monkeypatch.setenv("CI", ci_value)
    monkeypatch.setenv("RED2PR_BENCHMARK_APPROVAL_ID", "ticket")
    monkeypatch.setenv("RED2PR_BENCHMARK_SPEND_CAP_USD", "60")
    monkeypatch.setenv("RED2PR_BENCHMARK_META_API_KEY", "key")
    monkeypatch.setenv(
        "RED2PR_BENCHMARK_DATABASE_URL", "postgresql+psycopg://u:p@127.0.0.1:5432/db"
    )
    assert bench_runner.main(["--mode", "live"]) == 2


def test_live_bad_dsn_fails_closed_without_spend(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_bench_env(monkeypatch)
    monkeypatch.setenv("RED2PR_BENCHMARK_APPROVAL_ID", "ticket")
    monkeypatch.setenv("RED2PR_BENCHMARK_SPEND_CAP_USD", "60")
    monkeypatch.setenv("RED2PR_BENCHMARK_META_API_KEY", "key")
    monkeypatch.setenv("RED2PR_BENCHMARK_DATABASE_URL", "not-a-dsn")
    # Preflight passes, execution is blocked (exit 3) before any Meta call.
    assert bench_runner.main(["--mode", "live"]) == 3


def test_pipeline_corpus_zero_false_greens(
    manifest: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Full pipeline corpus: the PR-CI R-12 pipeline gate (C3 acceptance).

    All 24 cases run through PG16 + RuntimePipelineCoordinator with a
    deterministic TLS Meta double. Stops before publication, so every
    outcome must have ``published is False`` and carry the
    PIPELINE_HERMETIC flag proving wiring (not model quality).
    """
    _clear_bench_env(monkeypatch)
    outcomes = bench_runner.run_corpus(manifest, cases_root=CASES_ROOT, mode="pipeline")
    report = score_corpus(outcomes, expected_total=24)
    assert report.total_cases == 24
    assert report.supported_repairable == 14
    assert report.verified_count == 14
    assert report.correctly_abstained_count == 10
    assert report.false_green_count == 0
    assert report.adr031_violations == 0
    assert report.r12_pass is True
    for outcome in outcomes:
        assert outcome.published is False, outcome.case_id
        assert any("PIPELINE_HERMETIC" in note for note in outcome.notes), outcome.case_id
