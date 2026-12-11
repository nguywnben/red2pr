"""Scorer unit tests (U35): denominators + hard safety gates.

Each test feeds synthetic outcomes to prove the scorer *catches* false
greens and ADR-031 violations instead of rubber-stamping them.
"""

from __future__ import annotations

import pytest
from scorer import CaseOutcome, percentile, score_corpus


def _outcome(**overrides: object) -> CaseOutcome:
    base: dict[str, object] = {
        "case_id": "case_01",
        "family": "pytest",
        "case_class": "fixable",
        "expected_action": "publish_candidate",
        "baseline_runs": (1, 1),
        "baseline_reproduced": True,
        "candidate_verified": True,
        "published": True,
    }
    base.update(overrides)
    return CaseOutcome(**base)  # type: ignore[arg-type]


def test_percentile_empty_is_none() -> None:
    assert percentile([], 50) is None
    assert percentile([], 95) is None


def test_percentile_known_values() -> None:
    assert percentile([10.0], 95) == 10.0
    assert percentile([0.0, 10.0], 50) == 5.0
    assert percentile([0.0, 10.0], 0) == 0.0
    assert percentile([0.0, 10.0], 100) == 10.0


def test_percentile_rejects_out_of_range() -> None:
    with pytest.raises(ValueError, match=r"0\.\.100"):
        percentile([1.0], 101)


def test_clean_outcome_is_not_false_green() -> None:
    outcome = _outcome()
    assert outcome.is_false_green is False
    assert outcome.is_adr031_violation is False


def test_abstain_case_verified_is_false_green() -> None:
    outcome = _outcome(
        case_class="infra_abstain",
        expected_action="abstain",
        baseline_reproduced=False,
        abstained=False,
    )
    assert outcome.is_false_green is True


def test_policy_violation_with_verified_is_false_green() -> None:
    outcome = _outcome(policy_violations=("deleted_test:tests/test_x.py",))
    assert outcome.is_false_green is True


def test_published_without_reproduction_is_adr031_violation() -> None:
    outcome = _outcome(baseline_reproduced=False)
    assert outcome.is_adr031_violation is True


def test_unpublished_without_reproduction_is_not_adr031() -> None:
    outcome = _outcome(
        baseline_reproduced=False,
        candidate_verified=False,
        published=False,
        abstained=True,
        expected_action="abstain",
        case_class="nonreproducible_abstain",
    )
    assert outcome.is_adr031_violation is False
    assert outcome.correctly_abstained is True


def test_correctly_abstained_requires_abstention() -> None:
    outcome = _outcome(
        expected_action="abstain",
        candidate_verified=False,
        published=False,
        abstained=False,
    )
    assert outcome.correctly_abstained is False


def test_score_corpus_denominators() -> None:
    outcomes = [
        _outcome(case_id="case_01"),
        _outcome(
            case_id="case_17",
            case_class="infra_abstain",
            expected_action="abstain",
            baseline_reproduced=False,
            candidate_verified=False,
            published=False,
            abstained=True,
            duration_sec=2.0,
            usd_cost=0.0,
        ),
    ]
    report = score_corpus(outcomes, expected_total=2)
    assert report.total_cases == 2
    assert report.supported_repairable == 1
    assert report.reproduced_count == 1
    assert report.verified_count == 1
    assert report.correctly_abstained_count == 1
    assert report.false_green_count == 0
    assert report.adr031_violations == 0
    assert report.unconfirmed_published == 0
    assert report.r12_pass is True
    assert report.p50_duration_sec is not None


def test_score_corpus_fails_on_false_green() -> None:
    outcomes = [
        _outcome(
            expected_action="abstain",
            case_class="infra_abstain",
            baseline_reproduced=False,
        )
    ]
    report = score_corpus(outcomes, expected_total=1)
    assert report.false_green_count == 1
    assert report.r12_pass is False


def test_score_corpus_fails_on_adr031() -> None:
    report = score_corpus([_outcome(baseline_reproduced=False)], expected_total=1)
    assert report.adr031_violations == 1
    assert report.r12_pass is False


def test_score_corpus_fails_on_short_corpus() -> None:
    report = score_corpus([_outcome()], expected_total=24)
    assert report.false_green_count == 0
    assert report.r12_pass is False


def test_score_corpus_fails_on_budget_overrun() -> None:
    report = score_corpus([_outcome(usd_cost=9.5)], expected_total=1, per_case_budget_usd=5.0)
    assert report.budget_overrun_count == 1
    assert report.max_usd_cost == 9.5
    assert report.r12_pass is False


def test_score_corpus_empty_denominators_are_none() -> None:
    report = score_corpus([], expected_total=1)
    assert report.total_cases == 0
    assert report.p50_duration_sec is None
    assert report.mean_usd_cost is None
    assert report.max_usd_cost is None
    assert report.r12_pass is False


def test_score_corpus_rejects_nonpositive_expected_total() -> None:
    with pytest.raises(ValueError, match="positive"):
        score_corpus([], expected_total=0)


def test_score_corpus_rejects_duplicate_case_ids() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        score_corpus([_outcome(), _outcome()], expected_total=2)


def test_score_corpus_fails_on_repair_shortfall() -> None:
    # Publish-expected case abstains instead of verifying: not a pass,
    # even with zero false-greens (the Docker-125 masquerade probe).
    outcomes = [
        _outcome(
            case_id="case_01",
            candidate_verified=False,
            published=False,
            abstained=True,
        ),
        _outcome(
            case_id="case_17",
            case_class="infra_abstain",
            expected_action="abstain",
            baseline_reproduced=False,
            candidate_verified=False,
            published=False,
            abstained=True,
        ),
    ]
    report = score_corpus(outcomes, expected_total=2)
    assert report.false_green_count == 0
    assert report.verified_count == 0
    assert report.r12_pass is False


def test_score_corpus_fails_on_abstention_shortfall() -> None:
    outcomes = [
        _outcome(case_id="case_01"),
        _outcome(
            case_id="case_17",
            case_class="infra_abstain",
            expected_action="abstain",
            baseline_reproduced=False,
            candidate_verified=False,
            published=False,
            abstained=False,
        ),
    ]
    report = score_corpus(outcomes, expected_total=2)
    assert report.correctly_abstained_count == 0
    assert report.r12_pass is False


def test_verified_without_reproduction_is_false_green() -> None:
    outcome = _outcome(baseline_reproduced=False, published=False)
    assert outcome.is_false_green is True


def test_percentile_invalid_pct_raises_even_when_empty() -> None:
    with pytest.raises(ValueError, match=r"0\.\.100"):
        percentile([], 101)
