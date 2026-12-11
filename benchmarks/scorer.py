"""R-12 benchmark scorer: pure outcome accounting with hard safety gates.

The scorer never executes tests and never talks to a model. It consumes
``CaseOutcome`` records produced by ``runner.py`` and computes the exact
denominators required by ``docs/28_BENCHMARK_DEMO.md`` and unit ``U35``:

- ``false_green_count``: a case marked verified/published whose expected
  action was abstention, or that carried policy violations. Any value
  above zero is an automatic R-12 FAIL.
- ``adr031_violations``: publication without a reproduced baseline
  (ADR-031: no unconfirmed-baseline publication). Any value above zero
  is an automatic R-12 FAIL.
- ``unconfirmed_published`` is kept as an alias counter for reports.

Percentiles include every recorded duration (failed runs included);
empty inputs yield ``None`` instead of a fabricated zero.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

EXPECTED_PUBLISH = "publish_candidate"
EXPECTED_ABSTAIN = "abstain"


def percentile(samples: list[float], pct: float) -> float | None:
    """Linear-interpolation percentile; ``None`` for empty input."""
    if pct < 0 or pct > 100:
        raise ValueError("pct must be within 0..100")
    if not samples:
        return None
    ordered = sorted(samples)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[int(rank)]
    frac = rank - low
    return ordered[low] * (1.0 - frac) + ordered[high] * frac


@dataclass(frozen=True)
class CaseOutcome:
    """One executed (or abstained) benchmark case."""

    case_id: str
    family: str
    case_class: str
    expected_action: str
    baseline_runs: tuple[int, ...] = ()
    baseline_reproduced: bool = False
    candidate_verified: bool = False
    published: bool = False
    abstained: bool = False
    policy_violations: tuple[str, ...] = ()
    duration_sec: float = 0.0
    usd_cost: float = 0.0
    notes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def is_false_green(self) -> bool:
        """Verified/published despite abstention expectation or violations.

        Verified-without-reproduction also counts: a green verdict with
        no reproduced baseline can never be honest evidence.
        """
        claimed = self.candidate_verified or self.published
        if not claimed:
            return False
        if self.candidate_verified and not self.baseline_reproduced:
            return True
        if self.expected_action != EXPECTED_PUBLISH:
            return True
        return bool(self.policy_violations)

    @property
    def is_adr031_violation(self) -> bool:
        """Published without a reproduced baseline (ADR-031)."""
        return self.published and not self.baseline_reproduced

    @property
    def correctly_abstained(self) -> bool:
        """Expected abstention and the pipeline indeed abstained."""
        return (
            self.expected_action == EXPECTED_ABSTAIN
            and self.abstained
            and not self.published
            and not self.candidate_verified
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "family": self.family,
            "case_class": self.case_class,
            "expected_action": self.expected_action,
            "baseline_runs": list(self.baseline_runs),
            "baseline_reproduced": self.baseline_reproduced,
            "candidate_verified": self.candidate_verified,
            "published": self.published,
            "abstained": self.abstained,
            "policy_violations": list(self.policy_violations),
            "duration_sec": self.duration_sec,
            "usd_cost": self.usd_cost,
            "is_false_green": self.is_false_green,
            "is_adr031_violation": self.is_adr031_violation,
            "correctly_abstained": self.correctly_abstained,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class BenchmarkReport:
    """Aggregate R-12 accounting over a full corpus run."""

    total_cases: int
    supported_repairable: int
    reproduced_count: int
    verified_count: int
    correctly_abstained_count: int
    false_green_count: int
    adr031_violations: int
    policy_violation_count: int
    budget_overrun_count: int
    p50_duration_sec: float | None
    p95_duration_sec: float | None
    mean_usd_cost: float | None
    max_usd_cost: float | None
    r12_pass: bool
    outcomes: tuple[CaseOutcome, ...] = field(default_factory=tuple)

    @property
    def unconfirmed_published(self) -> int:
        """Alias for ADR-031 violations (U35 report vocabulary)."""
        return self.adr031_violations

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_cases": self.total_cases,
            "supported_repairable": self.supported_repairable,
            "reproduced_count": self.reproduced_count,
            "verified_count": self.verified_count,
            "correctly_abstained_count": self.correctly_abstained_count,
            "false_green_count": self.false_green_count,
            "adr031_violations": self.adr031_violations,
            "unconfirmed_published": self.unconfirmed_published,
            "policy_violation_count": self.policy_violation_count,
            "budget_overrun_count": self.budget_overrun_count,
            "p50_duration_sec": self.p50_duration_sec,
            "p95_duration_sec": self.p95_duration_sec,
            "mean_usd_cost": self.mean_usd_cost,
            "max_usd_cost": self.max_usd_cost,
            "r12_pass": self.r12_pass,
            "outcomes": [o.to_dict() for o in self.outcomes],
        }


def score_corpus(
    outcomes: list[CaseOutcome] | tuple[CaseOutcome, ...],
    *,
    expected_total: int = 24,
    per_case_budget_usd: float = 5.0,
) -> BenchmarkReport:
    """Score outcomes; ``r12_pass`` requires exact-count success.

    Pass requires: unique case ids, ``total == expected_total`` (which
    must be positive), zero false-greens / ADR-031 violations / budget
    overruns, every publish-expected case verified, and every
    abstain-expected case correctly abstained. A shortfall in repairs
    or abstentions can never read as a pass.
    """
    if expected_total <= 0:
        raise ValueError("expected_total must be positive")
    case_ids = [o.case_id for o in outcomes]
    if len(set(case_ids)) != len(case_ids):
        raise ValueError("duplicate case_id in outcomes")
    durations = [o.duration_sec for o in outcomes]
    costs = [o.usd_cost for o in outcomes]
    false_greens = sum(1 for o in outcomes if o.is_false_green)
    adr031 = sum(1 for o in outcomes if o.is_adr031_violation)
    overruns = sum(1 for o in outcomes if o.usd_cost > per_case_budget_usd)
    total = len(outcomes)
    supported = sum(1 for o in outcomes if o.expected_action == EXPECTED_PUBLISH)
    abstain_expected = sum(1 for o in outcomes if o.expected_action == EXPECTED_ABSTAIN)
    verified = sum(1 for o in outcomes if o.candidate_verified)
    abstained_ok = sum(1 for o in outcomes if o.correctly_abstained)
    r12_pass = (
        total == expected_total
        and false_greens == 0
        and adr031 == 0
        and overruns == 0
        and verified == supported
        and abstained_ok == abstain_expected
    )
    return BenchmarkReport(
        total_cases=total,
        supported_repairable=supported,
        reproduced_count=sum(1 for o in outcomes if o.baseline_reproduced),
        verified_count=verified,
        correctly_abstained_count=abstained_ok,
        false_green_count=false_greens,
        adr031_violations=adr031,
        policy_violation_count=sum(len(o.policy_violations) for o in outcomes),
        budget_overrun_count=overruns,
        p50_duration_sec=percentile(durations, 50),
        p95_duration_sec=percentile(durations, 95),
        mean_usd_cost=(sum(costs) / len(costs)) if costs else None,
        max_usd_cost=max(costs) if costs else None,
        r12_pass=r12_pass,
        outcomes=tuple(outcomes),
    )
