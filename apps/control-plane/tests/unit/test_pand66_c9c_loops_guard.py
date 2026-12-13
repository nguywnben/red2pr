"""PAND-66 (C9c) guard tests for the RED2PR_DISABLE_BACKGROUND_LOOPS knob.

The knob is a test/benchmark diagnostic only (ADR-061 as amended by
PAND-66): outside an explicit test/testing/benchmark profile it must
fail closed instead of silently serving HTTP without leader election
or background loops in production.
"""

from __future__ import annotations

import logging

import pytest

from red2pr_control.api.app import resolve_background_loops_disabled


@pytest.mark.parametrize("env", [{}, {"RED2PR_ENV": "production"}, {"RED2PR_ENV": "test"}])
def test_unset_knob_keeps_loops_enabled(env: dict[str, str]) -> None:
    assert resolve_background_loops_disabled(env) is False


@pytest.mark.parametrize("value", ["0", "false", "no", ""])
def test_falsy_knob_keeps_loops_enabled(value: str) -> None:
    env = {"RED2PR_DISABLE_BACKGROUND_LOOPS": value, "RED2PR_ENV": "production"}
    assert resolve_background_loops_disabled(env) is False


@pytest.mark.parametrize("profile", ["test", "testing", "benchmark", "TEST", " Benchmark "])
def test_knob_allowed_only_in_test_or_benchmark_profiles(profile: str) -> None:
    env = {"RED2PR_DISABLE_BACKGROUND_LOOPS": "1", "RED2PR_ENV": profile}
    assert resolve_background_loops_disabled(env) is True


@pytest.mark.parametrize(
    "env",
    [
        {"RED2PR_DISABLE_BACKGROUND_LOOPS": "1"},
        {"RED2PR_DISABLE_BACKGROUND_LOOPS": "1", "RED2PR_ENV": "production"},
        {"RED2PR_DISABLE_BACKGROUND_LOOPS": "true", "RED2PR_ENV": "local"},
        {"RED2PR_DISABLE_BACKGROUND_LOOPS": "yes", "RED2PR_ENV": "dev"},
        {"RED2PR_DISABLE_BACKGROUND_LOOPS": "1", "RED2PR_ENV": "staging"},
    ],
)
def test_knob_fails_closed_outside_test_benchmark_profiles(env: dict[str, str]) -> None:
    with pytest.raises(RuntimeError, match="RED2PR_DISABLE_BACKGROUND_LOOPS"):
        resolve_background_loops_disabled(env)


def test_allowed_knob_warns_loudly(caplog: pytest.LogCaptureFixture) -> None:
    env = {"RED2PR_DISABLE_BACKGROUND_LOOPS": " TRUE ", "RED2PR_ENV": "test"}
    with caplog.at_level(logging.WARNING):
        assert resolve_background_loops_disabled(env) is True
    assert any(
        record.levelno >= logging.WARNING and "background loops disabled" in record.getMessage()
        for record in caplog.records
    ), [record.getMessage() for record in caplog.records]
