"""Bounded deterministic waiting shared by the certification harnesses.

PAND-157 (I2): remote-CI and repair-progression polls must never be a
single read. ``pending`` at the deadline is a timing BLOCKED, never a
product FAIL; a terminal failure is a FAIL; polling is read-only and
never re-spends a paid inference call (callers poll provider/stack
read endpoints only).

The clock and sleeper are injectable so tests use a fake clock with
zero real waiting.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal, TypeVar

WaitStatus = Literal["PASS", "FAIL", "BLOCKED"]
WaitVerdict = Literal["pass", "fail"]

T = TypeVar("T")


@dataclass(frozen=True)
class BoundedWaitConfig:
    deadline_seconds: float
    poll_interval_seconds: float

    def __post_init__(self) -> None:
        if self.deadline_seconds <= 0:
            raise ValueError("deadline_seconds must be positive")
        if self.poll_interval_seconds <= 0:
            raise ValueError("poll_interval_seconds must be positive")


@dataclass(frozen=True)
class BoundedWaitResult[T]:
    status: WaitStatus
    value: T | None
    attempts: int
    elapsed_seconds: float
    terminal: WaitVerdict | None


def classify_remote_outcome(outcome: str) -> WaitVerdict | None:
    """Map a production remote-CI outcome to a bounded-wait verdict.

    ``passed`` -> pass; ``failed``/``unknown`` -> fail (terminal);
    ``pending`` (queued/in_progress/not yet observed) -> keep waiting.
    """
    if outcome == "passed":
        return "pass"
    if outcome in {"failed", "unknown"}:
        return "fail"
    return None


async def wait_bounded[T](
    *,
    config: BoundedWaitConfig,
    poll: Callable[[], Awaitable[T]],
    classify: Callable[[T], WaitVerdict | None],
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> BoundedWaitResult[T]:
    """Poll until ``classify`` returns a terminal verdict or the deadline passes."""
    start = monotonic()
    attempts = 0
    value: T | None = None
    while True:
        value = await poll()
        attempts += 1
        verdict = classify(value)
        elapsed = monotonic() - start
        if verdict == "pass":
            return BoundedWaitResult("PASS", value, attempts, elapsed, "pass")
        if verdict == "fail":
            return BoundedWaitResult("FAIL", value, attempts, elapsed, "fail")
        remaining = config.deadline_seconds - elapsed
        if remaining <= 0:
            return BoundedWaitResult("BLOCKED", value, attempts, elapsed, None)
        await sleep(min(config.poll_interval_seconds, remaining))
