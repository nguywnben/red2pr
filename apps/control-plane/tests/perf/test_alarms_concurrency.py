"""Operational alarms under concurrency (PAND-43, NFR-13).

Ten independent alarm-worker instances evaluate the same storage breach
concurrently; exactly one firing ``storage_hard_limit`` alarm row may be
persisted (transition dedup at the database)), and a later healthy
evaluation resolves it exactly once.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select

HARNESS_PATH = Path(__file__).resolve().parent.parent / "s7c_harness.py"
_spec = importlib.util.spec_from_file_location("s7c_harness", HARNESS_PATH)
assert _spec is not None and _spec.loader is not None
harness = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = harness
_spec.loader.exec_module(harness)


@pytest.fixture(scope="module")
def pg_stack() -> object:
    stack = harness.PgStack.start()
    try:
        yield stack
    finally:
        stack.stop()


async def test_concurrent_alarm_evaluations_persist_single_firing(
    pg_stack: Any,
) -> None:
    """@covers NFR-13, R-10: concurrent breaches dedup to one firing alarm."""
    from red2pr_control.db.base import OperationalAlarmModel
    from red2pr_control.db.rls import workspace_rls_session
    from red2pr_control.operations.alarms import OperationalAlarmWorker

    fake = harness.FakeRedis.start()
    try:
        async with harness.live_app(pg_stack, fake.url) as live:
            now = datetime.now(tz=UTC)

            def breach_worker() -> OperationalAlarmWorker:
                return OperationalAlarmWorker(
                    session_factory=live.app_factory,
                    storage_usage_probe=lambda: 99.0,
                )

            workers = [breach_worker() for _ in range(10)]
            await asyncio.gather(*[w.process_once(now=now) for w in workers])

            async with workspace_rls_session(
                live.app_factory, workspace_id=live.workspace_id
            ) as db:
                firing = (
                    await db.scalars(
                        select(OperationalAlarmModel).where(OperationalAlarmModel.state == "firing")
                    )
                ).all()
                hard = [r for r in firing if r.alarm_code == "storage_hard_limit"]
                codes = [r.alarm_code for r in firing]
                assert len(hard) == 1, f"expected 1 firing storage_hard_limit, got {codes}"

            # Winner owns the transition event: exactly one outbox row.
            async with workspace_rls_session(
                live.app_factory, workspace_id=live.workspace_id
            ) as db:
                from red2pr_control.db.base import OutboxEventModel

                alarm_events = int(
                    await db.scalar(
                        select(func.count())
                        .select_from(OutboxEventModel)
                        .where(
                            OutboxEventModel.event_type == "operations.alarm",
                            OutboxEventModel.workspace_id == live.workspace_id,
                        )
                    )
                    or 0
                )
            assert alarm_events == 1, f"expected 1 alarm transition event, got {alarm_events}"

            # Healthy evaluation resolves the firing alarm (once).
            healthy = OperationalAlarmWorker(
                session_factory=live.app_factory,
                storage_usage_probe=lambda: 10.0,
            )
            await healthy.process_once(now=now + timedelta(minutes=1))
            async with workspace_rls_session(
                live.app_factory, workspace_id=live.workspace_id
            ) as db:
                remaining = int(
                    await db.scalar(
                        select(func.count())
                        .select_from(OperationalAlarmModel)
                        .where(
                            OperationalAlarmModel.alarm_code == "storage_hard_limit",
                            OperationalAlarmModel.state == "firing",
                        )
                    )
                    or 0
                )
            assert remaining == 0, "healthy evaluation must resolve the storage alarm"
    finally:
        fake.stop()
