"""Redis wipe + restart recovery chaos drill (PAND-43, R-07, NFR-01/02).

Enqueues durable jobs into PostgreSQL (Redis carries only wakeup hints),
then destroys the transport state two ways: ``FLUSHALL`` and a full
server restart on the same TCP endpoint. ``QueueLeaseSweeper`` must
rebuild wakeup hints from the database within the 90s bound with 0 lost
and 0 duplicated jobs.
"""

from __future__ import annotations

import importlib.util
import sys
import time
from pathlib import Path
from typing import Any

import pytest
import redis as redis_lib
from sqlalchemy import func, select

HARNESS_PATH = Path(__file__).resolve().parent.parent / "s7c_harness.py"
_spec = importlib.util.spec_from_file_location("s7c_harness", HARNESS_PATH)
assert _spec is not None and _spec.loader is not None
harness = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = harness
_spec.loader.exec_module(harness)

RECOVERY_BOUND_SECONDS = 90.0
JOB_COUNT = 25


@pytest.fixture(scope="module")
def pg_stack() -> object:
    stack = harness.PgStack.start()
    try:
        yield stack
    finally:
        stack.stop()


async def _enqueue(live: Any, count: int, prefix: str) -> list[str]:
    from py_contracts.primitives import new_uuid7

    ids: list[str] = []
    for idx in range(count):
        job = await live.queue_svc.enqueue_job(
            workspace_id=live.workspace_id,
            kind="s7c.chaos.probe",
            resource_id=new_uuid7(now=live.now),
            correlation_id=f"{prefix}-{idx}",
            now=live.now,
        )
        ids.append(str(job.id))
    return ids


async def _count_jobs(live: Any) -> int:
    from red2pr_control.db.base import TaskJobModel
    from red2pr_control.db.rls import workspace_rls_session

    async with workspace_rls_session(live.app_factory, workspace_id=live.workspace_id) as db:
        return int(
            await db.scalar(
                select(func.count())
                .select_from(TaskJobModel)
                .where(TaskJobModel.workspace_id == live.workspace_id)
            )
            or 0
        )


async def test_flushall_then_restart_rebuilds_with_zero_loss_or_dup(
    pg_stack: Any,
) -> None:
    """@covers T-NFR-01/02, R-07: FLUSHALL + restart recovery <=90s, 0 lost/0 dup."""
    from red2pr_control.db.base import TaskJobModel
    from red2pr_control.db.rls import workspace_rls_session

    fake = harness.FakeRedis.start()
    try:
        async with harness.live_app(pg_stack, fake.url) as live:
            job_ids = await _enqueue(live, JOB_COUNT, "s7c-flush")
            assert len(set(job_ids)) == JOB_COUNT
            before = await _count_jobs(live)
            assert before >= JOB_COUNT

            # Path 1: FLUSHALL wipes every wakeup hint.
            redis_lib.Redis.from_url(fake.url).flushall()
            started = time.perf_counter()
            rebuild = await live.sweeper.rebuild_transport_from_db(now=live.now)
            elapsed = time.perf_counter() - started
            assert elapsed <= RECOVERY_BOUND_SECONDS
            assert rebuild.published_wakeups >= JOB_COUNT, rebuild
            assert await _count_jobs(live) == before, "rebuild must not create/drop job rows"

            # Path 2: full server restart on the same endpoint (data gone).
            fake.restart_same_port()
            await _enqueue(live, 5, "s7c-restart")
            mid = await _count_jobs(live)
            redis_lib.Redis.from_url(fake.url).flushall()
            fake.restart_same_port()
            started = time.perf_counter()
            rebuild2 = await live.sweeper.rebuild_transport_from_db(now=live.now)
            elapsed2 = time.perf_counter() - started
            assert elapsed2 <= RECOVERY_BOUND_SECONDS
            assert rebuild2.published_wakeups >= 5, rebuild2
            assert await _count_jobs(live) == mid

            # No duplicates: every enqueued job id exists exactly once.
            async with workspace_rls_session(
                live.app_factory, workspace_id=live.workspace_id
            ) as db:
                rows_typed = (
                    await db.scalars(
                        select(TaskJobModel.id).where(
                            TaskJobModel.workspace_id == live.workspace_id
                        )
                    )
                ).all()
            rows = [str(r) for r in rows_typed]
            assert len(rows) == len(set(rows)), "duplicate job rows after rebuild"
            for job_id in job_ids:
                assert job_id in set(rows)
    finally:
        fake.stop()
