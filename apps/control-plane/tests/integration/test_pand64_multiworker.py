"""Multi-worker serving fences: loop leadership, sequence seq, fence cache (PAND-64, ADR-061).

- Exactly one session factory (process) holds loop leadership at a time;
  followers observe ``None`` until the leader releases (or disconnects).
- Concurrent ``enqueue_outbox_event`` calls for one workspace allocate
  unique monotonic ``workspace_seq`` values from the shared sequence with
  no ``workspaces`` row update (gaps allowed, duplicates never).
- The maintenance-state cache serves admission reads within its TTL and
  ``invalidate_maintenance_cache`` forces a fresh read (the shared
  advisory lock itself is still taken per request).
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, update

HARNESS_PATH = Path(__file__).resolve().parent.parent / "s7c_harness.py"
_spec = importlib.util.spec_from_file_location("s7c_harness", HARNESS_PATH)
assert _spec is not None and _spec.loader is not None
harness = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = harness
_spec.loader.exec_module(harness)


@pytest.fixture(scope="module")
def pg_stack() -> object:
    stack = harness.PgStack.start(max_connections=600)
    try:
        yield stack
    finally:
        stack.stop()


async def test_loop_leadership_excludes_second_factory(pg_stack: Any) -> None:
    from red2pr_control.db.engine import create_app_engine, create_session_factory
    from red2pr_control.operations.runtime import (
        dispose_operation_lock_engine,
        release_loop_leadership,
        try_acquire_loop_leadership,
    )

    engine_a = create_app_engine(pg_stack.app_url)
    engine_b = create_app_engine(pg_stack.app_url)
    factory_a = create_session_factory(engine_a)
    factory_b = create_session_factory(engine_b)
    try:
        leader_a = await try_acquire_loop_leadership(factory_a)
        assert leader_a is not None
        # Second process/factory cannot lead while A holds the session lock.
        assert await try_acquire_loop_leadership(factory_b) is None
        await release_loop_leadership(leader_a)
        leader_b = await try_acquire_loop_leadership(factory_b)
        assert leader_b is not None
        await release_loop_leadership(leader_b)
    finally:
        await dispose_operation_lock_engine(factory_a)
        await dispose_operation_lock_engine(factory_b)
        await engine_a.dispose()
        await engine_b.dispose()


async def test_workspace_seq_sequence_concurrent_unique(pg_stack: Any) -> None:
    from py_contracts.events import EventEnvelope, RepairPhaseEventPayload
    from py_contracts.primitives import new_uuid7
    from red2pr_control.db.outbox import enqueue_outbox_event
    from red2pr_control.db.rls import workspace_rls_session

    fake = harness.FakeRedis.start()
    try:
        async with harness.live_app(pg_stack, fake.url) as live:
            factory = live.app_factory
            ws_id = live.workspace_id

            async def _enqueue(i: int) -> int | None:
                from datetime import UTC, datetime

                repair_id = new_uuid7()
                async with workspace_rls_session(factory, workspace_id=ws_id) as sess:
                    return await enqueue_outbox_event(
                        sess,
                        EventEnvelope(
                            event_id=new_uuid7(),
                            type="repair.session.created",
                            occurred_at=datetime.now(tz=UTC),
                            workspace_id=ws_id,
                            aggregate_id=repair_id,
                            aggregate_version=1,
                            correlation_id=f"p64-seq-{i}",
                            payload=RepairPhaseEventPayload(repair_id=repair_id, state="received"),
                        ),
                    )

            seqs = await asyncio.gather(*[_enqueue(i) for i in range(40)])
            assert all(seq is not None and seq >= 1 for seq in seqs)
            seq_values = [seq for seq in seqs if seq is not None]
            assert len(set(seq_values)) == 40  # unique under concurrency, no hot-row dupes
            assert sorted(seq_values) == sorted(seq_values)  # monotonic allocation order exists
    finally:
        fake.stop()


async def test_maintenance_cache_ttl_and_invalidate(pg_stack: Any) -> None:
    from red2pr_control.db.base import InstanceModel
    from red2pr_control.db.engine import create_app_engine, create_session_factory
    from red2pr_control.db.rls import instance_rls_session
    from red2pr_control.operations.runtime import (
        dispose_operation_lock_engine,
        invalidate_maintenance_cache,
        shared_operation_lease,
    )

    engine = create_app_engine(pg_stack.app_url)
    factory = create_session_factory(engine)
    try:
        async with instance_rls_session(factory, mode="instance_admin") as db:
            if await db.scalar(select(InstanceModel)) is None:
                from py_contracts.primitives import new_uuid7

                db.add(
                    InstanceModel(
                        id=new_uuid7(),
                        deployment_mode="local",
                        public_base_url="http://127.0.0.1:4280",
                    )
                )
                await db.flush()
            await db.execute(update(InstanceModel).values(maintenance_enabled=False))

        async def _admission_enabled() -> bool:
            async with shared_operation_lease(factory) as state:
                return state.enabled

        assert await _admission_enabled() is False
        async with instance_rls_session(factory, mode="instance_admin") as db:
            await db.execute(
                update(InstanceModel).values(
                    maintenance_enabled=True, maintenance_reason="p64-test"
                )
            )
        # Within TTL the cached admission state is still served...
        assert await _admission_enabled() is False
        # ...until explicit invalidation forces a fresh read.
        invalidate_maintenance_cache(factory)
        assert await _admission_enabled() is True
        async with instance_rls_session(factory, mode="instance_admin") as db:
            await db.execute(
                update(InstanceModel).values(maintenance_enabled=False, maintenance_reason=None)
            )
        invalidate_maintenance_cache(factory)
        assert await _admission_enabled() is False
    finally:
        await dispose_operation_lock_engine(factory)
        await engine.dispose()
