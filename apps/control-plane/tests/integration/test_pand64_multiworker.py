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


def test_0029_downgrade_resyncs_last_event_seq_with_data() -> None:
    """Downgrading past 0029 resyncs workspaces.last_event_seq from MAX(workspace_seq).

    Regression for the ADR-061 review Medium: sequence-allocated values above
    the frozen counter must be folded back before the sequence drops, or a
    pre-0029 writer collides with uq_outbox_events_workspace_seq forever.
    """
    import psycopg

    from red2pr_control.db.engine import run_alembic_downgrade, run_alembic_upgrade

    stack = harness.PgStack.start()
    try:
        with psycopg.connect(stack.admin_dsn) as conn:
            conn.execute(
                "INSERT INTO workspaces (id, name, slug, last_event_seq) "
                "VALUES ('11111111-1111-7111-8111-111111111111', 'WS', 'ws-0029', 3)"
            )
            conn.execute(
                "INSERT INTO outbox_events (id, workspace_id, workspace_seq, event_type, "
                "schema_version, aggregate_id, aggregate_version, correlation_id, payload, "
                "next_attempt_at, occurred_at) VALUES "
                "('22222222-2222-7222-8222-222222222222', "
                "'11111111-1111-7111-8111-111111111111', 41, 'provider.run.failed', 1, "
                "'agg', 1, 'corr', '{}'::jsonb, now(), now())"
            )
            conn.commit()
        run_alembic_downgrade(stack.admin_url, "0028_audit_pending")
        with psycopg.connect(stack.admin_dsn) as conn:
            resynced = conn.execute(
                "SELECT last_event_seq FROM workspaces "
                "WHERE id = '11111111-1111-7111-8111-111111111111'"
            ).fetchone()
            seq_gone = conn.execute(
                "SELECT count(*) FROM pg_sequences WHERE sequencename = 'red2pr_workspace_seq'"
            ).fetchone()
        assert resynced is not None and resynced[0] == 41
        assert seq_gone is not None and seq_gone[0] == 0
        run_alembic_upgrade(stack.admin_url, "head")
    finally:
        stack.stop()


async def test_loop_leadership_still_held_lifecycle(pg_stack: Any) -> None:
    """Held→released→lost lifecycle of the step-down revalidation helper."""
    from red2pr_control.db.engine import create_app_engine, create_session_factory
    from red2pr_control.operations.runtime import (
        dispose_operation_lock_engine,
        loop_leadership_still_held,
        release_loop_leadership,
        try_acquire_loop_leadership,
    )

    engine = create_app_engine(pg_stack.app_url)
    factory = create_session_factory(engine)
    try:
        conn = await try_acquire_loop_leadership(factory)
        assert conn is not None
        assert await loop_leadership_still_held(conn) is True
        await release_loop_leadership(conn)
        conn2 = await try_acquire_loop_leadership(factory)
        assert conn2 is not None
        assert await loop_leadership_still_held(conn2) is True
        await release_loop_leadership(conn2)
        from sqlalchemy.exc import SQLAlchemyError

        with pytest.raises(SQLAlchemyError):
            await loop_leadership_still_held(conn2)
    finally:
        await dispose_operation_lock_engine(factory)
        await engine.dispose()
