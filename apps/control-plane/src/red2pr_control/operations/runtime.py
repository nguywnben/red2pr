"""Cross-process write fencing for system maintenance and recovery (U26)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from weakref import WeakKeyDictionary

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

SYSTEM_RECOVERY_LOCK = 1_328_921_027
# Session-level leadership lock for background loops under multi-worker
# serving (C9a, ADR-061): exactly one control-plane process cluster-wide
# holds it and runs lifespan background tasks; other workers serve HTTP only.
LOOP_LEADERSHIP_LOCK = 1_328_921_028
_LOCK_ENGINES: WeakKeyDictionary[AsyncEngine, AsyncEngine] = WeakKeyDictionary()
# Per-process maintenance-state cache (ADR-061 fence-state caching). The
# shared advisory lock is still taken on every mutating request, so an
# exclusive recovery lease still fences all in-flight writes; the cache only
# bounds how stale the `maintenance_enabled` read at admission can be
# (TTL below, plus explicit invalidation on same-process toggles).
MAINTENANCE_STATE_CACHE_TTL_SECONDS = 1.0


@dataclass(frozen=True, slots=True)
class MaintenanceState:
    enabled: bool
    reason: str | None


_MAINTENANCE_CACHE: WeakKeyDictionary[AsyncEngine, tuple[float, MaintenanceState]] = (
    WeakKeyDictionary()
)
# Per-engine singleflight for cache refresh (C9d/PAND-67): on TTL expiry only
# one coroutine checks out an app-engine connection to re-read the state;
# concurrent admissions wait on the lock and then serve the refreshed value.
# Without this, a burst holds every pooled connection and each holder blocks
# forever on its own second checkout (pool_timeout freeze + mass 503s).
_MAINTENANCE_REFRESH_LOCKS: WeakKeyDictionary[AsyncEngine, asyncio.Lock] = WeakKeyDictionary()


def _engine(session_factory: async_sessionmaker[AsyncSession]) -> AsyncEngine:
    bind = session_factory.kw.get("bind")
    if not isinstance(bind, AsyncEngine):
        raise RuntimeError("system_database_unavailable")
    return bind


def _lock_engine(session_factory: async_sessionmaker[AsyncSession]) -> AsyncEngine:
    """Use a stable database for cluster fencing so the target DB can be renamed safely."""
    app_engine = _engine(session_factory)
    if app_engine.dialect.name != "postgresql":
        raise RuntimeError("system_postgres_required")
    lock_engine = _LOCK_ENGINES.get(app_engine)
    if lock_engine is None:
        # Every mutating request holds one shared-lease connection for its
        # full duration (maintenance fence). The pool must not serialize
        # ordinary traffic: size it well above the app pool (5+10) so the
        # fence is never the throughput bottleneck (NFR-03, ADR-059).
        # No pool_pre_ping (ADR-061): a dead fence connection fails the
        # admission lock loudly (middleware fails closed with 503) and the
        # pool discards it, instead of paying a ping round trip per request.
        lock_engine = create_async_engine(
            app_engine.url.set(database="postgres"),
            pool_size=32,
            max_overflow=32,
            pool_pre_ping=False,
        )
        _LOCK_ENGINES[app_engine] = lock_engine
    return lock_engine


async def dispose_operation_lock_engine(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Release the stable-database pool when the application shuts down."""
    app_engine = _engine(session_factory)
    _MAINTENANCE_REFRESH_LOCKS.pop(app_engine, None)
    lock_engine = _LOCK_ENGINES.pop(app_engine, None)
    if lock_engine is not None:
        await lock_engine.dispose()


def invalidate_maintenance_cache(session_factory: async_sessionmaker[AsyncSession]) -> None:
    """Drop the cached maintenance state so the next admission re-reads it."""
    with suppress(Exception):
        _MAINTENANCE_CACHE.pop(_engine(session_factory), None)


async def maintenance_state_cached(
    session_factory: async_sessionmaker[AsyncSession],
) -> MaintenanceState:
    """Admission maintenance state via the short-TTL cache (ADR-061)."""
    return await _read_maintenance_cached(session_factory, _engine(session_factory))


async def _read_maintenance_cached(
    session_factory: async_sessionmaker[AsyncSession],
    app_engine: AsyncEngine,
) -> MaintenanceState:
    """Maintenance state via the short-TTL cache (shared-lease admission path).

    Refresh is singleflighted per engine (C9d/PAND-67): concurrent callers
    on TTL expiry wait for the one in-flight re-read instead of each
    checking out another app-engine connection, so admission can never
    self-deadlock a saturated pool.
    """
    cached = _MAINTENANCE_CACHE.get(app_engine)
    now_mono = time.monotonic()
    if cached is not None and now_mono - cached[0] < MAINTENANCE_STATE_CACHE_TTL_SECONDS:
        return cached[1]
    refresh_lock = _MAINTENANCE_REFRESH_LOCKS.get(app_engine)
    if refresh_lock is None:
        refresh_lock = asyncio.Lock()
        _MAINTENANCE_REFRESH_LOCKS[app_engine] = refresh_lock
    async with refresh_lock:
        # Re-check inside the lock: the previous holder may have refreshed.
        cached = _MAINTENANCE_CACHE.get(app_engine)
        now_mono = time.monotonic()
        if cached is not None and now_mono - cached[0] < MAINTENANCE_STATE_CACHE_TTL_SECONDS:
            return cached[1]
        async with app_engine.connect() as state_connection:
            state = await _read_maintenance(state_connection)
        _MAINTENANCE_CACHE[app_engine] = (now_mono, state)
        return state


async def try_acquire_loop_leadership(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncConnection | None:
    """Try to become the background-loop leader process (ADR-061).

    On success the returned dedicated connection holds the session-level
    advisory lock until :func:`release_loop_leadership` (or disconnect, e.g.
    process death — followers then take over on their next retry). On
    contention returns ``None`` with the connection already returned.
    """
    connection = await _lock_engine(session_factory).connect()
    try:
        acquired = await connection.scalar(
            text("SELECT pg_try_advisory_lock(:lock_id)"),
            {"lock_id": LOOP_LEADERSHIP_LOCK},
        )
    except Exception:
        with suppress(Exception):
            await connection.close()
        raise
    if not bool(acquired):
        await connection.close()
        return None
    await connection.commit()
    return connection


async def loop_leadership_still_held(connection: AsyncConnection) -> bool:
    """True while this session still holds the leadership advisory lock (ADR-061).

    Leaders revalidate periodically: if the leadership connection died
    silently (PostgreSQL restart, killed backend) the session lock is gone
    and a follower may legitimately take over — the ex-leader must step
    down instead of running loops as a dual leader. Raises on a dead
    connection; callers treat any exception as lock loss.
    """
    held = await connection.scalar(
        text(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted "
            "AND pid = pg_backend_pid() AND classid = 0 AND objid = :lock_id"
        ),
        {"lock_id": LOOP_LEADERSHIP_LOCK},
    )
    await connection.commit()
    return bool(held and int(held) > 0)


async def release_loop_leadership(connection: AsyncConnection | None) -> None:
    """Release a leadership connection from :func:`try_acquire_loop_leadership`."""
    if connection is None:
        return
    with suppress(Exception):
        await connection.execute(
            text("SELECT pg_advisory_unlock(:lock_id)"),
            {"lock_id": LOOP_LEADERSHIP_LOCK},
        )
        await connection.commit()
    with suppress(Exception):
        await connection.close()


async def _read_maintenance(connection: AsyncConnection) -> MaintenanceState:
    await connection.execute(
        text(
            "SELECT set_config('red2pr.scope_mode','instance_only',true), "
            "set_config('red2pr.workspace_id','',true)"
        )
    )
    row = (
        await connection.execute(
            text(
                "SELECT maintenance_enabled, maintenance_reason "
                "FROM public.instances ORDER BY id LIMIT 1"
            )
        )
    ).one_or_none()
    if row is None:
        return MaintenanceState(False, None)
    return MaintenanceState(bool(row[0]), str(row[1]) if row[1] is not None else None)


@asynccontextmanager
async def shared_operation_lease(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[MaintenanceState]:
    """Fence one API/background write against a cluster-wide restore's exclusive lock."""
    app_engine = _engine(session_factory)
    async with _lock_engine(session_factory).connect() as connection:
        try:
            await connection.execute(
                text("SELECT pg_advisory_lock_shared(:lock_id)"),
                {"lock_id": SYSTEM_RECOVERY_LOCK},
            )
            # Admission state may be served from the 1s cache (ADR-061); the
            # shared lock above is still held for the whole request, so the
            # exclusive recovery lease keeps fencing in-flight writes.
            state = await _read_maintenance_cached(session_factory, app_engine)
            yield state
        finally:
            try:
                await connection.execute(
                    text("SELECT pg_advisory_unlock_shared(:lock_id)"),
                    {"lock_id": SYSTEM_RECOVERY_LOCK},
                )
            finally:
                await connection.rollback()


@asynccontextmanager
async def exclusive_recovery_lease(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[MaintenanceState]:
    """Stop cross-process API writes and background effects until recovery completes."""
    app_engine = _engine(session_factory)
    async with _lock_engine(session_factory).connect() as connection:
        try:
            await connection.execute(
                text("SELECT pg_advisory_lock(:lock_id)"),
                {"lock_id": SYSTEM_RECOVERY_LOCK},
            )
            async with app_engine.connect() as state_connection:
                state = await _read_maintenance(state_connection)
            yield state
        finally:
            try:
                await connection.execute(
                    text("SELECT pg_advisory_unlock(:lock_id)"),
                    {"lock_id": SYSTEM_RECOVERY_LOCK},
                )
            finally:
                await connection.rollback()


async def maintenance_for_request(request: Request) -> MaintenanceState:
    iam = getattr(request.app.state, "iam_service", None)
    if iam is None:
        return MaintenanceState(False, None)
    engine = _engine(iam.session_factory)
    async with engine.connect() as connection:
        return await _read_maintenance(connection)
