"""PostgreSQL Row-Level Security (RLS) transaction context & pool reset guards (SEC-032).

Enforces defense-in-depth multi-workspace isolation (ADR-030, ADR-035):
- Every workspace transaction sets transaction-local `red2pr.scope_mode = 'workspace'`
  and `red2pr.workspace_id = <validated-uuid>` via `set_config(..., is_local=true)`.
- Non-tenant background/system paths explicitly opt into narrow modes
  (`instance_only`, `instance_admin`, or `audit_verifier`).
- Connection pool `reset` / `checkout` listeners scrub leaked session GUC state
  before reuse (checkin scrub for mid-transaction returns; checkout probe with
  full `RESET red2pr.workspace_id; RESET red2pr.scope_mode;` + commit on leak),
  so even a rogue session-level `set_config(..., false)` can never leak across
  pooled checkouts (probe-based diet, ADR-061).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from typing import Any, Literal

from pydantic import TypeAdapter, ValidationError
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from py_contracts.primitives import InternalId
from red2pr_control.core.errors import BadRequestError, Red2PrError

RlsScopeMode = Literal["workspace", "instance_only", "instance_admin", "audit_verifier"]
InstanceScopeMode = Literal["instance_only", "instance_admin", "audit_verifier"]

_INTERNAL_ID_ADAPTER: TypeAdapter[str] = TypeAdapter(InternalId)


class RlsConfigurationError(Red2PrError):
    """Fatal database role or RLS boundary misconfiguration error (SEC-032)."""

    def __init__(self, *, code: str = "rls_misconfigured", detail: str) -> None:
        super().__init__(
            code=code,
            title="Database isolation misconfiguration",
            detail=detail,
            status=503,
        )


def _validate_workspace_id(workspace_id: str) -> str:
    try:
        return _INTERNAL_ID_ADAPTER.validate_python(workspace_id)
    except ValidationError as exc:
        raise BadRequestError(
            code="invalid_workspace_id",
            detail="Workspace identifier must be a canonical lowercase UUID string.",
        ) from exc


def _scrub_dbapi_rls_gucs(dbapi_connection: Any) -> None:
    """Clear any session-level RLS GUC state and leave the pooled connection clean & IDLE."""
    try:
        dbapi_connection.rollback()
    except Exception:
        return

    cursor = None
    try:
        cursor = dbapi_connection.cursor()
        cursor.execute(
            "SELECT pg_advisory_unlock_all(); RESET red2pr.workspace_id; RESET red2pr.scope_mode"
        )
        dbapi_connection.commit()
    except Exception:
        try:
            dbapi_connection.rollback()
        except Exception:
            return
    finally:
        if cursor is not None:
            with suppress(Exception):
                cursor.close()


def _transaction_is_idle(dbapi_connection: Any) -> bool:
    """True when psycopg reports no open transaction (unknown drivers: False)."""
    status = getattr(getattr(dbapi_connection, "info", None), "transaction_status", None)
    if status is None:
        return False
    return getattr(status, "name", "") == "IDLE" or status == 0


def _probe_and_scrub_dbapi_rls_gucs(dbapi_connection: Any) -> None:
    """Checkout guard: probe for leaked session GUCs, scrub only when present.

    Clean pooled connections (the common case) cost one probe round trip
    instead of a rollback + RESET + commit; a leaked session-level GUC still
    gets the full RESET + commit scrub before the connection is handed out,
    so SEC-032 isolation is unchanged (C9a roundtrip diet, ADR-061).
    """
    if getattr(dbapi_connection, "closed", False):
        return
    cursor = None
    try:
        cursor = dbapi_connection.cursor()
        cursor.execute(
            "SELECT current_setting('red2pr.scope_mode', true), "
            "current_setting('red2pr.workspace_id', true), "
            "(SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
            "AND granted AND pid = pg_backend_pid())"
        )
        row = cursor.fetchone()
    except Exception:
        with suppress(Exception):
            if cursor is not None:
                cursor.close()
        _scrub_dbapi_rls_gucs(dbapi_connection)
        return
    try:
        leaked = bool(row) and (
            any(value not in (None, "") for value in row[:2]) or int(row[2] or 0) > 0
        )
        if leaked:
            with suppress(Exception):
                cursor.close()
            cursor = None
            _scrub_dbapi_rls_gucs(dbapi_connection)
        else:
            dbapi_connection.rollback()
    except Exception:
        _scrub_dbapi_rls_gucs(dbapi_connection)
    finally:
        if cursor is not None:
            with suppress(Exception):
                cursor.close()


def install_rls_pool_guards(engine: AsyncEngine) -> None:
    """Attach pool reset & checkout guards preventing session GUC leakage (SEC-032).

    Checkin (``reset``) scrubs only connections returned mid-transaction:
    an IDLE connection carries no transaction-local GUCs (they die with the
    transaction), and any rogue session-level GUC is probed and scrubbed at
    the next checkout before the connection can serve a request. This keeps
    the SEC-032 guarantee — a session-level ``set_config`` can never leak
    across pooled checkouts — without paying RESET + COMMIT on every cycle
    (C9a roundtrip diet, ADR-061).
    """

    @event.listens_for(engine.sync_engine, "reset")
    def _on_pool_reset(dbapi_connection: Any, _connection_record: Any, _reset_state: Any) -> None:
        if not _transaction_is_idle(dbapi_connection):
            _scrub_dbapi_rls_gucs(dbapi_connection)

    @event.listens_for(engine.sync_engine, "checkout")
    def _on_pool_checkout(
        dbapi_connection: Any,
        _connection_record: Any,
        _connection_proxy: Any,
    ) -> None:
        _probe_and_scrub_dbapi_rls_gucs(dbapi_connection)


async def raw_driver_connection(session: AsyncSession) -> Any:
    """Underlying psycopg async connection for the session transaction (ADR-061).

    Hot-path statements execute through the driver directly on the SAME
    pooled connection/transaction the AsyncSession manages, skipping
    SQLAlchemy statement machinery per round trip. Pool RLS guards,
    BEGIN/COMMIT and rollback semantics stay session-owned.
    """
    conn = await session.connection()
    raw = await conn.get_raw_connection()
    driver = getattr(raw, "driver_connection", None)
    if driver is None:
        raise RuntimeError("psycopg driver connection unavailable for raw execution")
    return driver


async def raw_execute_text(
    session: AsyncSession, sql: str, params: Any = None
) -> list[tuple[Any, ...]]:
    """Execute one psycopg-style (%(name)s) statement; return fetched rows."""
    drv = await raw_driver_connection(session)
    async with drv.cursor() as cur:
        await cur.execute(sql, params)
        if cur.description is None:
            return []
        return [tuple(row) for row in await cur.fetchall()]


async def raw_executemany_text(session: AsyncSession, sql: str, params_seq: Any) -> None:
    """Execute one psycopg-style statement over many param mappings (pipelined)."""
    drv = await raw_driver_connection(session)
    async with drv.cursor() as cur:
        await cur.executemany(sql, params_seq)


@asynccontextmanager
async def workspace_rls_session(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    workspace_id: str,
) -> AsyncIterator[AsyncSession]:
    """Execute a unit-of-work strictly scoped to a single workspace via `SET LOCAL`."""
    validated_ws = _validate_workspace_id(workspace_id)
    async with session_factory() as session, session.begin():
        await raw_execute_text(
            session,
            "SELECT set_config('red2pr.scope_mode', 'workspace', true), "
            "set_config('red2pr.workspace_id', %(ws_id)s, true)",
            {"ws_id": validated_ws},
        )
        yield session


@asynccontextmanager
async def instance_rls_session(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    mode: InstanceScopeMode = "instance_only",
    isolation_level: Literal["READ COMMITTED", "REPEATABLE READ", "SERIALIZABLE"] | None = None,
) -> AsyncIterator[AsyncSession]:
    """Execute an explicitly scoped non-tenant transaction (instance or audit verifier)."""
    if mode not in {"instance_only", "instance_admin", "audit_verifier"}:
        raise RlsConfigurationError(
            code="invalid_rls_scope_mode",
            detail=f"Unsupported instance RLS scope mode: {mode!r}",
        )
    async with session_factory() as session, session.begin():
        if isolation_level is not None:
            # The isolation token is a closed Literal allowlist, not caller input.
            # Keep this as the transaction's first statement so PostgreSQL accepts it.
            await session.execute(text(f"SET TRANSACTION ISOLATION LEVEL {isolation_level}"))
        await raw_execute_text(
            session,
            "SELECT set_config('red2pr.scope_mode', %(mode)s, true), "
            "set_config('red2pr.workspace_id', '', true)",
            {"mode": mode},
        )
        yield session
