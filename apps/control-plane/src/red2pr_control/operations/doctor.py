"""Read-only, bounded instance diagnostics for U26.

Expands the original database/migration probes with row-level-security role
posture, Redis queue transport, artifact store + disk watermarks, worker
fleet, audit checkpoint keyring, and egress configuration (PAND-35 S3C).
Summaries never include DSNs, paths, or secret values; external network
probes stay opt-in per docs/16, so the egress check reports configuration
state only.
"""

from __future__ import annotations

import asyncio
import shutil
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from py_contracts.operations import DoctorResponse, SystemCheck
from red2pr_control.db.base import InstanceModel, WorkerModel
from red2pr_control.db.rls import instance_rls_session

_STALE_HEARTBEAT_AFTER = timedelta(seconds=90)
_KNOWN_BACKENDS = {"local_encrypted", "s3_encrypted"}


def _free_percent(path: Path) -> float:
    usage = shutil.disk_usage(path)
    if usage.total <= 0:
        return 100.0
    return round(usage.free * 100.0 / usage.total, 1)


def _disk_state(free_percent: float) -> Literal["ok", "warning", "failed"]:
    if free_percent < 5:
        return "failed"
    if free_percent < 10:
        return "warning"
    return "ok"


async def _redis_check(queue_transport: Any) -> SystemCheck:
    if queue_transport is None:
        return SystemCheck(
            check_id="redis",
            state="warning",
            summary=(
                "Redis queue transport is not configured; PostgreSQL polling fallback is active."
            ),
        )
    probe = getattr(queue_transport, "probe_health", None)
    if not callable(probe):
        return SystemCheck(
            check_id="redis",
            state="warning",
            summary="Queue transport exposes no health probe; Redis reachability is unverified.",
        )
    try:
        status, _detail = await asyncio.wait_for(asyncio.to_thread(probe), timeout=5)
    except Exception:
        return SystemCheck(
            check_id="redis", state="failed", summary="Redis queue transport health probe failed."
        )
    if status == "unconfigured":
        # NullQueueTransport on the supported PostgreSQL-fallback path: the
        # deployment is supported without Redis, so this is degraded-by-design
        # (warning), not a failed doctor.
        return SystemCheck(
            check_id="redis",
            state="warning",
            summary=(
                "Redis queue transport is not configured; PostgreSQL polling fallback is active."
            ),
        )
    if status == "healthy":
        return SystemCheck(
            check_id="redis", state="ok", summary="Redis queue transport is reachable."
        )
    return SystemCheck(
        check_id="redis", state="failed", summary="Redis queue transport health probe failed."
    )


async def _artifact_store_check(artifact_store: Any) -> SystemCheck:
    if artifact_store is None:
        return SystemCheck(
            check_id="artifact_store",
            state="warning",
            summary="Artifact store is not configured.",
        )
    backend = getattr(artifact_store, "backend_kind", None)
    backend_label = backend if isinstance(backend, str) and backend in _KNOWN_BACKENDS else "custom"
    root = getattr(artifact_store, "root_dir", None)
    if not isinstance(root, Path):
        return SystemCheck(
            check_id="artifact_store",
            state="ok",
            summary=f"Artifact store ({backend_label}) is configured.",
        )
    try:
        if not root.is_dir():
            return SystemCheck(
                check_id="artifact_store",
                state="failed",
                summary="Artifact store root directory is missing.",
            )
        free_percent = await asyncio.to_thread(_free_percent, root)
    except OSError:
        return SystemCheck(
            check_id="artifact_store",
            state="failed",
            summary="Artifact store disk check failed.",
        )
    return SystemCheck(
        check_id="artifact_store",
        state=_disk_state(free_percent),
        summary=f"Artifact store ({backend_label}) has {free_percent}% free disk.",
    )


async def _disk_check(data_dir: Path | None, artifact_store: Any) -> SystemCheck:
    target = data_dir
    if target is None:
        root = getattr(artifact_store, "root_dir", None)
        target = root if isinstance(root, Path) else Path.cwd()
    try:
        free_percent = await asyncio.to_thread(_free_percent, target)
    except OSError:
        return SystemCheck(check_id="disk", state="failed", summary="Data disk check failed.")
    return SystemCheck(
        check_id="disk",
        state=_disk_state(free_percent),
        summary=f"Data disk has {free_percent}% free space.",
    )


async def _audit_checkpoint_check(checkpoint_store: Any, checkpoint_keyring: Any) -> SystemCheck:
    if checkpoint_store is None or checkpoint_keyring is None:
        return SystemCheck(
            check_id="audit_checkpoints",
            state="warning",
            summary="Audit checkpoint store or keyring is not configured.",
        )
    record_count = getattr(checkpoint_keyring, "record_count", None)
    if isinstance(record_count, int):
        key_count = record_count
    else:
        records = getattr(checkpoint_keyring, "_records", None)
        key_count = len(records) if isinstance(records, Mapping) else 0
    if key_count == 0:
        return SystemCheck(
            check_id="audit_checkpoints",
            state="warning",
            summary="Audit checkpoint keyring has no enrolled keys.",
        )
    root = getattr(checkpoint_store, "root_dir", None)
    file_count = 0
    try:
        if isinstance(root, Path):
            file_count = len(await asyncio.to_thread(lambda: list(root.glob("ckpt_*.json"))))
    except OSError:
        return SystemCheck(
            check_id="audit_checkpoints",
            state="failed",
            summary="Audit checkpoint store check failed.",
        )
    return SystemCheck(
        check_id="audit_checkpoints",
        state="ok",
        summary=(
            f"Audit checkpoint keyring has {key_count} enrolled key(s); "
            f"{file_count} checkpoint file(s) recorded."
        ),
    )


def _egress_check(egress_policy: Any) -> SystemCheck:
    if egress_policy is None:
        return SystemCheck(
            check_id="egress",
            state="warning",
            summary="Egress policy engine is not configured.",
        )
    return SystemCheck(
        check_id="egress",
        state="ok",
        summary="Egress policy engine is configured (DNS-pinned allowlist).",
    )


def _overall_state(checks: list[SystemCheck]) -> Literal["healthy", "degraded", "failed"]:
    if any(c.state == "failed" for c in checks):
        return "failed"
    if any(c.state in {"warning", "blocked"} for c in checks):
        return "degraded"
    return "healthy"


async def _probe_checks(
    *,
    queue_transport: Any,
    artifact_store: Any,
    checkpoint_store: Any,
    checkpoint_keyring: Any,
    egress_policy: Any,
    data_dir: Path | None,
) -> list[SystemCheck]:
    return [
        await _redis_check(queue_transport),
        await _artifact_store_check(artifact_store),
        await _disk_check(data_dir, artifact_store),
        await _audit_checkpoint_check(checkpoint_store, checkpoint_keyring),
        _egress_check(egress_policy),
    ]


async def build_doctor_response(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    queue_transport: Any = None,
    artifact_store: Any = None,
    checkpoint_store: Any = None,
    checkpoint_keyring: Any = None,
    egress_policy: Any = None,
    data_dir: Path | None = None,
) -> DoctorResponse:
    """Run fixed, non-mutating diagnostics; never include DSNs, paths or secret values."""
    checks: list[SystemCheck] = []
    async with instance_rls_session(session_factory, mode="instance_only") as db:
        try:
            db_version = str((await db.execute(text("SHOW server_version_num"))).scalar_one())
            checks.append(
                SystemCheck(
                    check_id="database",
                    state="ok",
                    summary=f"PostgreSQL {db_version} is reachable.",
                )
            )
        except Exception:
            checks.append(
                SystemCheck(
                    check_id="database", state="failed", summary="Database health check failed."
                )
            )
            # DB-down is exactly when operators need the non-DB probes.
            checks.extend(
                await _probe_checks(
                    queue_transport=queue_transport,
                    artifact_store=artifact_store,
                    checkpoint_store=checkpoint_store,
                    checkpoint_keyring=checkpoint_keyring,
                    egress_policy=egress_policy,
                    data_dir=data_dir,
                )
            )
            return DoctorResponse(
                generated_at=datetime.now(UTC),
                overall_state=_overall_state(checks),
                checks=tuple(checks),
            )
        try:
            async with db.begin_nested():
                role_row = (
                    await db.execute(
                        text(
                            "SELECT rolsuper, rolbypassrls FROM pg_catalog.pg_roles "
                            "WHERE rolname = current_user"
                        )
                    )
                ).one_or_none()
            bypasses_rls = bool(role_row[0] or role_row[1]) if role_row is not None else True
        except Exception:
            checks.append(
                SystemCheck(
                    check_id="database_rls",
                    state="failed",
                    summary="Database role RLS posture check failed.",
                )
            )
        else:
            checks.append(
                SystemCheck(
                    check_id="database_rls",
                    state="warning" if bypasses_rls else "ok",
                    summary=(
                        "Database role bypasses row-level security; "
                        "use a non-superuser NOBYPASSRLS role."
                        if bypasses_rls
                        else "Database role does not bypass row-level security."
                    ),
                )
            )
        instance = await db.scalar(select(InstanceModel).limit(1))
        if instance is None:
            checks.append(
                SystemCheck(
                    check_id="instance_state",
                    state="failed",
                    summary="Instance state is not initialized.",
                )
            )
        elif instance.maintenance_enabled:
            checks.append(
                SystemCheck(
                    check_id="maintenance", state="warning", summary="Maintenance mode is enabled."
                )
            )
        else:
            checks.append(
                SystemCheck(
                    check_id="maintenance", state="ok", summary="Maintenance mode is disabled."
                )
            )
        migrations = list(
            (
                await db.execute(
                    text("SELECT revision FROM public.schema_migrations ORDER BY revision")
                )
            ).scalars()
        )
        checks.append(
            SystemCheck(
                check_id="schema_migrations",
                state="ok" if migrations else "failed",
                summary=f"{len(migrations)} migration records are available.",
            )
        )
        try:
            async with db.begin_nested():
                counts = {
                    str(status): int(count)
                    for status, count in (
                        await db.execute(
                            select(WorkerModel.status, func.count()).group_by(WorkerModel.status)
                        )
                    ).all()
                }
                stale_cutoff = datetime.now(UTC) - _STALE_HEARTBEAT_AFTER
                stale_online = int(
                    await db.scalar(
                        select(func.count()).where(
                            WorkerModel.status == "online",
                            WorkerModel.heartbeat_at < stale_cutoff,
                        )
                    )
                    or 0
                )
            fleet_summary = (
                f"{counts.get('online', 0)} online, {counts.get('offline', 0)} offline, "
                f"{counts.get('draining', 0)} draining, {counts.get('quarantined', 0)} quarantined."
            )
            if stale_online:
                fleet_summary += f" {stale_online} online worker(s) have stale heartbeats."
            checks.append(
                SystemCheck(
                    check_id="worker_fleet",
                    state="ok" if counts.get("online", 0) and not stale_online else "warning",
                    summary=fleet_summary,
                )
            )
        except Exception:
            checks.append(
                SystemCheck(
                    check_id="worker_fleet",
                    state="failed",
                    summary="Worker fleet check failed.",
                )
            )
    checks.extend(
        await _probe_checks(
            queue_transport=queue_transport,
            artifact_store=artifact_store,
            checkpoint_store=checkpoint_store,
            checkpoint_keyring=checkpoint_keyring,
            egress_policy=egress_policy,
            data_dir=data_dir,
        )
    )
    return DoctorResponse(
        generated_at=datetime.now(UTC), overall_state=_overall_state(checks), checks=tuple(checks)
    )
