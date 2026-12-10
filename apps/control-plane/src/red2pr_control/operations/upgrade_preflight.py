"""Conservative schema/worker compatibility preflight for U26.

Supported revisions and adjacency are derived dynamically from the Alembic
versions directory (PAND-30/S2B): every on-disk migration is supported and
only same-revision or direct chain-neighbor transitions are compatible.
A missing or unreadable versions directory fails closed. The derived graph
is cached for the process lifetime (immutable view): a migration file added
without a restart stays invisible until restart, which fails closed.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from py_contracts.operations import UpgradePreflightRequest, UpgradePreflightResponse
from red2pr_control.db.base import (
    InstanceModel,
    OperationReceiptModel,
    WorkerModel,
)
from red2pr_control.db.rls import instance_rls_session

_DEFAULT_VERSIONS_DIR = Path(__file__).resolve().parents[3] / "alembic" / "versions"


def _literal_assignment(tree: ast.Module, name: str) -> object:
    """Last top-level literal assignment wins, matching Alembic's exec."""
    value: object = None
    for node in tree.body:
        if not isinstance(node, ast.AnnAssign | ast.Assign):
            continue
        if node.value is None:
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if any(isinstance(t, ast.Name) and t.id == name for t in targets):
            try:
                value = ast.literal_eval(node.value)
            except (SyntaxError, ValueError):
                value = None
    return value


@lru_cache(maxsize=16)
def _revision_parents(versions_dir: str) -> Mapping[str, str | None]:
    """Immutable map of Alembic revision to down_revision for a directory.

    Duplicate revision definitions across files raise loudly instead of
    silently picking one (Alembic would fail on the ambiguous head too).
    """
    directory = Path(versions_dir)
    if not directory.is_dir():
        return MappingProxyType({})
    parents: dict[str, str | None] = {}
    sources: dict[str, Path] = {}
    for path in sorted(directory.glob("*.py")):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError):
            continue
        revision = _literal_assignment(tree, "revision")
        if not isinstance(revision, str) or not revision:
            continue
        if revision in parents:
            raise RuntimeError(
                f"Duplicate Alembic revision {revision!r} defined in "
                f"{sources[revision]} and {path}; refusing to guess."
            )
        down = _literal_assignment(tree, "down_revision")
        if isinstance(down, tuple):
            down = down[0] if down and isinstance(down[0], str) else None
        parents[revision] = down if isinstance(down, str) else None
        sources[revision] = path
    return MappingProxyType(parents)


def supported_schema_revisions(versions_dir: Path | None = None) -> frozenset[str]:
    """All revisions present in the Alembic versions directory."""
    directory = versions_dir if versions_dir is not None else _DEFAULT_VERSIONS_DIR
    return frozenset(_revision_parents(str(directory)))


def schema_revision_compatible(
    current_revision: str,
    target_revision: str,
    versions_dir: Path | None = None,
) -> bool:
    """Permit the current schema or its direct chain neighbor only.

    Derived from the Alembic directory so new revisions (e.g. 0023, 0027)
    are supported without code changes; unknown revisions fail closed.
    """
    directory = versions_dir if versions_dir is not None else _DEFAULT_VERSIONS_DIR
    parents = _revision_parents(str(directory))
    if current_revision == target_revision:
        return current_revision in parents
    if current_revision not in parents or target_revision not in parents:
        return False
    return (
        parents.get(target_revision) == current_revision
        or parents.get(current_revision) == target_revision
    )


def worker_protocol_compatible(protocol_versions: object, target_protocols: frozenset[str]) -> bool:
    """Missing or malformed protocol inventory blocks upgrades closed."""
    if not isinstance(protocol_versions, list) or not protocol_versions:
        return False
    declared = {item for item in protocol_versions if isinstance(item, str) and item}
    return bool(declared.intersection(target_protocols))


async def run_upgrade_preflight(
    session_factory: async_sessionmaker[AsyncSession],
    request: UpgradePreflightRequest,
    *,
    current_version: str,
) -> UpgradePreflightResponse:
    async with instance_rls_session(session_factory, mode="instance_admin") as db:
        instance = await db.scalar(select(InstanceModel).with_for_update())
        if instance is None:
            return UpgradePreflightResponse(
                compatible=False,
                current_version=current_version,
                target_version=request.target_version,
                current_schema_revision="uninitialized",
                target_schema_revision=request.target_schema_revision,
                pending_effects=0,
                required_actions=("initialize_instance_state",),
            )
        current_revision = str(
            (
                await db.execute(text("SELECT version_num FROM public.alembic_version LIMIT 1"))
            ).scalar_one_or_none()
            or "uninitialized"
        )
        incompatible: list[str] = []
        for worker in await db.scalars(
            select(WorkerModel).where(WorkerModel.status.in_(["online", "draining"]))
        ):
            if not worker_protocol_compatible(
                worker.protocol_versions_json,
                frozenset(request.target_worker_protocols),
            ):
                incompatible.append(worker.id)
        pending = int(
            await db.scalar(
                select(func.count())
                .select_from(OperationReceiptModel)
                .where(
                    OperationReceiptModel.scope == "instance",
                    OperationReceiptModel.state.in_(["accepted", "running", "unknown"]),
                )
            )
            or 0
        )
        compatible_schema = schema_revision_compatible(
            current_revision, request.target_schema_revision
        )
        compatible = compatible_schema and not incompatible and pending == 0
        actions = []
        if incompatible:
            actions.append("drain_or_upgrade_workers")
        if pending:
            actions.append("reconcile_pending_operations")
        if not compatible_schema:
            actions.append("install_compatible_schema_migration")
        return UpgradePreflightResponse(
            compatible=compatible,
            current_version=current_version,
            target_version=request.target_version,
            current_schema_revision=current_revision,
            target_schema_revision=request.target_schema_revision,
            incompatible_workers=tuple(sorted(incompatible)),
            pending_effects=pending,
            required_actions=tuple(actions),
        )
