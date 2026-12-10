"""Retention legal hold flag on every expiry-swept table (NFR-07).

Revision ID: 0027_retention_legal_hold
Revises: 0026_api_rate_limit_actions
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path

import sqlalchemy as sa
from alembic import op

revision: str = "0027_retention_legal_hold"
down_revision: str | Sequence[str] | None = "0026_api_rate_limit_actions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Every table the retention worker hard-deletes or purges on expiry. A held
# row is skipped by all sweeps until an operator clears the flag.
# Exception: effect_tombstones are also hard-deleted by the worker but have
# no hold column — their purge retains a SHA-256 replay guard instead of the
# row, so a hold flag would protect nothing replay-relevant.
# Policy note: FK cascades bypass legal_hold (e.g. workspaces ->
# report_exports is CASCADE, so workspace erasure removes held exports with
# it; sessions/user FK is RESTRICT, so a held session also blocks user
# deletion rather than being swept). Workspace delete is freeze+tombstone
# today; any future erasure cascade is an explicit override, not a sweep.
_TABLES = (
    "artifact_blobs",
    "artifacts",
    "report_exports",
    "support_bundles",
    "webhook_inbox",
    "sessions",
    "oidc_auth_transactions",
)


def _checksum() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def upgrade() -> None:
    for table in _TABLES:
        op.add_column(
            table,
            sa.Column(
                "legal_hold",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            ),
        )
    op.get_bind().execute(
        sa.text(
            "INSERT INTO public.schema_migrations "
            "(revision,parent_revision,phase,checksum_sha256,"
            "compatible_min_app_version,reversible) "
            "VALUES (:revision,:parent,'expand',:checksum,'0.1.0',true)"
        ),
        {"revision": revision, "parent": down_revision, "checksum": _checksum()},
    )


def downgrade() -> None:
    # Residual race (accepted for an operator-run downgrade): a hold committed
    # between the EXISTS check below and drop_column would be lost with the
    # column. The migration transaction does not lock held-table rows.
    bind = op.get_bind()
    held = [
        table
        for table in _TABLES
        if bind.execute(
            sa.text(f"SELECT EXISTS (SELECT 1 FROM public.{table} WHERE legal_hold)"),  # noqa: S608
        ).scalar_one()
    ]
    if held:
        raise RuntimeError(
            "Refusing to downgrade 0027 while rows are under legal hold "
            f"in: {', '.join(held)}. Clear holds explicitly first."
        )
    bind.execute(
        sa.text("DELETE FROM public.schema_migrations WHERE revision = :revision"),
        {"revision": revision},
    )
    for table in _TABLES:
        op.drop_column(table, "legal_hold")
