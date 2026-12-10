"""Widen auth_rate_limits actions for NFR-05 general API rate limiting.

Revision ID: 0026_api_rate_limit_actions
Revises: 0025_fleet_attestation_and_mcp
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path

import sqlalchemy as sa
from alembic import op

revision: str = "0026_api_rate_limit_actions"
down_revision: str | Sequence[str] | None = "0025_fleet_attestation_and_mcp"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CONSTRAINT = op.f("ck_auth_rate_limits_ck_auth_rate_limits_auth_rate_action_valid")
_ACTIONS_0025 = (
    "action IN ('login','step_up','recovery','bootstrap_claim','mfa_verify',"
    "'invite_create','invite_accept','mcp_read','mcp_intent')"
)
_ACTIONS_0026 = (
    "action IN ('login','step_up','recovery','bootstrap_claim','mfa_verify',"
    "'invite_create','invite_accept','mcp_read','mcp_intent',"
    "'api_read','api_mutate','oidc_probe')"
)


def _checksum() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _replace_auth_rate_action_check(*, marker: str) -> None:
    rows = (
        op.get_bind()
        .execute(
            sa.text(
                "SELECT c.conname FROM pg_constraint AS c "
                "JOIN pg_attribute AS a ON a.attrelid = c.conrelid "
                "AND a.attnum = ANY(c.conkey) "
                "WHERE c.conrelid = 'public.auth_rate_limits'::regclass "
                "AND c.contype = 'c' AND a.attname = 'action' "
                "AND pg_get_constraintdef(c.oid) LIKE :marker"
            ),
            {"marker": marker},
        )
        .scalars()
        .all()
    )
    if len(rows) != 1:
        raise RuntimeError("Expected exactly one auth_rate_limits action constraint to replace.")
    op.drop_constraint(op.f(str(rows[0])), "auth_rate_limits", type_="check")


def upgrade() -> None:
    _replace_auth_rate_action_check(marker="%mcp_intent%")
    op.create_check_constraint(_CONSTRAINT, "auth_rate_limits", _ACTIONS_0026)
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
    op.get_bind().execute(
        sa.text("DELETE FROM public.schema_migrations WHERE revision = :revision"),
        {"revision": revision},
    )
    op.execute(
        sa.text(
            "DELETE FROM public.auth_rate_limits "
            "WHERE action IN ('api_read', 'api_mutate', 'oidc_probe')"
        )
    )
    _replace_auth_rate_action_check(marker="%oidc_probe%")
    op.create_check_constraint(_CONSTRAINT, "auth_rate_limits", _ACTIONS_0025)
