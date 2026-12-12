"""Deferred audit chaining staging table (NFR-03, ADR-059).

Revision ID: 0028_audit_pending
Revises: 0027_retention_legal_hold

Webhook ingest stages redacted audit entries in ``audit_pending`` inside the
business transaction committed before the 202 ack, without taking the global
hash-chain advisory lock. The batched drainer (background loop,
checkpoint/verify pre-step) chains rows into ``audit_log`` under
``red2pr_next_audit_chain_head()`` in staging order, verifying each row's
``content_digest`` first, and deletes the staging row in the same
transaction. ``UPDATE`` is trigger-forbidden (same append-only function as
``audit_log``); ``DELETE`` exists solely for the drainer's chained
transition. Frozen migrations 0001-0027 are untouched.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Sequence
from pathlib import Path

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0028_audit_pending"
down_revision: str | Sequence[str] | None = "0027_retention_legal_hold"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_ROLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")


def _checksum() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def _resolve_app_role() -> str:
    raw_role = os.environ.get("RED2PR_APP_DB_ROLE", "red2pr_app")
    role_name = str(raw_role).strip()
    if not _ROLE_RE.fullmatch(role_name):
        raise ValueError(f"Unsafe PostgreSQL role identifier: {role_name!r}")
    return role_name


def upgrade() -> None:
    app_role = _resolve_app_role()
    # The drainer chains staged rows into audit_log under audit_verifier
    # scope (ADR-059); the 0001 insert policy only allows workspace-matched
    # or null-workspace rows, so extend it for the verifier scope only.
    op.execute("DROP POLICY IF EXISTS rls_audit_log_insert ON public.audit_log;")
    op.execute(
        """
        CREATE POLICY rls_audit_log_insert ON public.audit_log
        FOR INSERT
        WITH CHECK (
            (
                current_setting('red2pr.scope_mode', true) = 'workspace'
                AND workspace_id IS NOT NULL
                AND workspace_id = NULLIF(current_setting('red2pr.workspace_id', true), '')
            )
            OR (
                current_setting('red2pr.scope_mode', true)
                IN ('instance_only', 'instance_admin', 'audit_verifier')
                AND workspace_id IS NULL
            )
            OR current_setting('red2pr.scope_mode', true) = 'audit_verifier'
        );
        """
    )
    op.create_table(
        "audit_pending",
        sa.Column(
            "staging_id",
            sa.BigInteger(),
            autoincrement=True,
            nullable=False,
        ),
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("workspace_id", sa.String(length=36), nullable=True),
        sa.Column("repository_id", sa.String(length=36), nullable=True),
        sa.Column("actor_type", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.String(length=120), nullable=False),
        sa.Column("action", sa.String(length=120), nullable=False),
        sa.Column("target", sa.Text(), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("reason_code", sa.String(length=120), nullable=False),
        sa.Column("correlation_id", sa.String(length=120), nullable=False),
        sa.Column("client_ip", sa.String(length=64), nullable=True),
        sa.Column(
            "metadata_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("content_digest", sa.String(length=64), nullable=False),
        sa.Column(
            "version",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.PrimaryKeyConstraint("staging_id", name="pk_audit_pending"),
        sa.UniqueConstraint("id", name="uq_audit_pending_id"),
        sa.ForeignKeyConstraint(
            ["workspace_id"],
            ["workspaces.id"],
            name="fk_audit_pending_workspace_id_workspaces",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "actor_type IN ('user', 'system', 'service', 'anonymous')",
            name="ck_audit_pending_actor_type_valid",
        ),
        sa.CheckConstraint(
            "decision IN ('allow', 'deny', 'error', 'reconcile')",
            name="ck_audit_pending_decision_valid",
        ),
        sa.CheckConstraint("version = 1", name="ck_audit_pending_version_immutable"),
    )
    # No secondary staging-order index: the PK index on staging_id already
    # serves ORDER BY staging_id in the drainer.
    op.execute("ALTER TABLE public.audit_pending ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE public.audit_pending FORCE ROW LEVEL SECURITY;")
    op.execute(
        """
        CREATE POLICY rls_audit_pending_select ON public.audit_pending
        FOR SELECT
        USING (
            (
                current_setting('red2pr.scope_mode', true) = 'workspace'
                AND workspace_id IS NOT NULL
                AND workspace_id = NULLIF(current_setting('red2pr.workspace_id', true), '')
            )
            OR (
                current_setting('red2pr.scope_mode', true)
                    IN ('instance_only', 'instance_admin')
                AND workspace_id IS NULL
            )
            OR current_setting('red2pr.scope_mode', true) = 'audit_verifier'
        );
        """
    )
    op.execute(
        """
        CREATE POLICY rls_audit_pending_insert ON public.audit_pending
        FOR INSERT
        WITH CHECK (
            (
                current_setting('red2pr.scope_mode', true) = 'workspace'
                AND workspace_id IS NOT NULL
                AND workspace_id = NULLIF(current_setting('red2pr.workspace_id', true), '')
            )
            OR (
                current_setting('red2pr.scope_mode', true)
                IN ('instance_only', 'instance_admin', 'audit_verifier')
                AND workspace_id IS NULL
            )
            OR current_setting('red2pr.scope_mode', true) = 'audit_verifier'
        );
        """
    )
    # DELETE exists only for the drainer's staged->chained transition.
    op.execute(
        """
        CREATE POLICY rls_audit_pending_delete ON public.audit_pending
        FOR DELETE
        USING (
            current_setting('red2pr.scope_mode', true) = 'audit_verifier'
        );
        """
    )
    # UPDATE stays forbidden on staging rows (append-only staging).
    op.execute(
        """
        CREATE TRIGGER trg_audit_pending_forbid_update
        BEFORE UPDATE ON public.audit_pending
        FOR EACH ROW EXECUTE FUNCTION public.red2pr_forbid_mutation_trigger();
        """
    )
    op.execute(f'REVOKE ALL ON TABLE public.audit_pending FROM "{app_role}";')
    op.execute(f'GRANT SELECT, INSERT, DELETE ON TABLE public.audit_pending TO "{app_role}";')
    op.execute(
        f'GRANT USAGE, SELECT ON SEQUENCE public.audit_pending_staging_id_seq TO "{app_role}";'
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
    bind = op.get_bind()
    pending = bind.execute(sa.text("SELECT count(*) FROM public.audit_pending")).scalar_one()
    if pending:
        raise RuntimeError(
            "Refusing to downgrade 0028 while audit_pending rows remain "
            "unchained. Drain them into audit_log first."
        )
    bind.execute(
        sa.text("DELETE FROM public.schema_migrations WHERE revision = :revision"),
        {"revision": revision},
    )
    op.drop_table("audit_pending")
    op.execute("DROP POLICY IF EXISTS rls_audit_log_insert ON public.audit_log;")
    op.execute(
        """
        CREATE POLICY rls_audit_log_insert ON public.audit_log
        FOR INSERT
        WITH CHECK (
            (
                current_setting('red2pr.scope_mode', true) = 'workspace'
                AND workspace_id IS NOT NULL
                AND workspace_id = NULLIF(current_setting('red2pr.workspace_id', true), '')
            )
            OR (
                current_setting('red2pr.scope_mode', true)
                IN ('instance_only', 'instance_admin', 'audit_verifier')
                AND workspace_id IS NULL
            )
        );
        """
    )
