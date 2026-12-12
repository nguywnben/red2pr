"""Sequence-based workspace_seq allocation (NFR-03, ADR-061).

Revision ID: 0029_workspace_seq_sequence
Revises: 0028_audit_pending

Replaces the contended ``workspaces.last_event_seq`` row bump inside
``enqueue_outbox_event`` (held to transaction commit, serializing every
concurrent outbox insert for one workspace) with ``nextval`` on the shared
``red2pr_workspace_seq`` sequence. Sequence allocation never waits for the
allocating transaction and never touches the ``workspaces`` row. Values are
unique and monotonic per workspace but may contain gaps (PostgreSQL
sequences are not transactional); SSE cursors only require order and
uniqueness. The sequence is seeded above every existing ``workspace_seq``
and ``last_event_seq`` so the upgrade is collision-free on live data.
``workspaces.last_event_seq`` stays in place for compatibility but is no
longer maintained; ``downgrade()`` resyncs it from MAX(workspace_seq) per
workspace before dropping the sequence so a pre-0029 writer is safe to run
after rollback. Frozen migrations 0001-0028 are untouched.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Sequence
from pathlib import Path

import sqlalchemy as sa
from alembic import op

revision: str = "0029_workspace_seq_sequence"
down_revision: str | Sequence[str] | None = "0028_audit_pending"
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
    op.execute(
        "CREATE SEQUENCE public.red2pr_workspace_seq INCREMENT BY 1 MINVALUE 1 NO CYCLE CACHE 1;"
    )
    op.execute(
        "SELECT setval('public.red2pr_workspace_seq', "
        "GREATEST("
        "COALESCE((SELECT MAX(workspace_seq) FROM public.outbox_events), 0), "
        "COALESCE((SELECT MAX(last_event_seq) FROM public.workspaces), 0)"
        ") + 1, false);"
    )
    op.execute(f'GRANT USAGE, SELECT ON SEQUENCE public.red2pr_workspace_seq TO "{app_role}";')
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
    # Resync the frozen counter before dropping the sequence (ADR-061 review):
    # sequence-allocated workspace_seq values above last_event_seq are
    # invisible to a pre-0029 writer, which would otherwise resume at a stale
    # counter and collide with uq_outbox_events_workspace_seq on every
    # affected workspace. After this resync the pre-0029 enqueue path is
    # safe to run on the downgraded schema.
    bind.execute(
        sa.text(
            "UPDATE public.workspaces w "
            "SET last_event_seq = GREATEST(w.last_event_seq, COALESCE("
            "(SELECT MAX(o.workspace_seq) FROM public.outbox_events o "
            "WHERE o.workspace_id = w.id), 0))"
        )
    )
    bind.execute(
        sa.text("DELETE FROM public.schema_migrations WHERE revision = :revision"),
        {"revision": revision},
    )
    op.execute("DROP SEQUENCE IF EXISTS public.red2pr_workspace_seq;")
