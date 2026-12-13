"""PAND-82: outbox constraint naming verification (db/outbox.py surface).

The raw INSERT in `db/outbox.py` relies on migration-0029's
``red2pr_workspace_seq`` sequence and on the ``outbox_events`` /
``outbox_claims`` constraints created by migration 0001. This test
proves the SQLAlchemy models in ``db/base.py`` still resolve to the
exact migration constraint names (via the naming convention) and that
the sequence constant matches migration 0029 — no database needed.
"""

from __future__ import annotations

from pathlib import Path

from red2pr_control.db.base import Base, OutboxClaimModel, OutboxEventModel
from red2pr_control.db.outbox import WORKSPACE_SEQ_SEQUENCE

REPO_ROOT = Path(__file__).resolve().parents[4]
MIGRATION_0001 = REPO_ROOT / "apps/control-plane/alembic/versions/0001_foundation_spine.py"
MIGRATION_0029 = REPO_ROOT / "apps/control-plane/alembic/versions/0029_workspace_seq_sequence.py"

EXPECTED_EVENT_CONSTRAINTS = {
    "pk_outbox_events",
    "uq_outbox_events_workspace_id_id",
    "uq_outbox_events_workspace_seq",
    "fk_outbox_events_workspace_id_workspaces",
    "ck_outbox_events_outbox_status_valid",
    "ck_outbox_events_outbox_workspace_seq_consistency",
    "ck_outbox_events_schema_version_pos",
    "ck_outbox_events_aggregate_version_pos",
    "ck_outbox_events_attempts_nonneg",
}

EXPECTED_CLAIM_CONSTRAINTS = {
    "pk_outbox_claims",
    "uq_outbox_claims_workspace_id_id",
    "uq_outbox_claims_event_group",
    "fk_outbox_claims_event_id_outbox_events",
    "fk_outbox_claims_tenant_event_outbox_events",
    "ck_outbox_claims_lease_epoch_pos",
}


def _constraint_names(model: type[OutboxEventModel] | type[OutboxClaimModel]) -> set[str]:
    """Final DDL constraint names (naming convention already applied)."""
    table = Base.metadata.tables[model.__tablename__]
    return {str(c.name) for c in table.constraints if c.name is not None}


def test_outbox_event_constraint_names_match_migration_0001() -> None:
    names = _constraint_names(OutboxEventModel)
    # Exact equality (not superset): an added, removed, or renamed
    # constraint must fail here so model/migration drift cannot slip in.
    assert names == EXPECTED_EVENT_CONSTRAINTS, sorted(names ^ EXPECTED_EVENT_CONSTRAINTS)
    migration_text = MIGRATION_0001.read_text(encoding="utf-8")
    for name in EXPECTED_EVENT_CONSTRAINTS - {"pk_outbox_events"}:
        # Check constraints carry their short name in the migration and
        # gain the ck_<table>_ prefix from the naming convention.
        short = name.removeprefix("ck_outbox_events_")
        assert name in migration_text or f'name="{short}"' in migration_text, name


def test_outbox_claim_constraint_names_match_migration_0001() -> None:
    names = _constraint_names(OutboxClaimModel)
    assert names == EXPECTED_CLAIM_CONSTRAINTS, sorted(names ^ EXPECTED_CLAIM_CONSTRAINTS)
    migration_text = MIGRATION_0001.read_text(encoding="utf-8")
    for name in EXPECTED_CLAIM_CONSTRAINTS - {"pk_outbox_claims"}:
        short = name.removeprefix("ck_outbox_claims_")
        assert name in migration_text or f'name="{short}"' in migration_text, name


def test_workspace_seq_sequence_constant_matches_migration_0029() -> None:
    assert WORKSPACE_SEQ_SEQUENCE == "red2pr_workspace_seq"
    migration_text = MIGRATION_0029.read_text(encoding="utf-8")
    assert f"CREATE SEQUENCE public.{WORKSPACE_SEQ_SEQUENCE}" in migration_text
