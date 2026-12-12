"""PAND-30 (S2B): upgrade preflight derives revisions dynamically from Alembic.

The derived graph must include every on-disk revision (including the
previously missing ``0023_extensions_and_oidc`` and the new
``0030_record_run_trigger_function``) and permit only same-revision or direct
chain-neighbor transitions.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from red2pr_control.operations.upgrade_preflight import (
    _revision_parents,
    schema_revision_compatible,
    supported_schema_revisions,
)

HEAD = "0030_record_run_trigger_function"
PREVIOUS = "0029_workspace_seq_sequence"


def _write_versions(tmp_path: Path, chain: list[tuple[str, str | None]]) -> Path:
    versions = tmp_path / "versions"
    versions.mkdir(parents=True)
    for revision, down in chain:
        down_literal = repr(down)
        (versions / f"{revision}.py").write_text(
            f'revision: str = "{revision}"\ndown_revision: str | None = {down_literal}\n',
            encoding="utf-8",
        )
    return versions


def test_preflight_graph_is_derived_from_alembic_directory() -> None:
    """
    @covers T-NFR-10
    """
    supported = supported_schema_revisions()
    # Regression: 0023 was missing from the hardcoded supported set.
    assert "0023_extensions_and_oidc" in supported
    assert HEAD in supported
    assert PREVIOUS in supported
    assert schema_revision_compatible(PREVIOUS, HEAD)
    assert schema_revision_compatible(HEAD, PREVIOUS)
    assert schema_revision_compatible(HEAD, HEAD)
    assert schema_revision_compatible("0022_backups_migrations_ops", "0023_extensions_and_oidc")
    assert schema_revision_compatible("0023_extensions_and_oidc", "0024_relay_and_model_fallback")
    # Non-adjacent and unknown revisions stay incompatible (fail closed).
    assert not schema_revision_compatible("0025_fleet_attestation_and_mcp", HEAD)
    assert not schema_revision_compatible("0099_future_head", HEAD)
    assert not schema_revision_compatible(HEAD, "0099_future_head")
    assert not schema_revision_compatible("uninitialized", HEAD)


def test_preflight_graph_follows_supplied_directory(tmp_path: Path) -> None:
    versions = _write_versions(
        tmp_path,
        [
            ("0001_base", None),
            ("0002_next", "0001_base"),
            ("0003_skip_gap", "0002_next"),
            ("0004_top", "0003_skip_gap"),
        ],
    )
    assert supported_schema_revisions(versions) == {
        "0001_base",
        "0002_next",
        "0003_skip_gap",
        "0004_top",
    }
    assert schema_revision_compatible("0002_next", "0003_skip_gap", versions)
    assert schema_revision_compatible("0003_skip_gap", "0002_next", versions)
    assert schema_revision_compatible("0004_top", "0004_top", versions)
    assert not schema_revision_compatible("0001_base", "0003_skip_gap", versions)
    assert not schema_revision_compatible("0004_top", "0002_next", versions)
    assert not schema_revision_compatible("0004_top", "0005_missing", versions)


def test_preflight_missing_directory_fails_closed(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist"
    assert supported_schema_revisions(missing) == frozenset()
    assert not schema_revision_compatible("0001_base", "0001_base", missing)


def test_preflight_graph_is_immutable(tmp_path: Path) -> None:
    versions = _write_versions(tmp_path, [("0001_base", None), ("0002_next", "0001_base")])
    parents = _revision_parents(str(versions))
    with pytest.raises(TypeError):
        parents["0002_next"] = "0001_base"  # type: ignore[index]
    assert schema_revision_compatible("0001_base", "0002_next", versions)


def test_preflight_duplicate_revision_fails_loudly(tmp_path: Path) -> None:
    versions = _write_versions(
        tmp_path,
        [("0001_base", None)],
    )
    (versions / "0001_duplicate.py").write_text(
        'revision: str = "0001_base"\ndown_revision: str | None = None\n',
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="Duplicate Alembic revision"):
        supported_schema_revisions(versions)
