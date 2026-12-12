"""PAND-65 (C9b) path-injection regression tests for backup bundle paths.

``_backup_archive_path`` must reject every non-canonical backup id
(traversal, separators, absolute paths, uppercase UUIDs) and symlink
bundles with the existing ``backup_bundle_missing`` error, and accept only
a real bundle file directly inside the configured backup root.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from red2pr_control.operations.backup_restore import _backup_archive_path


def test_accepts_existing_canonical_bundle_inside_root(tmp_path: Path) -> None:
    backup_id = str(uuid.uuid4())
    bundle = tmp_path / f"{backup_id}.tar.gz"
    bundle.write_bytes(b"bundle")
    resolved = _backup_archive_path(tmp_path, backup_id)
    assert resolved == bundle.resolve()
    assert resolved.is_relative_to(tmp_path.resolve())


@pytest.mark.parametrize(
    "backup_id",
    [
        "../escape",
        "../../etc/passwd",
        "nested/path",
        "/absolute/path",
        "not-a-uuid",
        "",
        "A8098C1A-F86E-11DA-BD1A-00112444BE1E",  # uppercase, non-canonical
        "{a8098c1a-f86e-11da-bd1a-00112444be1e}",  # braced, non-canonical
    ],
)
def test_rejects_noncanonical_backup_ids(tmp_path: Path, backup_id: str) -> None:
    with pytest.raises(RuntimeError, match="backup_bundle_missing"):
        _backup_archive_path(tmp_path, backup_id)


def test_rejects_missing_bundle_and_symlink_bundle(tmp_path: Path) -> None:
    missing_id = str(uuid.uuid4())
    with pytest.raises(RuntimeError, match="backup_bundle_missing"):
        _backup_archive_path(tmp_path, missing_id)

    target = tmp_path / "target.tar.gz"
    target.write_bytes(b"bundle")
    link_id = str(uuid.uuid4())
    (tmp_path / f"{link_id}.tar.gz").symlink_to(target)
    with pytest.raises(RuntimeError, match="backup_bundle_missing"):
        _backup_archive_path(tmp_path, link_id)
