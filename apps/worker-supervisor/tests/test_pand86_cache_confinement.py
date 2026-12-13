"""PAND-86: tenant dependency-cache root confinement is fail-closed.

The cache root must be pinned owner-only (``0o700``, SEC-032) before any
tenant entry is staged or seeded beneath it. If the pin cannot be applied
or verified (``EPERM``, a filesystem that ignores mode bits, a symlinked
root), construction must abort with ``DependencyCacheIntegrityError``
instead of silently continuing with a traversable staging tree.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from red2pr_worker.materializer import DependencyCacheIntegrityError, TenantDependencyCacheManager

_POSIX_ONLY = pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
_SYMLINK_SKIP = pytest.mark.skipif(
    os.name == "nt", reason="symlink creation needs privilege on Windows"
)
_PERMISSIVE_DIR_MODE = stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@_SYMLINK_SKIP
def test_cache_root_symlink_rejected_and_target_not_chmodded(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    os.chmod(target, _PERMISSIVE_DIR_MODE)
    link = tmp_path / "dep-cache"
    link.symlink_to(target, target_is_directory=True)

    with pytest.raises(DependencyCacheIntegrityError, match="symlink"):
        TenantDependencyCacheManager(link)
    # The pin must never follow the link and chmod its target.
    assert _mode(target) == 0o755


@_SYMLINK_SKIP
def test_cache_root_dangling_symlink_rejected(tmp_path: Path) -> None:
    link = tmp_path / "dep-cache"
    link.symlink_to(tmp_path / "missing-target", target_is_directory=True)

    with pytest.raises(DependencyCacheIntegrityError, match="symlink"):
        TenantDependencyCacheManager(link)


@_POSIX_ONLY
def test_cache_root_unpermissionable_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _deny(fd: int, mode: int) -> None:
        raise PermissionError("denied by test")

    monkeypatch.setattr(os, "fchmod", _deny)
    with pytest.raises(DependencyCacheIntegrityError, match="0700"):
        TenantDependencyCacheManager(tmp_path / "dep-cache")


@_POSIX_ONLY
def test_cache_root_mode_not_pinnable_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "dep-cache"
    root.mkdir()
    os.chmod(root, _PERMISSIVE_DIR_MODE)
    monkeypatch.setattr(os, "fchmod", lambda fd, mode: None)

    with pytest.raises(DependencyCacheIntegrityError, match="0700"):
        TenantDependencyCacheManager(root)


@_POSIX_ONLY
def test_cache_root_preexisting_permissive_dir_pinned_owner_only(tmp_path: Path) -> None:
    root = tmp_path / "dep-cache"
    root.mkdir()
    os.chmod(root, _PERMISSIVE_DIR_MODE)

    manager = TenantDependencyCacheManager(root)

    assert _mode(root) == 0o700
    assert manager.root_dir == root.resolve()


@_POSIX_ONLY
def test_cache_root_created_owner_only(tmp_path: Path) -> None:
    manager = TenantDependencyCacheManager(tmp_path / "dep-cache")
    assert _mode(tmp_path / "dep-cache") == 0o700
    assert manager.root_dir == (tmp_path / "dep-cache").resolve()


def test_cache_root_regular_file_rejected(tmp_path: Path) -> None:
    root = tmp_path / "dep-cache"
    root.write_text("not a directory", encoding="utf-8")

    with pytest.raises(DependencyCacheIntegrityError):
        TenantDependencyCacheManager(root)
