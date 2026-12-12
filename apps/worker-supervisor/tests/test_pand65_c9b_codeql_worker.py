"""PAND-65 (C9b) CodeQL triage regressions for worker file modes.

Guest-uid (65534) bind-mount access inside the owner-only scratch base is
the ADR-032 dismissal contract: the scratch base and dependency-cache root
stay ``0o700`` so other host uids cannot traverse to the guest-writable
job/cache trees. Teardown sweep chmods are owner-only (fixed).
"""

from __future__ import annotations

import stat
from pathlib import Path

from red2pr_worker.cleanup import EphemeralWorkspaceCleaner, _remove_tree_no_follow
from red2pr_worker.materializer import TenantDependencyCacheManager


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_scratch_base_owner_only_job_dirs_guest_writable(tmp_path: Path) -> None:
    cleaner = EphemeralWorkspaceCleaner(tmp_path / "scratch")
    assert _mode(tmp_path / "scratch") == 0o700
    dirs = cleaner.prepare_job_directories("job-p65-modes")
    assert _mode(dirs.root_dir) == 0o777
    assert _mode(dirs.worktree_dir) == 0o777
    assert _mode(dirs.tmp_dir) == 0o777
    assert _mode(dirs.output_dir) == 0o777


def test_sweep_removes_supervisor_owned_readonly_tree_without_repair(
    tmp_path: Path,
) -> None:
    root = tmp_path / "job-sweep"
    locked = root / "worktree" / "locked"
    locked.mkdir(parents=True)
    (locked / "planted.txt").write_text("hostile", encoding="utf-8")
    locked.chmod(0o500)
    _removed, errors = _remove_tree_no_follow(root)
    assert errors == []
    assert not root.exists()


def test_cache_root_owner_only_entry_sealed_readonly(tmp_path: Path) -> None:
    manager = TenantDependencyCacheManager(tmp_path / "cache")
    assert _mode(tmp_path / "cache") == 0o700
    entry = manager.populate_cache_entry(
        workspace_id="ws-p65",
        profile_id="python_pytest",
        dependency_lock_digest="a" * 64,
        files={"pkg/__init__.py": b"x = 1\n"},
    )
    assert _mode(entry) == 0o555
    assert _mode(entry / "pkg" / "__init__.py") == 0o444
    assert _mode(entry / "pkg") == 0o555
