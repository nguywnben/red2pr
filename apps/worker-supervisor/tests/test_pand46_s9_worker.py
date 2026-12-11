"""PAND-46 (S9-Fix1) worker regressions.

Seccomp default-DENY tightening (clone3 ENOSYS, no io_uring/modify_ldt,
fail-closed missing static profile), rootless-Podman host CLI env
preservation, and hostile `chmod 000` cleanup repair.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

import pytest

import red2pr_worker.oci_runner as oci_runner
from red2pr_worker.cleanup import _remove_tree_no_follow
from red2pr_worker.oci_runner import (
    ALLOWED_SECCOMP_SYSCALLS,
    BLOCKED_SECCOMP_SYSCALLS,
    SandboxIsolationUnavailableError,
    build_default_seccomp_profile,
    build_sanitized_guest_env,
    host_cli_env,
)


def test_clone3_denied_enosys_and_dangerous_syscalls_never_allowed() -> None:
    profile = build_default_seccomp_profile()
    clone3_entries = [e for e in profile["syscalls"] if "clone3" in e.get("names", [])]
    assert clone3_entries
    assert clone3_entries[0]["action"] == "SCMP_ACT_ERRNO"
    assert clone3_entries[0]["errnoRet"] == 38
    allowed = set(ALLOWED_SECCOMP_SYSCALLS)
    for name in ("clone3", "io_uring_enter", "io_uring_register", "io_uring_setup", "modify_ldt"):
        assert name not in allowed
        assert name in BLOCKED_SECCOMP_SYSCALLS
    static_allowed = {
        name
        for entry in profile["syscalls"]
        if entry.get("action") == "SCMP_ACT_ALLOW"
        for name in entry.get("names", [])
    }
    assert allowed == static_allowed
    assert not (allowed & set(BLOCKED_SECCOMP_SYSCALLS))


def test_missing_static_seccomp_profile_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(oci_runner, "_find_static_seccomp_profile", lambda: None)
    with pytest.raises(SandboxIsolationUnavailableError):
        build_default_seccomp_profile()


def test_host_cli_env_preserves_home_and_container_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("HOME", "/home/operator")
    monkeypatch.setenv("CONTAINERS_STORAGE_CONF", "/etc/containers/storage.conf")
    monkeypatch.setenv("CONTAINERS_CONF", "/etc/containers/containers.conf")
    monkeypatch.setenv("XDG_DATA_HOME", "/home/operator/.local/share")
    monkeypatch.setenv("XDG_CONFIG_HOME", "/home/operator/.config")
    monkeypatch.setenv("XDG_CACHE_HOME", "/home/operator/.cache")
    monkeypatch.setenv("RED2PR_SECRET_CANARY", "must-not-leak")
    env = host_cli_env(home=tmp_path)
    assert env["HOME"] == "/home/operator"
    assert env["CONTAINERS_STORAGE_CONF"] == "/etc/containers/storage.conf"
    assert env["CONTAINERS_CONF"] == "/etc/containers/containers.conf"
    assert env["XDG_DATA_HOME"] == "/home/operator/.local/share"
    assert env["XDG_CONFIG_HOME"] == "/home/operator/.config"
    assert env["XDG_CACHE_HOME"] == "/home/operator/.cache"
    assert "RED2PR_SECRET_CANARY" not in env
    # Guest env isolation is unchanged: host home/config never leak in.
    guest = build_sanitized_guest_env(())
    assert guest["HOME"] == "/" + "tmp"
    assert "CONTAINERS_STORAGE_CONF" not in guest


def _seed_locked_tree(root: Path) -> Path:
    locked = root / "worktree" / "locked"
    locked.mkdir(parents=True)
    (locked / "planted.txt").write_text("hostile", encoding="utf-8")
    locked.chmod(0o000)
    return locked


def _simulate_foreign_owner(locked: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """Make host-side chmod of `locked` fail as for a guest-owned (uid 65534) dir."""
    real_chmod = os.chmod

    def foreign_owner_chmod(path: object, mode: int, *args: object, **kwargs: object) -> None:
        if Path(str(path)) == locked:
            raise PermissionError("foreign-owned directory")
        real_chmod(path, mode, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "chmod", foreign_owner_chmod)
    return real_chmod


def test_cleanup_without_repair_records_chmod000_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "job-unrepaired"
    locked = _seed_locked_tree(root)
    _simulate_foreign_owner(locked, monkeypatch)
    _removed, errors = _remove_tree_no_follow(root)
    assert errors
    assert root.exists()
    monkeypatch.undo()
    locked.chmod(0o777)


def test_cleanup_repairs_chmod000_tree_via_callback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "job-repaired"
    locked = _seed_locked_tree(root)
    real_chmod = _simulate_foreign_owner(locked, monkeypatch)
    repair_calls: list[Path] = []

    def repair(path: Path) -> None:
        repair_calls.append(path)
        real_chmod(locked, 0o777)

    _removed, errors = _remove_tree_no_follow(root, repair_permissions=repair)
    assert errors == []
    assert repair_calls == [locked]
    assert not root.exists()
