"""PAND-53 (S9-Fix6) worker regressions.

gVisor cached-probe attestation regression (cold + warm probe and
double-probe `execute_job`), AppArmor parser-compile contract, and
cleanup partial-directory repair (`repair_guest_tree_permissions`
with deleted job dirs, `_remove_tree_no_follow` repair on
`unlink`/`rmdir` `PermissionError`).
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from py_contracts.worker import SandboxJobV1, SandboxResourceUsage
from red2pr_worker.backends.gvisor import GvisorSandboxDriver
from red2pr_worker.cleanup import EphemeralWorkspaceCleaner, _remove_tree_no_follow
from red2pr_worker.oci_runner import (
    GuestExecutionResult,
    HardenedOciInvocation,
    RootlessOciCliDriver,
)

REPO_ROOT = Path(__file__).resolve().parents[3]

_GOOD_MARKERS: dict[str, str] = {
    "PROBE_DONE": "1",
    "NET_NONE": "1",
    "seccomp_mode": "2",
    "no_new_privs": "1",
    "cap_eff": "0",
    "ROOTFS_READONLY": "1",
    "SOCK_ABSENT": "1",
}


class _FakeRuntime:
    """Fake OCI binary info/version + confined probe for gVisor tests."""

    def __init__(self) -> None:
        self.markers: dict[str, str] = dict(_GOOD_MARKERS)
        self.probe_calls = 0
        self.runsc_missing = False

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fake_which(name: str) -> str | None:
            if name == "runsc" and self.runsc_missing:
                return None
            return f"/usr/bin/{name}"

        def fake_run(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if "--version" in args:
                return subprocess.CompletedProcess(
                    args=args, returncode=0, stdout="runsc version fake\n", stderr=""
                )
            if "info" in args:
                info = {
                    "host": {"security": {"rootless": True}},
                    "ServerVersion": "5.0.0",
                    "SecurityOptions": [],
                }
                return subprocess.CompletedProcess(
                    args=args, returncode=0, stdout=json.dumps(info), stderr=""
                )
            return subprocess.CompletedProcess(args=args, returncode=1, stdout="", stderr="")

        async def fake_confined_probe(
            _self: RootlessOciCliDriver, _binary: str, *, runtime: str | None = None
        ) -> dict[str, str]:
            self.probe_calls += 1
            return dict(self.markers)

        monkeypatch.setattr(shutil, "which", fake_which)
        monkeypatch.setattr(subprocess, "run", fake_run)
        monkeypatch.setattr(RootlessOciCliDriver, "_run_confined_probe", fake_confined_probe)


def _make_driver() -> GvisorSandboxDriver:
    return GvisorSandboxDriver(gvisor_runtime="runsc", preferred_binary="podman")


def test_gvisor_cold_and_warm_cached_probe_both_confined(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = _FakeRuntime()
    runtime.install(monkeypatch)
    driver = _make_driver()

    cold = asyncio.run(driver.probe_isolation())
    assert cold.runtime_checks.get("confined_probe_under_runsc") is True
    assert all(cold.runtime_checks.values())
    assert runtime.probe_calls == 1
    assert driver._probe_cache is not None
    assert driver._confined_probe_cache_ts == driver._probe_cache[0]

    warm = asyncio.run(driver.probe_isolation())
    assert warm.runtime_checks.get("confined_probe_under_runsc") is True
    assert all(warm.runtime_checks.values())
    # Cache hit must not re-run the confined probe, yet stays confined.
    assert runtime.probe_calls == 1


def test_gvisor_execute_job_succeeds_cold_and_warm(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    runtime = _FakeRuntime()
    runtime.install(monkeypatch)
    driver = _make_driver()
    cleaner = EphemeralWorkspaceCleaner(tmp_path / "scratch")
    dirs = cleaner.prepare_job_directories("job-p53-exec")
    seen_confined: list[bool | None] = []
    seen_args: list[tuple[str, ...]] = []

    async def fake_execute(
        self: RootlessOciCliDriver,
        _job: SandboxJobV1,
        *,
        invocation: HardenedOciInvocation,
        dirs: Any,
        cancel_event: asyncio.Event,
    ) -> GuestExecutionResult:
        # Mirrors RootlessOciCliDriver.execute_job first statement.
        attestation = await self.probe_isolation()
        seen_confined.append(attestation.runtime_checks.get("confined_probe_under_runsc"))
        seen_args.append(invocation.cli_args)
        return GuestExecutionResult(
            exit_code=0,
            timed_out=False,
            cancelled=False,
            oom_killed=False,
            infrastructure_error=False,
            stdout_bytes=b"",
            stderr_bytes=b"",
            stdout_truncated=False,
            stderr_truncated=False,
            resource_usage=SandboxResourceUsage(
                wall_ms=1, max_memory_bytes=0, disk_written_bytes=0, output_bytes=0
            ),
            isolation_checks=(),
            output_files={},
        )

    monkeypatch.setattr(RootlessOciCliDriver, "execute_job", fake_execute)
    invocation = HardenedOciInvocation(
        runtime_binary="podman",
        isolation_mode="oci_rootless",
        container_name="red2pr-p53",
        image_ref="example.invalid/probe@sha256:" + "a" * 64,
        resolved_commands=(("true",),),
        cli_args=("podman", "run", "--rm"),
        mounts=(),
        guest_env={},
        seccomp_profile_path=tmp_path / "seccomp.json",
        cpu_cores=1,
        memory_bytes=1_073_741_824,
        disk_bytes=1_073_741_824,
        pids_limit=64,
        output_bytes=1024,
        wall_seconds=60,
    )
    job = cast(SandboxJobV1, SimpleNamespace(job_id="job-p53-exec"))

    asyncio.run(
        driver.execute_job(job, invocation=invocation, dirs=dirs, cancel_event=asyncio.Event())
    )
    asyncio.run(
        driver.execute_job(job, invocation=invocation, dirs=dirs, cancel_event=asyncio.Event())
    )

    assert seen_confined == [True, True]
    assert runtime.probe_calls == 1
    for args in seen_args:
        assert args.count("--runtime=runsc") == 1
        assert args[2] == "--runtime=runsc"


def test_gvisor_expired_cache_failing_reprobe_resets_ts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = _FakeRuntime()
    runtime.install(monkeypatch)
    driver = _make_driver()
    assert (
        asyncio.run(driver.probe_isolation()).runtime_checks.get("confined_probe_under_runsc")
        is True
    )
    assert driver._probe_cache is not None
    cache_ts, cached_attestation, cached_markers = driver._probe_cache
    expired_ts = cache_ts - 3600.0
    driver._probe_cache = (expired_ts, cached_attestation, cached_markers)
    driver._confined_probe_cache_ts = expired_ts

    runtime.markers = {}
    attestation = asyncio.run(driver.probe_isolation())
    assert attestation.runtime_checks.get("confined_probe_under_runsc") is False
    assert driver._confined_probe_cache_ts is None


def test_gvisor_missing_runsc_during_warm_cache_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = _FakeRuntime()
    runtime.install(monkeypatch)
    driver = _make_driver()
    assert (
        asyncio.run(driver.probe_isolation()).runtime_checks.get("confined_probe_under_runsc")
        is True
    )

    runtime.runsc_missing = True
    attestation = asyncio.run(driver.probe_isolation())
    assert attestation.runtime_checks.get("runtime_present") is False
    assert attestation.runtime_checks.get("confined_probe_under_runsc") is False
    assert runtime.probe_calls == 1


def test_apparmor_profile_has_no_invalid_deny_exec_qualifiers() -> None:
    profile = (REPO_ROOT / "deploy" / "security" / "red2pr-apparmor.v1").read_text(encoding="utf-8")

    def _has_invalid_exec(line: str) -> bool:
        stripped = line.strip()
        if not stripped.startswith("deny "):
            return False
        parts = stripped.rstrip(",").split()
        if len(parts) < 3 or parts[1] in ("network", "unix", "capability", "ptrace"):
            return False
        return re.search(r"[ipu]x", parts[-1]) is not None

    invalid = [line for line in profile.splitlines() if _has_invalid_exec(line)]
    assert invalid == []
    assert "deny network," not in profile
    assert "deny network inet," in profile
    assert "peer=(label=red2pr-guest)" in profile


def test_apparmor_profile_compiles_with_live_parser() -> None:
    parser = shutil.which("apparmor_parser")
    if parser is None and Path("/usr/sbin/apparmor_parser").exists():
        parser = "/usr/sbin/apparmor_parser"
    if parser is None:
        pytest.skip("apparmor_parser not available on this host")
    profile_path = REPO_ROOT / "deploy" / "security" / "red2pr-apparmor.v1"
    proc = subprocess.run(  # noqa: S603 - fixed argv, located parser binary
        [parser, "-Q", "-K", "-d", str(profile_path)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "deny network," not in proc.stdout


def _capture_repair(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> tuple[RootlessOciCliDriver, Any, list[tuple[list[str], dict[str, Any]]]]:
    cleaner = EphemeralWorkspaceCleaner(tmp_path / "scratch")
    dirs = cleaner.prepare_job_directories("job-p53-repair")
    driver = RootlessOciCliDriver(preferred_binary="podman")
    monkeypatch.setattr(driver, "_locate_binary", lambda: "/usr/bin/podman")
    seccomp_path = tmp_path / "seccomp.json"
    seccomp_path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(driver, "_materialized_seccomp_path", lambda: seccomp_path)
    captured: list[tuple[list[str], dict[str, Any]]] = []

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured.append((list(args), dict(kwargs)))
        return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    return driver, dirs, captured


def test_repair_skips_deleted_output_and_tmp_dirs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("RED2PR_PROBE_IMAGE", raising=False)
    driver, dirs, captured = _capture_repair(monkeypatch, tmp_path)
    shutil.rmtree(dirs.output_dir)
    shutil.rmtree(dirs.tmp_dir)

    driver.repair_guest_tree_permissions(dirs, dirs.worktree_dir)

    assert len(captured) == 1
    args, kwargs = captured[0]
    volumes = [arg for arg in args if arg.startswith("--volume=")]
    assert len(volumes) == 1
    assert ":/workspace:" in volumes[0]
    assert args[-1] == "chmod -R a+rwX /workspace || true"
    env = kwargs["env"]
    assert env["HOME"] != str(dirs.tmp_dir)


def test_repair_returns_without_running_when_no_dirs_exist(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("RED2PR_PROBE_IMAGE", raising=False)
    driver, dirs, captured = _capture_repair(monkeypatch, tmp_path)
    shutil.rmtree(dirs.worktree_dir)
    shutil.rmtree(dirs.output_dir)
    shutil.rmtree(dirs.tmp_dir)

    driver.repair_guest_tree_permissions(dirs, dirs.worktree_dir)

    assert captured == []


def _simulate_foreign_owner(locked: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    real_chmod = os.chmod

    def foreign_owner_chmod(path: object, mode: int, *args: object, **kwargs: object) -> None:
        if Path(str(path)) == locked:
            raise PermissionError("foreign-owned directory")
        real_chmod(path, mode, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "chmod", foreign_owner_chmod)
    return real_chmod


def test_cleanup_repairs_unlink_permission_error_on_0555_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "job-p53-unlink"
    locked = root / "worktree" / "locked"
    locked.mkdir(parents=True)
    (locked / "planted.txt").write_text("hostile", encoding="utf-8")
    locked.chmod(0o555)
    real_chmod = _simulate_foreign_owner(locked, monkeypatch)
    repair_calls: list[Path] = []

    def repair(path: Path) -> None:
        repair_calls.append(path)
        real_chmod(locked, 0o700)

    _removed, errors = _remove_tree_no_follow(root, repair_permissions=repair)
    assert errors == []
    assert repair_calls == [locked]
    assert not root.exists()


def test_cleanup_repairs_rmdir_permission_error_on_0555_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "job-p53-rmdir"
    parent = root / "worktree" / "parent0555"
    empty = parent / "empty_sub"
    empty.mkdir(parents=True)
    parent.chmod(0o555)
    real_chmod = _simulate_foreign_owner(parent, monkeypatch)
    repair_calls: list[Path] = []

    def repair(path: Path) -> None:
        repair_calls.append(path)
        real_chmod(parent, 0o700)

    _removed, errors = _remove_tree_no_follow(root, repair_permissions=repair)
    assert errors == []
    assert repair_calls == [parent]
    assert not root.exists()
