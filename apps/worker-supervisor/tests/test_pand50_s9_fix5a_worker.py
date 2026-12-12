"""PAND-50 (S9-Fix5A) worker regressions.

Optional `runner_images` in schema-v1 release manifests (ADR-058),
`GvisorSandboxDriver` stale confined-probe flag reset,
`repair_guest_tree_permissions` least-capability + SELinux `:Z`
hardening invoked off the event loop, and AppArmor `m` (PROT_EXEC)
plus mount-root directory read rules.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import threading
from collections.abc import Callable
from pathlib import Path

import pytest

from red2pr_worker.backends.gvisor import GvisorSandboxDriver
from red2pr_worker.cleanup import EphemeralWorkspaceCleaner
from red2pr_worker.oci_runner import (
    REVIEWED_PROFILE_MANIFESTS,
    RootlessOciCliDriver,
    SandboxIsolationUnavailableError,
    _load_pinned_digest_map,
    resolve_pinned_image_digest,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _schema_v1(**extra: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "schema_version": 1,
        "images": {"python-pytest-linux": {"digest": "sha256:" + "ab" * 32}},
    }
    payload.update(extra)
    return payload


def test_schema_v1_without_runner_images_returns_none() -> None:
    assert _load_pinned_digest_map(_schema_v1(), source="release") is None
    assert _load_pinned_digest_map(_schema_v1(runner_images=None), source="release") is None


@pytest.mark.parametrize("malformed", ["not-a-map", 42, ["python-pytest-linux"]])
def test_malformed_runner_images_fails_closed(malformed: object) -> None:
    with pytest.raises(SandboxIsolationUnavailableError, match="JSON object map"):
        _load_pinned_digest_map(_schema_v1(runner_images=malformed), source="release")


def test_schema_v1_with_runner_images_unwraps_strictly() -> None:
    pinned = "cd" * 32
    resolved = _load_pinned_digest_map(
        _schema_v1(runner_images={"python-pytest-linux": {"digest": f"sha256:{pinned}"}}),
        source="release",
    )
    assert resolved == {"python-pytest-linux": pinned}


def test_schema_v1_without_runner_images_resolves_git_pin(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    manifest_file = tmp_path / "release-manifest.json"
    manifest_file.write_text(json.dumps(_schema_v1()), encoding="utf-8")
    monkeypatch.setenv("RED2PR_RELEASE_MANIFEST", str(manifest_file))
    monkeypatch.setenv("RED2PR_ENV", "production")
    monkeypatch.delenv("RED2PR_RUNNER_DIGEST_MANIFEST", raising=False)
    git_digest = REVIEWED_PROFILE_MANIFESTS["python-pytest-linux"].image_digest
    assert resolve_pinned_image_digest("python-pytest-linux") == git_digest
    # But a present-yet-partial runner_images still fails closed.
    manifest_file.write_text(json.dumps(_schema_v1(runner_images={})), encoding="utf-8")
    with pytest.raises(SandboxIsolationUnavailableError, match="no runner_images entry"):
        resolve_pinned_image_digest("python-pytest-linux")


def test_gvisor_probe_isolation_resets_stale_confined_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("shutil.which", lambda _bin: None)
    driver = GvisorSandboxDriver(
        gvisor_runtime="runsc",
        preferred_binary="nonexistent-red2pr-podman-binary-p50",
        binary="nonexistent-red2pr-podman-binary-p50",
    )
    driver._confined_probe_ran = True
    attestation = asyncio.run(driver.probe_isolation())
    assert driver._confined_probe_ran is False
    assert attestation.runtime_checks.get("confined_probe_under_runsc") is False


def _capture_repair_args(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, binary_name: str
) -> list[str]:
    cleaner = EphemeralWorkspaceCleaner(tmp_path / "scratch")
    dirs = cleaner.prepare_job_directories("job-p50-repair")
    driver = RootlessOciCliDriver(preferred_binary=binary_name)
    monkeypatch.setattr(driver, "_locate_binary", lambda: f"/usr/bin/{binary_name}")
    seccomp_path = tmp_path / "seccomp.json"
    seccomp_path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(driver, "_materialized_seccomp_path", lambda: seccomp_path)
    captured: list[list[str]] = []

    def fake_run(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        captured.append(list(args))
        return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    driver.repair_guest_tree_permissions(dirs, dirs.worktree_dir)
    assert len(captured) == 1
    return captured[0]


def test_repair_helper_drops_chown_and_relabels_podman_volumes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("RED2PR_PROBE_IMAGE", raising=False)
    args = _capture_repair_args(monkeypatch, tmp_path, "podman")
    assert "--cap-add=CHOWN" not in args
    assert "--cap-add=DAC_OVERRIDE" in args
    assert "--cap-add=FOWNER" in args
    volumes = [arg for arg in args if arg.startswith("--volume=")]
    assert volumes
    assert all(volume.endswith(",Z") for volume in volumes)
    assert any(":/workspace:rw,nosuid,nodev,Z" in volume for volume in volumes)
    assert any(":/output:rw,noexec,nosuid,nodev,Z" in volume for volume in volumes)


def test_repair_helper_docker_volumes_use_rw_z(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("RED2PR_PROBE_IMAGE", raising=False)
    args = _capture_repair_args(monkeypatch, tmp_path, "docker")
    assert "--cap-add=CHOWN" not in args
    volumes = [arg for arg in args if arg.startswith("--volume=")]
    assert volumes
    assert all(volume.endswith(":rw,Z") for volume in volumes)


def _seed_locked_tree(root: Path) -> Path:
    locked = root / "worktree" / "locked"
    locked.mkdir(parents=True)
    (locked / "planted.txt").write_text("hostile", encoding="utf-8")
    locked.chmod(0o000)
    return locked


def _simulate_foreign_owner(locked: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    real_chmod = os.chmod

    def foreign_owner_chmod(path: object, mode: int, *args: object, **kwargs: object) -> None:
        if Path(str(path)) == locked:
            raise PermissionError("foreign-owned directory")
        real_chmod(path, mode, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "chmod", foreign_owner_chmod)
    return real_chmod


def test_teardown_runs_repair_off_event_loop_thread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cleaner = EphemeralWorkspaceCleaner(tmp_path / "scratch")
    dirs = cleaner.prepare_job_directories("job-p50-teardown")
    locked = _seed_locked_tree(dirs.root_dir)
    real_chmod = _simulate_foreign_owner(locked, monkeypatch)
    main_thread = threading.get_ident()
    repair_threads: list[int] = []

    def repair(path: Path) -> None:
        repair_threads.append(threading.get_ident())
        real_chmod(locked, 0o700)

    result = asyncio.run(cleaner.teardown_and_verify(dirs, repair_permissions=repair))
    assert result.passed is True
    assert len(repair_threads) == 1
    assert repair_threads[0] != main_thread


def test_apparmor_profile_has_mmap_exec_and_mount_root_rules() -> None:
    profile = (REPO_ROOT / "deploy" / "security" / "red2pr-apparmor.v1").read_text(encoding="utf-8")
    for line in (
        "/lib/** rm,",
        "/lib64/** rm,",
        "/usr/lib/** rm,",
        "/usr/local/lib/** rixm,",
        "/usr/local/share/** r,",
        "/usr/share/** r,",
        "/opt/** rixm,",
        "/workspace/** rwklixm,",
        "/dep-cache/** rwklixm,",
        "/workspace/ r,",
        "/output/ r,",
        "/dep-cache/ r,",
        "/tmp/ r,",  # noqa: S108 - AppArmor rule literal, not a temp path
    ):
        assert line in profile
    # noexec mounts must not gain PROT_EXEC.
    assert "/output/** rwklixm" not in profile
    assert "/tmp/** rwklixm" not in profile  # noqa: S108 - AppArmor rule literal
