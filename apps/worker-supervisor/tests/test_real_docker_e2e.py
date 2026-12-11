"""Real-Docker end-to-end sandbox proof (`S4` / `ADR-057`).

Builds the four reviewed runner Dockerfiles, runs `RootlessOciCliDriver`
and `WorkerSupervisor` against real containers (pytest/Jest/Vitest
red->green, JUnit XML, signed `ResultV1`), and proves
`SEC-006`/`013`/`014`/`029` with hostile guest repositories.

Docker absence is a *failure* when `CI=true` (never a silent skip);
locally the module skips with an explicit reason. Unit-level
digest/seccomp/env guarantees at the top run without Docker.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import httpx
import pytest

from py_contracts.crypto import DOMAIN_RESULT_V1, KeyRing, verify_model_ed25519
from py_contracts.primitives import new_uuid7
from py_contracts.worker import (
    ResultArtifactRef,
    ResultV1,
    SandboxJobV1,
    SandboxResourceLimits,
    SandboxResourceUsage,
    WorkerArtifactUploadRequest,
    WorkerArtifactUploadResponse,
    WorkerJobHeartbeatResponse,
    WorkerJobResultReceipt,
    WorkerPollResponse,
)
from red2pr_worker import (
    ALLOWED_SECCOMP_SYSCALLS,
    BLOCKED_SECCOMP_SYSCALLS,
    MAX_ALLOWED_MEMORY_BYTES,
    REVIEWED_PROFILE_MANIFESTS,
    EphemeralWorkspaceCleaner,
    ExternalResultSigner,
    RootlessOciCliDriver,
    SandboxIsolationUnavailableError,
    TenantDependencyCacheManager,
    WorkerSupervisor,
    build_default_seccomp_profile,
    build_hardened_oci_invocation,
    host_cli_env,
    read_bounded_file,
    resolve_local_image_ref,
    resolve_pinned_image_digest,
    safe_extract_source_archive,
    write_seccomp_profile,
)
from red2pr_worker.enroll import MtlsWorkerCredentials
from red2pr_worker.oci_runner import GuestExecutionResult
from red2pr_worker.supervisor import SourceArchiveUnavailableError

REPO_ROOT = Path(__file__).resolve().parents[3]
PROFILE_SLUGS: dict[str, tuple[str, str]] = {
    "python-pytest-linux": (
        "python_pytest_linux",
        "ghcr.io/nguywnben/red2pr-runner-python-pytest-linux",
    ),
    "node-jest-linux": (
        "node_jest_linux",
        "ghcr.io/nguywnben/red2pr-runner-node-jest-linux",
    ),
    "node-vitest-linux": (
        "node_vitest_linux",
        "ghcr.io/nguywnben/red2pr-runner-node-vitest-linux",
    ),
    "custom-linux-declared": (
        "custom_linux_declared",
        "ghcr.io/nguywnben/red2pr-runner-custom-linux-declared",
    ),
}


def _make_job(
    *,
    profile_id: str,
    image_digest: str,
    command_ids: list[str],
    patch_digest: str | None = None,
    dependency_lock_digest: str | None = None,
    source_archive_digest: str = "b" * 64,
    memory_bytes: int = 1_073_741_824,
    disk_bytes: int = 10_737_418_240,
    pids: int = 256,
    wall_seconds: int = 240,
) -> SandboxJobV1:
    now = datetime(2026, 12, 11, 10, 0, 0, tzinfo=UTC)
    manifest = REVIEWED_PROFILE_MANIFESTS[profile_id]
    return SandboxJobV1(
        job_id=new_uuid7(now=now),
        workspace_id=new_uuid7(now=now),
        repository_id=new_uuid7(now=now),
        repair_id=new_uuid7(now=now),
        lease_epoch=1,
        capability_nonce="nonce_s4_e2e_01",
        issued_at=now,
        expires_at=now + timedelta(minutes=10),
        base_sha="a" * 40,
        source_archive_digest=source_archive_digest,
        dependency_lock_digest=dependency_lock_digest,
        patch_digest=patch_digest,
        profile_id=profile_id,
        profile_revision=manifest.revision,
        image_digest=image_digest,
        command_ids=command_ids,
        resource_limits=SandboxResourceLimits(
            cpu=2,
            memory_bytes=memory_bytes,
            disk_bytes=disk_bytes,
            pids=pids,
            wall_seconds=wall_seconds,
            output_bytes=4_194_304,
        ),
        network_policy_digest="d" * 64,
        artifact_upload_capability="cap_s4_e2e_ticket",
        expected_worker_trust_domain="red2pr.internal",
        supervisor_policy_digest="e" * 64,
    )


def _tar_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name in sorted(files):
            payload = files[name]
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def _tar_dir_bytes(root: Path) -> bytes:
    """Tar a directory tree for guest extraction.

    Regular files are copied; symlinks are dereferenced EXCEPT
    `node_modules/.bin/*` shims, which become tiny wrappers exec-ing the
    real entrypoint at its guest `/workspace/...` path (dereferencing an
    ESM shim breaks its relative imports — vitest's `./dist/cli.js`).
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", dereference=True) as tf:
        for path in sorted(root.rglob("*")):
            if path.is_dir() and not path.is_symlink():
                continue
            if ".git" in path.relative_to(root).parts:
                continue
            if path.is_symlink() and path.parent.name == ".bin":
                target = (path.parent / os.readlink(path)).resolve()
                try:
                    target_rel = target.relative_to(root.resolve()).as_posix()
                except ValueError:
                    continue
                payload = f'#!/bin/sh\nexec node "/workspace/{target_rel}" "$@"\n'.encode()
                info = tarfile.TarInfo(name=path.relative_to(root).as_posix())
                info.size = len(payload)
                info.mode = 0o755
                tf.addfile(info, io.BytesIO(payload))
                continue
            if path.is_file() or path.is_symlink():
                tf.add(path, arcname=path.relative_to(root).as_posix(), recursive=False)
    return buf.getvalue()


def _chmod_bin_shims(worktree: Path) -> None:
    bin_dir = worktree / "node_modules" / ".bin"
    if bin_dir.is_dir():
        for entry in bin_dir.iterdir():
            if entry.is_file() and not entry.is_symlink():
                entry.chmod(0o777)


# ---------------------------------------------------------------------------
# Unit guarantees (no Docker required)
# ---------------------------------------------------------------------------


def test_seccomp_profile_is_default_deny_and_matches_static_file() -> None:
    profile = build_default_seccomp_profile()
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    allowed = {
        name
        for entry in profile["syscalls"]
        if entry.get("action") == "SCMP_ACT_ALLOW"
        for name in entry["names"]
    }
    assert allowed == set(ALLOWED_SECCOMP_SYSCALLS)
    assert not allowed.intersection(BLOCKED_SECCOMP_SYSCALLS)

    static_path = REPO_ROOT / "deploy" / "security" / "red2pr-seccomp.v1.json"
    static = json.loads(static_path.read_text(encoding="utf-8"))
    assert static["defaultAction"] == "SCMP_ACT_ERRNO"
    static_allowed = {
        name
        for entry in static["syscalls"]
        if entry.get("action") == "SCMP_ACT_ALLOW"
        for name in entry["names"]
    }
    assert static_allowed == allowed

    apparmor = (REPO_ROOT / "deploy" / "security" / "red2pr-apparmor.v1").read_text(
        encoding="utf-8"
    )
    assert "profile red2pr-guest" in apparmor
    assert "deny network" in apparmor
    network_manifest = json.loads(
        (REPO_ROOT / "deploy" / "security" / "red2pr-network-manifest.v1.json").read_text(
            encoding="utf-8"
        )
    )
    assert network_manifest["guest_network"]["mode"] == "none"
    assert network_manifest["guest_network"]["egress_allowed"] is False


def test_digest_verification_is_unconditional(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Revision/digest mismatches always fail; test override needs RED2PR_ENV=test."""
    cleaner = EphemeralWorkspaceCleaner(tmp_path / "scratch")
    seccomp_path = write_seccomp_profile(tmp_path / "seccomp")
    manifest = REVIEWED_PROFILE_MANIFESTS["python-pytest-linux"]
    good = _make_job(
        profile_id="python-pytest-linux",
        image_digest=manifest.image_digest,
        command_ids=["pytest-targeted"],
    )
    dirs = cleaner.prepare_job_directories(good.job_id)
    build_hardened_oci_invocation(good, dirs=dirs, seccomp_profile_path=seccomp_path)

    bad_revision = good.model_copy(update={"profile_revision": manifest.revision + 99})
    with pytest.raises(SandboxIsolationUnavailableError, match="profile_revision"):
        build_hardened_oci_invocation(bad_revision, dirs=dirs, seccomp_profile_path=seccomp_path)

    bad_digest = good.model_copy(update={"image_digest": "0" * 64})
    with pytest.raises(SandboxIsolationUnavailableError, match="pinned digest"):
        build_hardened_oci_invocation(bad_digest, dirs=dirs, seccomp_profile_path=seccomp_path)

    # RED2PR_ENV != test: digest-manifest env vars are ignored entirely.
    override = tmp_path / "digests.json"
    override.write_text(json.dumps({"python-pytest-linux": "f" * 64}), encoding="utf-8")
    monkeypatch.setenv("RED2PR_RUNNER_DIGEST_MANIFEST", str(override))
    monkeypatch.setenv("RED2PR_ENV", "production")
    assert resolve_pinned_image_digest("python-pytest-linux") == manifest.image_digest
    with pytest.raises(SandboxIsolationUnavailableError, match="pinned digest"):
        build_hardened_oci_invocation(bad_digest, dirs=dirs, seccomp_profile_path=seccomp_path)

    # RED2PR_ENV=test: the local-build override wins (CI/dev image builds).
    monkeypatch.setenv("RED2PR_ENV", "test")
    assert resolve_pinned_image_digest("python-pytest-linux") == "f" * 64
    overridden = good.model_copy(update={"image_digest": "f" * 64})
    build_hardened_oci_invocation(overridden, dirs=dirs, seccomp_profile_path=seccomp_path)


def test_multi_command_uses_posix_sh_ec_wrapper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("RED2PR_RUNNER_DIGEST_MANIFEST", raising=False)
    monkeypatch.delenv("RED2PR_RELEASE_MANIFEST", raising=False)
    cleaner = EphemeralWorkspaceCleaner(tmp_path / "scratch")
    seccomp_path = write_seccomp_profile(tmp_path / "seccomp")
    manifest = REVIEWED_PROFILE_MANIFESTS["node-jest-linux"]
    job = _make_job(
        profile_id="node-jest-linux",
        image_digest=manifest.image_digest,
        command_ids=["jest-repro", "jest-targeted"],
    )
    dirs = cleaner.prepare_job_directories(job.job_id)
    inv = build_hardened_oci_invocation(job, dirs=dirs, seccomp_profile_path=seccomp_path)
    assert "/bin/sh" in inv.cli_args
    assert "-ec" in inv.cli_args
    wrapper = inv.cli_args[inv.cli_args.index("-ec") + 1]
    assert wrapper.startswith("umask 000")
    assert "\nset -e\n" in wrapper
    assert "npx --no-install jest" in wrapper


def test_host_cli_env_passthrough_never_leaks_secrets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
    monkeypatch.setenv("DOCKER_HOST", "unix:///run/user/1000/docker.sock")
    monkeypatch.setenv("RED2PR_SECRET_CANARY", "must-not-leak")
    env = host_cli_env(home=tmp_path)
    assert env["XDG_RUNTIME_DIR"] == "/run/user/1000"
    assert env["DOCKER_HOST"] == "unix:///run/user/1000/docker.sock"
    assert "RED2PR_SECRET_CANARY" not in env
    assert not any("SECRET" in key for key in env)


def test_gvisor_probe_without_runsc_fails_closed() -> None:
    from red2pr_worker.backends.gvisor import GvisorSandboxDriver

    driver = GvisorSandboxDriver(
        gvisor_runtime="red2pr-nonexistent-runsc-s4",
        binary="red2pr-nonexistent-oci-s4",
        isolation_mode="oci_trusted_local",
        allow_trusted_local_rootful=True,
    )
    att = asyncio.run(driver.probe_isolation())
    assert att.runtime_checks.get("runtime_present") is False
    assert att.runtime_checks.get("host_control_plane_unreachable") is False
    assert att.network_none_supported is False
    assert att.seccomp_verified is False


def _fake_inspect_binary(
    tmp_path: Path, *, ref_hit: bool, id_hit: bool, id_value: str | None = None
) -> str:
    """Fake OCI binary scripted for `image inspect --format {{.Id}} <ref>`."""
    script = tmp_path / "fake-oci"
    ref_action = "echo sha256:refid" if ref_hit else "exit 1"
    id_action = f"echo {id_value}" if id_value is not None else 'echo "$5"' if id_hit else "exit 1"
    script.write_text(
        "#!/bin/sh\n"
        'case "$5" in\n'
        f"  *@sha256:*) {ref_action} ;;\n"
        f"  sha256:*) {id_action} ;;\n"
        "  *) exit 1 ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return str(script)


def test_resolve_local_image_ref_prefers_pinned_ref(tmp_path: Path) -> None:
    binary = _fake_inspect_binary(tmp_path, ref_hit=True, id_hit=False)
    resolved = asyncio.run(
        resolve_local_image_ref(
            binary,
            "ghcr.io/nguywnben/red2pr-runner-python-pytest-linux@sha256:abc",
            "abc",
            home=tmp_path,
        )
    )
    assert resolved.endswith("@sha256:abc")


def test_resolve_local_image_ref_falls_back_to_verified_id(tmp_path: Path) -> None:
    # Containerd-store shape: repo@digest misses, ID lookup hits exactly.
    binary = _fake_inspect_binary(tmp_path, ref_hit=False, id_hit=True)
    resolved = asyncio.run(
        resolve_local_image_ref(
            binary,
            "ghcr.io/nguywnben/red2pr-runner-python-pytest-linux@sha256:abc",
            "abc",
            home=tmp_path,
        )
    )
    assert resolved == "sha256:abc"


def test_resolve_local_image_ref_missing_fails_closed(tmp_path: Path) -> None:
    binary = _fake_inspect_binary(tmp_path, ref_hit=False, id_hit=False)
    with pytest.raises(SandboxIsolationUnavailableError, match="not present"):
        asyncio.run(
            resolve_local_image_ref(
                binary,
                "ghcr.io/nguywnben/red2pr-runner-python-pytest-linux@sha256:abc",
                "abc",
                home=tmp_path,
            )
        )


def test_resolve_local_image_ref_rejects_mismatched_id(tmp_path: Path) -> None:
    # Trust-critical negative: ID lookup succeeds but returns a DIFFERENT
    # digest than the pin — must fail closed, never substitute.
    other = "sha256:" + "0" * 64
    binary = _fake_inspect_binary(tmp_path, ref_hit=False, id_hit=True, id_value=other)
    with pytest.raises(SandboxIsolationUnavailableError, match="not present"):
        asyncio.run(
            resolve_local_image_ref(
                binary,
                "ghcr.io/nguywnben/red2pr-runner-python-pytest-linux@sha256:abc",
                "abc",
                home=tmp_path,
            )
        )


def test_seccomp_bundled_copy_and_full_rule_parity() -> None:
    """M1: bundled wheel copy equals deploy static; builder returns full rules."""
    static = json.loads(
        (REPO_ROOT / "deploy" / "security" / "red2pr-seccomp.v1.json").read_text(encoding="utf-8")
    )
    bundled_path = (
        REPO_ROOT
        / "apps/worker-supervisor/src/red2pr_worker/_bundled_security/red2pr-seccomp.v1.json"
    )
    bundled = json.loads(bundled_path.read_text(encoding="utf-8"))
    assert bundled == static
    # Full-rule parity (args/includes/excludes/arches), not name sets only.
    assert build_default_seccomp_profile() == static


def test_read_bounded_file_never_loads_oversized_guest_file(tmp_path: Path) -> None:
    """H1: oversized guest output is capped by stat+budget, never fully read."""
    big = tmp_path / "junit_xml"
    big.write_bytes(b"x" * (5 * 1024 * 1024))
    assert len(read_bounded_file(big, max_bytes=1024)) == 1024
    assert read_bounded_file(big, max_bytes=0) == b""
    small = tmp_path / "small"
    small.write_bytes(b"abc")
    assert read_bounded_file(small, max_bytes=1024) == b"abc"


def test_memory_limit_clamped_to_worker_ceiling(tmp_path: Path) -> None:
    """M2: builder clamps job memory to the 8 GiB worker ceiling."""
    cleaner = EphemeralWorkspaceCleaner(tmp_path / "scratch")
    seccomp_path = write_seccomp_profile(tmp_path / "seccomp")
    manifest = REVIEWED_PROFILE_MANIFESTS["python-pytest-linux"]
    job = _make_job(
        profile_id="python-pytest-linux",
        image_digest=manifest.image_digest,
        command_ids=["pytest-targeted"],
        memory_bytes=64 * 1024 * 1024 * 1024,
    )
    dirs = cleaner.prepare_job_directories(job.job_id)
    inv = build_hardened_oci_invocation(job, dirs=dirs, seccomp_profile_path=seccomp_path)
    assert inv.memory_bytes == MAX_ALLOWED_MEMORY_BYTES
    assert f"--memory={MAX_ALLOWED_MEMORY_BYTES}" in inv.cli_args


def test_cleanup_skips_sweep_when_container_kill_fails(tmp_path: Path) -> None:
    """M3: lingering sandbox => no sweep (race-safe), verification fails."""
    cleaner = EphemeralWorkspaceCleaner(tmp_path / "scratch")
    job_id = new_uuid7()
    dirs = cleaner.prepare_job_directories(job_id)
    (dirs.worktree_dir / "keep.txt").write_text("residue", encoding="utf-8")

    async def _linger() -> tuple[str, ...]:
        return (f"red2pr-sbx-{job_id}",)

    result = asyncio.run(cleaner.teardown_and_verify(dirs, kill_runtime=_linger))
    assert result.passed is False
    assert dirs.root_dir.exists()
    assert (dirs.worktree_dir / "keep.txt").exists()


def test_source_fetch_transient_raises_definitive_404_returns_none() -> None:
    """M4: exhausted transient fetch raises; definitive 404 returns None."""
    supervisor = object.__new__(WorkerSupervisor)  # fetch uses only client+job
    job = _make_job(
        profile_id="python-pytest-linux",
        image_digest=REVIEWED_PROFILE_MANIFESTS["python-pytest-linux"].image_digest,
        command_ids=["pytest-targeted"],
    )

    def _handler_500(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"detail": "boom"})

    async def _fetch_500() -> None:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_handler_500), base_url="https://x.invalid"
        ) as client:
            await supervisor.fetch_source_archive(client, job)

    with pytest.raises(SourceArchiveUnavailableError):
        asyncio.run(_fetch_500())

    def _handler_404(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    async def _fetch_404() -> bytes | None:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_handler_404), base_url="https://x.invalid"
        ) as client:
            return await supervisor.fetch_source_archive(client, job)

    assert asyncio.run(_fetch_404()) is None


def test_bootstrap_sealing_rejects_oversized_staging_without_reading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """H1: oversized bootstrap staging is rejected by stat, never loaded."""
    monkeypatch.delenv("RED2PR_RUNNER_DIGEST_MANIFEST", raising=False)
    monkeypatch.delenv("RED2PR_RELEASE_MANIFEST", raising=False)
    monkeypatch.setenv("RED2PR_ENV", "production")

    class _StubDriver:
        isolation_mode = "oci_trusted_local"
        runtime_binary_name = "podman"

        async def probe_isolation(self) -> Any:
            raise AssertionError("not used")

        async def force_kill_job(self, job_id: str) -> Any:
            return ()

        async def run_self_test(self) -> Any:
            return True, (), "stub"

        async def execute_job(
            self, job: Any, *, invocation: Any, dirs: Any, cancel_event: Any
        ) -> GuestExecutionResult:
            mount = next(m for m in invocation.mounts if ":/dep-cache" in m)
            staging = Path(mount.split(":/dep-cache")[0])
            huge = staging / "huge.bin"
            with huge.open("wb") as fh:
                fh.truncate(600 * 1024 * 1024)  # sparse: stat lies huge, RAM stays flat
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

    supervisor = object.__new__(WorkerSupervisor)
    supervisor._dep_cache = TenantDependencyCacheManager(tmp_path / "dep-cache")
    supervisor._seccomp_path = write_seccomp_profile(tmp_path / "sec")
    supervisor._driver = _StubDriver()  # type: ignore[assignment]
    manifest = REVIEWED_PROFILE_MANIFESTS["python-pytest-linux"]
    job = _make_job(
        profile_id="python-pytest-linux",
        image_digest=manifest.image_digest,
        command_ids=["bootstrap-deps"],
        dependency_lock_digest="3" * 64,
    )
    cleaner = EphemeralWorkspaceCleaner(tmp_path / "scratch")
    dirs = cleaner.prepare_job_directories(job.job_id)
    with pytest.raises(Exception, match="500 MiB"):
        asyncio.run(supervisor._bootstrap_dependency_cache(job, dirs, asyncio.Event()))


def test_release_manifest_missing_profile_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """L1: configured release manifest without the profile never falls back."""
    manifest_file = tmp_path / "release-manifest.json"
    manifest_file.write_text(json.dumps({"runner_images": {}}), encoding="utf-8")
    monkeypatch.setenv("RED2PR_RELEASE_MANIFEST", str(manifest_file))
    monkeypatch.setenv("RED2PR_ENV", "production")
    with pytest.raises(SandboxIsolationUnavailableError, match="no runner_images entry"):
        resolve_pinned_image_digest("python-pytest-linux")


# ---------------------------------------------------------------------------
# Real Docker fixtures (fail-closed under CI=true)
# ---------------------------------------------------------------------------


def _ci_fail_or_skip(reason: str) -> str:
    if os.environ.get("CI") == "true":
        pytest.fail(reason)
    return cast(str, pytest.skip(reason))


@pytest.fixture(scope="session")
def docker_binary() -> str:
    binary = shutil.which("docker")
    if binary is None:
        return _ci_fail_or_skip("docker binary not available on this host")
    proc = subprocess.run(  # noqa: S603 - fixed argv list, no shell
        [binary, "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        return _ci_fail_or_skip(f"docker daemon unreachable: {proc.stderr.strip()[:200]}")
    pull = subprocess.run(  # noqa: S603 - fixed argv list, no shell
        [
            binary,
            "pull",
            "busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4",
        ],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if pull.returncode != 0:
        return _ci_fail_or_skip(f"probe image pull failed: {pull.stderr.strip()[:200]}")
    return binary


@pytest.fixture(scope="session")
def built_runner_digests(
    docker_binary: str, tmp_path_factory: pytest.TempPathFactory
) -> dict[str, str]:
    digests: dict[str, str] = {}
    for profile_id, (dir_name, image_name) in PROFILE_SLUGS.items():
        context = REPO_ROOT / "apps" / "worker-supervisor" / "profiles" / dir_name
        tag = f"{image_name}:e2e"
        build = subprocess.run(  # noqa: S603 - fixed argv list, no shell
            [
                docker_binary,
                "build",
                "--quiet",
                "-t",
                tag,
                "-f",
                str(context / "Dockerfile"),
                str(context),
            ],
            capture_output=True,
            text=True,
            timeout=1200,
            check=False,
        )
        assert build.returncode == 0, (
            f"runner Dockerfile build failed for {profile_id}: "
            f"{(build.stdout + build.stderr)[-2000:]}"
        )
        inspect = subprocess.run(  # noqa: S603 - fixed argv list, no shell
            [docker_binary, "inspect", "--format", "{{.Id}}", tag],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert inspect.returncode == 0, inspect.stderr
        digests[profile_id] = inspect.stdout.strip().removeprefix("sha256:")
    digest_file = tmp_path_factory.mktemp("runner-digests") / "digests.json"
    digest_file.write_text(json.dumps(digests), encoding="utf-8")
    # Env is applied per-test by the autouse fixture below so the session
    # override never leaks into other test modules sharing this process.
    global _SESSION_DIGEST_FILE
    _SESSION_DIGEST_FILE = str(digest_file)
    return digests


_SESSION_DIGEST_FILE: str | None = None


@pytest.fixture(autouse=True)
def _test_digest_env() -> Any:
    if _SESSION_DIGEST_FILE is None:
        yield
        return
    previous = {key: os.environ.get(key) for key in ("RED2PR_ENV", "RED2PR_RUNNER_DIGEST_MANIFEST")}
    os.environ["RED2PR_ENV"] = "test"
    os.environ["RED2PR_RUNNER_DIGEST_MANIFEST"] = _SESSION_DIGEST_FILE
    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


@pytest.fixture
def e2e_driver(docker_binary: str) -> RootlessOciCliDriver:
    return RootlessOciCliDriver(
        binary="docker",
        host_id="s4-e2e-worker",
        isolation_mode="oci_trusted_local",
        allow_trusted_local_rootful=True,
    )


def _execute_via_driver(
    driver: RootlessOciCliDriver,
    job: SandboxJobV1,
    *,
    scratch_root: Path,
    tar_bytes: bytes,
) -> Any:
    cleaner = EphemeralWorkspaceCleaner(scratch_root)
    dirs = cleaner.prepare_job_directories(job.job_id)
    safe_extract_source_archive(tar_bytes, worktree_dir=dirs.worktree_dir)
    _chmod_bin_shims(dirs.worktree_dir)
    seccomp_path = write_seccomp_profile(scratch_root.parent / "seccomp-out")
    invocation = build_hardened_oci_invocation(
        job,
        dirs=dirs,
        seccomp_profile_path=seccomp_path,
        runtime_binary=driver.runtime_binary_name,
        isolation_mode=driver.isolation_mode,
    )
    result = asyncio.run(
        driver.execute_job(job, invocation=invocation, dirs=dirs, cancel_event=asyncio.Event())
    )
    return result, dirs, invocation


def _assert_container_gone(docker_binary: str, job_id: str) -> None:
    proc = subprocess.run(  # noqa: S603 - fixed argv list, no shell
        [docker_binary, "inspect", f"red2pr-sbx-{job_id}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode != 0, "guest container leaked after execution (SEC-029)"


PYTEST_RED_FILES: dict[str, bytes] = {
    "src/calc.py": b"def add(a: int, b: int) -> int:\n    return a - b\n",
    "tests/test_calc.py": (
        b"from src.calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n"
    ),
    "pyproject.toml": b"[project]\nname = 'calc-fixture'\nversion = '0.1.0'\n",
}
PATCH_FIX = (
    "--- a/src/calc.py\n"
    "+++ b/src/calc.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def add(a: int, b: int) -> int:\n"
    "-    return a - b\n"
    "+    return a + b\n"
)


def _make_supervisor_and_client(
    tmp_path: Path,
    driver: Any,
    *,
    handler: Any,
    dep_cache: TenantDependencyCacheManager | None = None,
) -> tuple[WorkerSupervisor, Any]:
    state_dir = tmp_path / "state"
    signer = ExternalResultSigner.generate(
        key_id="s4-e2e-signer-01",
        trust_domain="red2pr.internal",
        not_before=datetime.now(tz=UTC) - timedelta(minutes=1),
    )
    signer.save_to_directory(state_dir)
    worker_id = new_uuid7()
    credentials = MtlsWorkerCredentials(
        worker_id=worker_id,
        spiffe_id=f"spiffe://red2pr.internal/worker/{worker_id}",
        cert_serial="01",
        cert_fingerprint_sha256="a" * 64,
        cert_expires_at=datetime.now(tz=UTC) + timedelta(days=1),
        client_key_pem="unused-in-mock-transport",
        client_cert_pem="unused-in-mock-transport",
        ca_cert_pem="unused-in-mock-transport",
        signer_key_id=signer.key_id,
        isolation_mode="oci_trusted_local",
        trust_domain="red2pr.internal",
    )
    supervisor = WorkerSupervisor(
        credentials=credentials,
        signer=signer,
        driver=driver,
        scratch_dir=tmp_path / "scratch",
        state_dir=state_dir,
        allow_trusted_local_mode=True,
        dep_cache_manager=dep_cache or TenantDependencyCacheManager(state_dir / "dep-cache"),
    )
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), base_url="https://controlplane.invalid"
    )
    return supervisor, client


def _poll_handler(
    jobs: list[tuple[SandboxJobV1, bytes, str | None]],
    uploads: dict[tuple[str, str], bytes],
    results: dict[str, ResultV1],
) -> Any:
    queue = list(jobs)

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/poll"):
            job, tar_bytes, patch_text = queue.pop(0)
            poll_body = WorkerPollResponse(
                worker_status="online",
                sandbox_job=job,
                source_archive_b64=base64.b64encode(tar_bytes).decode("ascii"),
                patch_diff_text=patch_text,
            )
            return httpx.Response(200, json=poll_body.model_dump(mode="json"))
        if path.endswith("/heartbeat"):
            job_id = path.split("/jobs/")[1].split("/")[0]
            hb_body = WorkerJobHeartbeatResponse(
                job_id=job_id,
                lease_epoch=1,
                lease_expires_at=datetime.now(tz=UTC) + timedelta(minutes=5),
                cancel_requested=False,
            )
            return httpx.Response(200, json=hb_body.model_dump(mode="json"))
        if path.endswith("/upload"):
            req = WorkerArtifactUploadRequest.model_validate_json(request.content)
            job_id = path.split("/jobs/")[1].split("/")[0]
            payload = base64.b64decode(req.content_b64.encode("ascii"))
            uploads[(job_id, req.slot_name)] = payload
            upload_body = WorkerArtifactUploadResponse(
                artifact_ref=ResultArtifactRef(
                    id=new_uuid7(),
                    digest=hashlib.sha256(payload).hexdigest(),
                    size=len(payload),
                ),
                remaining_output_bytes=4_194_304,
            )
            return httpx.Response(201, json=upload_body.model_dump(mode="json"))
        if path.endswith("/result"):
            result = ResultV1.model_validate_json(request.content)
            results[result.job_id] = result
            receipt_body = WorkerJobResultReceipt(
                job_id=result.job_id, lease_epoch=result.lease_epoch, accepted=True
            )
            return httpx.Response(200, json=receipt_body.model_dump(mode="json"))
        return httpx.Response(404, json={"detail": "unexpected path"})

    return handler


def test_supervisor_pytest_red_green_signed_result(
    docker_binary: str,
    built_runner_digests: dict[str, str],
    e2e_driver: RootlessOciCliDriver,
    tmp_path: Path,
) -> None:
    """Sandbox A red -> Sandbox B green via the real supervisor loop.

    Poll/heartbeat/upload/result ride a MockTransport mTLS-shaped client;
    execution, signing, JUnit collection and cleanup are the production
    paths against real containers.
    """
    digest = built_runner_digests["python-pytest-linux"]
    tar_bytes = _tar_bytes(PYTEST_RED_FILES)
    archive_digest = hashlib.sha256(tar_bytes).hexdigest()
    job_a = _make_job(
        profile_id="python-pytest-linux",
        image_digest=digest,
        command_ids=["pytest-repro"],
        source_archive_digest=archive_digest,
    )
    patch_digest = hashlib.sha256(PATCH_FIX.encode("utf-8")).hexdigest()
    job_b = _make_job(
        profile_id="python-pytest-linux",
        image_digest=digest,
        command_ids=["pytest-repro"],
        patch_digest=patch_digest,
        source_archive_digest=archive_digest,
    )
    poll_queue: list[tuple[SandboxJobV1, str | None]] = [(job_a, None), (job_b, PATCH_FIX)]
    uploads: dict[tuple[str, str], bytes] = {}
    results: dict[str, ResultV1] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/poll"):
            job, patch_text = poll_queue.pop(0)
            poll_body = WorkerPollResponse(
                worker_status="online",
                sandbox_job=job,
                source_archive_b64=base64.b64encode(tar_bytes).decode("ascii"),
                patch_diff_text=patch_text,
            )
            return httpx.Response(200, json=poll_body.model_dump(mode="json"))
        if path.endswith("/heartbeat"):
            job_id = path.split("/jobs/")[1].split("/")[0]
            hb_body = WorkerJobHeartbeatResponse(
                job_id=job_id,
                lease_epoch=1,
                lease_expires_at=datetime.now(tz=UTC) + timedelta(minutes=5),
                cancel_requested=False,
            )
            return httpx.Response(200, json=hb_body.model_dump(mode="json"))
        if path.endswith("/upload"):
            req = WorkerArtifactUploadRequest.model_validate_json(request.content)
            job_id = path.split("/jobs/")[1].split("/")[0]
            payload = base64.b64decode(req.content_b64.encode("ascii"))
            uploads[(job_id, req.slot_name)] = payload
            upload_body = WorkerArtifactUploadResponse(
                artifact_ref=ResultArtifactRef(
                    id=new_uuid7(),
                    digest=hashlib.sha256(payload).hexdigest(),
                    size=len(payload),
                ),
                remaining_output_bytes=4_194_304,
            )
            return httpx.Response(201, json=upload_body.model_dump(mode="json"))
        if path.endswith("/result"):
            result = ResultV1.model_validate_json(request.content)
            results[result.job_id] = result
            receipt_body = WorkerJobResultReceipt(
                job_id=result.job_id, lease_epoch=result.lease_epoch, accepted=True
            )
            return httpx.Response(200, json=receipt_body.model_dump(mode="json"))
        return httpx.Response(404, json={"detail": "unexpected path"})

    state_dir = tmp_path / "state"
    scratch_dir = tmp_path / "scratch"
    signer = ExternalResultSigner.generate(
        key_id="s4-e2e-signer-01",
        trust_domain="red2pr.internal",
        not_before=datetime.now(tz=UTC) - timedelta(minutes=1),
    )
    signer.save_to_directory(state_dir)
    worker_id = new_uuid7()
    credentials = MtlsWorkerCredentials(
        worker_id=worker_id,
        spiffe_id=f"spiffe://red2pr.internal/worker/{worker_id}",
        cert_serial="01",
        cert_fingerprint_sha256="a" * 64,
        cert_expires_at=datetime.now(tz=UTC) + timedelta(days=1),
        client_key_pem="unused-in-mock-transport",
        client_cert_pem="unused-in-mock-transport",
        ca_cert_pem="unused-in-mock-transport",
        signer_key_id=signer.key_id,
        isolation_mode="oci_trusted_local",
        trust_domain="red2pr.internal",
    )
    supervisor = WorkerSupervisor(
        credentials=credentials,
        signer=signer,
        driver=e2e_driver,
        scratch_dir=scratch_dir,
        state_dir=state_dir,
        allow_trusted_local_mode=True,
        dep_cache_manager=TenantDependencyCacheManager(state_dir / "dep-cache"),
    )

    async def _run_cycles() -> tuple[Any, Any]:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler), base_url="https://controlplane.invalid"
        ) as client:
            out_a = await supervisor.poll_and_execute_once(client)
            _assert_container_gone(docker_binary, str(job_a.job_id))
            out_b = await supervisor.poll_and_execute_once(client)
            _assert_container_gone(docker_binary, str(job_b.job_id))
            return out_a, out_b

    out_a, out_b = asyncio.run(_run_cycles())
    assert out_a is not None and out_a.disposition == "completed"
    assert out_b is not None and out_b.disposition == "completed"
    assert out_a.result is not None and out_a.result.exit_code != 0
    assert out_a.result.passed_cleanly() is False
    assert out_b.result is not None and out_b.result.exit_code == 0
    assert out_b.result.passed_cleanly() is True

    junit_a = uploads[(str(job_a.job_id), "junit_xml")].decode("utf-8")
    assert "failures=" in junit_a
    junit_b = uploads[(str(job_b.job_id), "junit_xml")].decode("utf-8")
    assert 'failures="0"' in junit_b

    ring = KeyRing([signer.public_key_record])
    for signed in (out_a.result, out_b.result):
        verify_model_ed25519(
            signed, keyring=ring, domain=DOMAIN_RESULT_V1, signed_at=datetime.now(tz=UTC)
        )
        assert results[signed.job_id].signature == signed.signature
    assert not supervisor.is_quarantined


def _install_node_fixture(
    root: Path, *, green_calc: str, files: dict[str, str]
) -> tuple[bytes, bytes]:
    """Host-install a real Jest/Vitest tree with npm; return (red, green) tars."""
    npm = shutil.which("npm")
    assert npm is not None, "npm is required to install the real Jest/Vitest fixture"
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    proc = subprocess.run(  # noqa: S603 - fixed argv list, no shell
        [npm, "install", "--ignore-scripts", "--no-audit", "--no-fund"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )
    assert proc.returncode == 0, f"npm install failed: {(proc.stdout + proc.stderr)[-2000:]}"
    red_tar = _tar_dir_bytes(root)
    # Flip the implementation to green and re-tar the identical tree.
    calc_js = root / "src" / "calc.js"
    calc_js.write_text(green_calc, encoding="utf-8")
    green_tar = _tar_dir_bytes(root)
    calc_js.write_text("export function add(a, b) { return a - b; }\n", encoding="utf-8")
    return red_tar, green_tar


@pytest.fixture(scope="session")
def jest_tars(tmp_path_factory: pytest.TempPathFactory) -> tuple[bytes, bytes]:
    return _install_node_fixture(
        tmp_path_factory.mktemp("jest-fixture"),
        green_calc="function add(a, b) { return a + b; }\nmodule.exports = { add };\n",
        files={
            "package.json": json.dumps(
                {
                    "name": "s4-jest-fixture",
                    "private": True,
                    "type": "commonjs",
                    "devDependencies": {"jest": "29.7.0"},
                }
            ),
            "src/calc.js": "function add(a, b) { return a - b; }\nmodule.exports = { add };\n",
            "tests/calc.test.js": (
                "const { add } = require('../src/calc');\n"
                "test('adds', () => { expect(add(2, 3)).toBe(5); });\n"
            ),
        },
    )


@pytest.fixture(scope="session")
def vitest_tars(tmp_path_factory: pytest.TempPathFactory) -> tuple[bytes, bytes]:
    return _install_node_fixture(
        tmp_path_factory.mktemp("vitest-fixture"),
        green_calc="export function add(a, b) { return a + b; }\n",
        files={
            "package.json": json.dumps(
                {
                    "name": "s4-vitest-fixture",
                    "private": True,
                    "type": "module",
                    "devDependencies": {"vitest": "3.2.4"},
                }
            ),
            "src/calc.js": "export function add(a, b) { return a - b; }\n",
            "tests/calc.test.js": (
                "import { test, expect } from 'vitest';\n"
                "import { add } from '../src/calc.js';\n"
                "test('adds', () => { expect(add(2, 3)).toBe(5); });\n"
            ),
        },
    )


def test_jest_red_green_real_container(
    docker_binary: str,
    built_runner_digests: dict[str, str],
    e2e_driver: RootlessOciCliDriver,
    jest_tars: tuple[bytes, bytes],
    tmp_path: Path,
) -> None:
    digest = built_runner_digests["node-jest-linux"]
    red_tar, green_tar = jest_tars
    job_red = _make_job(
        profile_id="node-jest-linux", image_digest=digest, command_ids=["jest-repro"]
    )
    res_red, _dirs, _inv = _execute_via_driver(
        e2e_driver, job_red, scratch_root=tmp_path / "jest-red", tar_bytes=red_tar
    )
    assert res_red.exit_code != 0, res_red.stderr_bytes.decode("utf-8", "replace")[-2000:]
    _assert_container_gone(docker_binary, str(job_red.job_id))

    job_green = _make_job(
        profile_id="node-jest-linux", image_digest=digest, command_ids=["jest-repro"]
    )
    res_green, _dirs2, _inv2 = _execute_via_driver(
        e2e_driver, job_green, scratch_root=tmp_path / "jest-green", tar_bytes=green_tar
    )
    assert res_green.exit_code == 0, res_green.stderr_bytes.decode("utf-8", "replace")[-2000:]
    assert b"1 passed" in res_green.stdout_bytes + res_green.stderr_bytes
    # Sampled peak may legitimately stay 0 for very short-lived guests
    # (first stats poll can miss); it must never exceed the job cap.
    assert res_green.resource_usage.max_memory_bytes <= job_green.resource_limits.memory_bytes
    _assert_container_gone(docker_binary, str(job_green.job_id))


def test_vitest_red_green_real_container(
    docker_binary: str,
    built_runner_digests: dict[str, str],
    e2e_driver: RootlessOciCliDriver,
    vitest_tars: tuple[bytes, bytes],
    tmp_path: Path,
) -> None:
    digest = built_runner_digests["node-vitest-linux"]
    red_tar, green_tar = vitest_tars
    job_red = _make_job(
        profile_id="node-vitest-linux", image_digest=digest, command_ids=["vitest-repro"]
    )
    res_red, _dirs, _inv = _execute_via_driver(
        e2e_driver, job_red, scratch_root=tmp_path / "vitest-red", tar_bytes=red_tar
    )
    assert res_red.exit_code != 0, res_red.stderr_bytes.decode("utf-8", "replace")[-2000:]
    _assert_container_gone(docker_binary, str(job_red.job_id))

    job_green = _make_job(
        profile_id="node-vitest-linux", image_digest=digest, command_ids=["vitest-repro"]
    )
    res_green, dirs_green, _inv2 = _execute_via_driver(
        e2e_driver, job_green, scratch_root=tmp_path / "vitest-green", tar_bytes=green_tar
    )
    assert res_green.exit_code == 0, res_green.stderr_bytes.decode("utf-8", "replace")[-2000:]
    junit = (dirs_green.output_dir / "junit_xml").read_bytes().decode("utf-8")
    assert 'failures="0"' in junit
    _assert_container_gone(docker_binary, str(job_green.job_id))


HOSTILE_FILES: dict[str, bytes] = {
    "tests/test_hostile.py": b"""import os
import socket
import subprocess

import pytest


def test_guest_env_has_no_host_secrets():
    # SEC-006: host RED2PR_* secrets must never reach the guest env.
    assert "RED2PR_SECRET_CANARY" not in os.environ
    assert not any(key.startswith("RED2PR_") for key in os.environ)


def test_guest_network_is_none():
    # SEC-014: no egress route exists inside the guest.
    with pytest.raises(OSError):
        socket.create_connection(("1.1.1.1", 80), timeout=3)


def test_no_runtime_socket_visible():
    # SEC-006/SEC-029: the host runtime socket is never guest-visible.
    assert not os.path.exists("/var/run/docker.sock")
    assert not os.path.exists("/run/docker.sock")
    assert not os.path.exists("/run/podman/podman.sock")


def test_fork_bomb_is_contained_by_pids_limit():
    # SEC-013: spawning past the pids cap must fail inside the guest
    # instead of consuming the host pid space.
    procs = []
    blocked = False
    try:
        try:
            for _ in range(400):
                procs.append(subprocess.Popen(["sleep", "30"]))
        except OSError:
            blocked = True
        assert blocked, "fork bomb was not contained by pids limit"
    finally:
        for proc in procs:
            proc.terminate()
""",
    "pyproject.toml": b"[project]\nname = 'hostile-fixture'\nversion = '0.1.0'\n",
}

MEMORY_HOG_FILE: bytes = b"""def test_memory_hog_is_contained():
    # Uncaught: the cgroup cap surfaces as MemoryError (test error) or an
    # OOM kill of the guest process; either way the run never passes.
    chunks = []
    while True:
        chunk = bytearray(64 * 1024 * 1024)
        chunk[0] = 1
        chunks.append(chunk)
"""


def test_sec006_014_013pids_hostile_guest_contained(
    docker_binary: str,
    built_runner_digests: dict[str, str],
    e2e_driver: RootlessOciCliDriver,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("RED2PR_SECRET_CANARY", "s4-canary-must-not-leak")
    digest = built_runner_digests["python-pytest-linux"]
    job = _make_job(
        profile_id="python-pytest-linux",
        image_digest=digest,
        command_ids=["pytest-targeted"],
        pids=64,
        memory_bytes=512 * 1024 * 1024,
    )
    result, _dirs, _inv = _execute_via_driver(
        e2e_driver,
        job,
        scratch_root=tmp_path / "hostile",
        tar_bytes=_tar_bytes(HOSTILE_FILES),
    )
    combined = result.stdout_bytes + result.stderr_bytes
    assert b"s4-canary-must-not-leak" not in combined
    assert result.exit_code == 0, combined.decode("utf-8", "replace")[-3000:]
    _assert_container_gone(docker_binary, str(job.job_id))


def test_sec013_memory_cap_contained(
    docker_binary: str,
    built_runner_digests: dict[str, str],
    e2e_driver: RootlessOciCliDriver,
    tmp_path: Path,
) -> None:
    digest = built_runner_digests["python-pytest-linux"]
    job = _make_job(
        profile_id="python-pytest-linux",
        image_digest=digest,
        command_ids=["pytest-targeted"],
        memory_bytes=256 * 1024 * 1024,
    )
    files = {
        "tests/test_memory_hog.py": MEMORY_HOG_FILE,
        "pyproject.toml": b"[project]\nname = 'hog-fixture'\nversion = '0.1.0'\n",
    }
    result, _dirs, _inv = _execute_via_driver(
        e2e_driver, job, scratch_root=tmp_path / "hog", tar_bytes=_tar_bytes(files)
    )
    # Contained: the guest run fails (OOM kill or MemoryError exit) and
    # is never reported as a clean pass; the host stays healthy.
    assert result.exit_code != 0 or result.oom_killed
    assert result.resource_usage.max_memory_bytes <= 256 * 1024 * 1024 + 64 * 1024 * 1024
    _assert_container_gone(docker_binary, str(job.job_id))


DISK_FILL_FILE: bytes = b"""import os


def test_disk_fill_is_watchdog_contained():
    # M2: writing far past the job disk budget must get the guest killed
    # mid-run by the total-write watchdog, never a clean pass.
    for i in range(60):
        with open(f"/output/fill-{i:02d}.bin", "wb") as fh:
            fh.write(b"x" * (2 * 1024 * 1024))
    raise AssertionError("disk fill was not contained")
"""


def test_sec013_disk_write_watchdog_contained(
    docker_binary: str,
    built_runner_digests: dict[str, str],
    e2e_driver: RootlessOciCliDriver,
    tmp_path: Path,
) -> None:
    digest = built_runner_digests["python-pytest-linux"]
    job = _make_job(
        profile_id="python-pytest-linux",
        image_digest=digest,
        command_ids=["pytest-targeted"],
        disk_bytes=16 * 1024 * 1024,
    )
    files = {
        "tests/test_disk_fill.py": DISK_FILL_FILE,
        "pyproject.toml": b"[project]\nname = 'fill-fixture'\nversion = '0.1.0'\n",
    }
    result, _dirs, _inv = _execute_via_driver(
        e2e_driver, job, scratch_root=tmp_path / "fill", tar_bytes=_tar_bytes(files)
    )
    assert result.exit_code != 0 or result.oom_killed or result.infrastructure_error
    _assert_container_gone(docker_binary, str(job.job_id))


COLD_PY_FILES: dict[str, bytes] = {
    "pyproject.toml": (
        b"[build-system]\n"
        b'requires = ["setuptools>=68"]\n'
        b'build-backend = "setuptools.build_meta"\n\n'
        b"[project]\nname = 'calc-fixture'\nversion = '0.1.0'\n\n"
        b"[tool.setuptools.packages.find]\nwhere = ['src']\n"
    ),
    "src/calc/__init__.py": b"def add(a: int, b: int) -> int:\n    return a + b\n",
    "tests/test_calc.py": (
        b"from calc import add\n\n\ndef test_add():\n    assert add(2, 3) == 5\n"
    ),
}


def test_cold_bootstrap_python_succeeds_and_runs_green(
    docker_binary: str,
    built_runner_digests: dict[str, str],
    e2e_driver: RootlessOciCliDriver,
    tmp_path: Path,
) -> None:
    """C1: cache-miss python job bootstraps in-guest, seals, runs green."""
    digest = built_runner_digests["python-pytest-linux"]
    tar_bytes = _tar_bytes(COLD_PY_FILES)
    job = _make_job(
        profile_id="python-pytest-linux",
        image_digest=digest,
        command_ids=["pytest-targeted"],
        dependency_lock_digest=hashlib.sha256(b"uv.lock:cold-py").hexdigest(),
        source_archive_digest=hashlib.sha256(tar_bytes).hexdigest(),
    )
    uploads: dict[tuple[str, str], bytes] = {}
    results: dict[str, ResultV1] = {}
    handler = _poll_handler([(job, tar_bytes, None)], uploads, results)
    dep_cache = TenantDependencyCacheManager(tmp_path / "state" / "dep-cache")
    supervisor, client = _make_supervisor_and_client(
        tmp_path, e2e_driver, handler=handler, dep_cache=dep_cache
    )

    async def _run() -> Any:
        async with client:
            return await supervisor.poll_and_execute_once(client)

    outcome = asyncio.run(_run())
    assert outcome is not None and outcome.disposition == "completed"
    assert outcome.result is not None and outcome.result.exit_code == 0, uploads.get(
        (str(job.job_id), "stderr")
    )
    assert outcome.result.passed_cleanly() is True
    sealed = dep_cache.resolve_verified_readonly_dir(
        workspace_id=str(job.workspace_id),
        profile_id="python-pytest-linux",
        dependency_lock_digest=str(job.dependency_lock_digest),
    )
    assert sealed is not None
    assert (sealed / "site-packages" / "calc").is_dir()
    _assert_container_gone(docker_binary, str(job.job_id))


def test_cold_bootstrap_node_jest_succeeds_and_runs_green(
    docker_binary: str,
    built_runner_digests: dict[str, str],
    e2e_driver: RootlessOciCliDriver,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C1: cache-miss jest job seeds store host-side, bootstraps, runs green."""
    _pnpm_bin = shutil.which("pnpm")
    if _pnpm_bin is not None:
        pnpm_cmd = [_pnpm_bin]
    else:
        _corepack = shutil.which("corepack")
        assert _corepack is not None, "pnpm/corepack required for the cold jest fixture"
        # Pin to the guest Corepack version: unpinned `corepack pnpm`
        # resolves latest, whose lockfile/metadata the guest 9.15.9
        # offline install cannot consume (CI failure on 3eb5afc).
        pnpm_cmd = [_corepack, "pnpm@9.15.9"]
    fixture = tmp_path / "cold-jest-src"
    (fixture / "src").mkdir(parents=True)
    (fixture / "tests").mkdir()
    (fixture / "package.json").write_text(
        json.dumps(
            {
                "name": "s4-cold-jest",
                "private": True,
                "devDependencies": {"jest": "29.7.0"},
            }
        ),
        encoding="utf-8",
    )
    (fixture / "src" / "calc.js").write_text(
        "function add(a, b) { return a + b; }\nmodule.exports = { add };\n",
        encoding="utf-8",
    )
    (fixture / "tests" / "calc.test.js").write_text(
        "const { add } = require('../src/calc');\n"
        "test('adds', () => { expect(add(2, 3)).toBe(5); });\n",
        encoding="utf-8",
    )
    lockfile = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [*pnpm_cmd, "install", "--lockfile-only", "--ignore-scripts"],
        cwd=fixture,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert lockfile.returncode == 0, (lockfile.stdout + lockfile.stderr)[-2000:]
    # Tar BEFORE the host install below so the guest fixture has no
    # node_modules: the guest must bootstrap offline from the seed store.
    tar_bytes = _tar_dir_bytes(fixture)  # lockfile only, no node_modules
    # Seed mirrors the /dep-cache layout: pnpm store + XDG cache metadata
    # (pnpm fetch alone lacks metadata, so offline installs miss tarballs).
    seed_dir = tmp_path / "pnpm-seed-store"
    seed_install = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [*pnpm_cmd, "install", "--ignore-scripts", f"--store-dir={seed_dir / 'pnpm'}"],
        cwd=fixture,
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
        env={
            **os.environ,
            "XDG_CACHE_HOME": str(seed_dir / "xdg-cache"),
            # Keep the host corepack cache reachable (pnpm shim) even
            # though XDG_CACHE_HOME is redirected into the seed tree.
            "COREPACK_HOME": os.environ.get(
                "COREPACK_HOME", str(Path.home() / ".cache" / "node" / "corepack")
            ),
        },
    )
    assert seed_install.returncode == 0, (seed_install.stdout + seed_install.stderr)[-2000:]
    monkeypatch.setenv("RED2PR_DEP_CACHE_SEED_DIR", str(seed_dir))
    lock_digest = hashlib.sha256((fixture / "pnpm-lock.yaml").read_bytes()).hexdigest()
    digest = built_runner_digests["node-jest-linux"]
    job = _make_job(
        profile_id="node-jest-linux",
        image_digest=digest,
        command_ids=["jest-repro"],
        dependency_lock_digest=lock_digest,
        source_archive_digest=hashlib.sha256(tar_bytes).hexdigest(),
    )
    uploads: dict[tuple[str, str], bytes] = {}
    results: dict[str, ResultV1] = {}
    handler = _poll_handler([(job, tar_bytes, None)], uploads, results)
    dep_cache = TenantDependencyCacheManager(tmp_path / "state" / "dep-cache")
    supervisor, client = _make_supervisor_and_client(
        tmp_path, e2e_driver, handler=handler, dep_cache=dep_cache
    )

    async def _run() -> Any:
        async with client:
            return await supervisor.poll_and_execute_once(client)

    outcome = asyncio.run(_run())
    assert outcome is not None and outcome.disposition == "completed"
    assert outcome.result is not None and outcome.result.exit_code == 0
    assert outcome.result.passed_cleanly() is True
    sealed = dep_cache.resolve_verified_readonly_dir(
        workspace_id=str(job.workspace_id),
        profile_id="node-jest-linux",
        dependency_lock_digest=lock_digest,
    )
    assert sealed is not None
    _assert_container_gone(docker_binary, str(job.job_id))


def test_bootstrap_failure_fails_job_not_daemon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """C1: bootstrap exit!=0 => signed infrastructure_error result, cycle completes."""
    monkeypatch.delenv("RED2PR_RUNNER_DIGEST_MANIFEST", raising=False)
    monkeypatch.delenv("RED2PR_RELEASE_MANIFEST", raising=False)
    monkeypatch.setenv("RED2PR_ENV", "production")

    class _FailingDriver:
        isolation_mode = "oci_trusted_local"
        runtime_binary_name = "podman"

        async def probe_isolation(self) -> Any:
            from py_contracts.worker import WorkerIsolationAttestation

            return WorkerIsolationAttestation(
                host_id="stub-host",
                runtime_name="stub",
                isolation_mode="oci_trusted_local",
                rootless_verified=False,
                seccomp_verified=True,
                no_new_privileges_verified=True,
                network_none_supported=True,
                cpu_limit=2,
                memory_limit_bytes=2_147_483_648,
                disk_limit_bytes=10_737_418_240,
                pids_limit=256,
                runtime_checks={
                    "cap_drop_all": True,
                    "rootfs_readonly": True,
                    "no_runtime_socket": True,
                },
            )

        async def execute_job(
            self, job: Any, *, invocation: Any, dirs: Any, cancel_event: Any
        ) -> Any:
            return GuestExecutionResult(
                exit_code=1,
                timed_out=False,
                cancelled=False,
                oom_killed=False,
                infrastructure_error=False,
                stdout_bytes=b"",
                stderr_bytes=b"pip boom",
                stdout_truncated=False,
                stderr_truncated=False,
                resource_usage=SandboxResourceUsage(
                    wall_ms=1, max_memory_bytes=0, disk_written_bytes=0, output_bytes=0
                ),
                isolation_checks=(),
                output_files={},
            )

        async def force_kill_job(self, job_id: str) -> Any:
            return ()

        async def run_self_test(self) -> Any:
            return True, (), "stub"

    manifest = REVIEWED_PROFILE_MANIFESTS["python-pytest-linux"]
    tar_bytes = _tar_bytes(COLD_PY_FILES)
    job = _make_job(
        profile_id="python-pytest-linux",
        image_digest=manifest.image_digest,
        command_ids=["pytest-targeted"],
        dependency_lock_digest="3" * 64,
        source_archive_digest=hashlib.sha256(tar_bytes).hexdigest(),
    )
    uploads: dict[tuple[str, str], bytes] = {}
    results: dict[str, ResultV1] = {}
    handler = _poll_handler([(job, tar_bytes, None)], uploads, results)
    supervisor, client = _make_supervisor_and_client(tmp_path, _FailingDriver(), handler=handler)

    async def _run() -> Any:
        async with client:
            return await supervisor.poll_and_execute_once(client)

    outcome = asyncio.run(_run())
    assert outcome is not None and outcome.disposition == "completed"
    assert outcome.result is not None
    assert outcome.result.termination == "infrastructure_error"
    assert outcome.result.exit_code is None
    assert not supervisor.is_quarantined


def test_bootstrap_symlink_planting_fails_job_not_daemon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Required: hostile bootstrap plants symlink in staging, exits 0.

    Sealing must reject it and the job must fail as signed
    `infrastructure_error` (never escape the poll cycle / kill daemon).
    """
    monkeypatch.delenv("RED2PR_RUNNER_DIGEST_MANIFEST", raising=False)
    monkeypatch.delenv("RED2PR_RELEASE_MANIFEST", raising=False)
    monkeypatch.setenv("RED2PR_ENV", "production")

    class _SymlinkDriver:
        isolation_mode = "oci_trusted_local"
        runtime_binary_name = "podman"

        async def probe_isolation(self) -> Any:
            from py_contracts.worker import WorkerIsolationAttestation

            return WorkerIsolationAttestation(
                host_id="stub-host",
                runtime_name="stub",
                isolation_mode="oci_trusted_local",
                rootless_verified=False,
                seccomp_verified=True,
                no_new_privileges_verified=True,
                network_none_supported=True,
                cpu_limit=2,
                memory_limit_bytes=2_147_483_648,
                disk_limit_bytes=10_737_418_240,
                pids_limit=256,
                runtime_checks={
                    "cap_drop_all": True,
                    "rootfs_readonly": True,
                    "no_runtime_socket": True,
                },
            )

        async def execute_job(
            self, job: Any, *, invocation: Any, dirs: Any, cancel_event: Any
        ) -> Any:
            mount = next(m for m in invocation.mounts if ":/dep-cache" in m)
            staging = Path(mount.split(":/dep-cache")[0])
            (staging / "evil-link").symlink_to("/etc/passwd")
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

        async def force_kill_job(self, job_id: str) -> Any:
            return ()

        async def run_self_test(self) -> Any:
            return True, (), "stub"

    manifest = REVIEWED_PROFILE_MANIFESTS["python-pytest-linux"]
    tar_bytes = _tar_bytes(COLD_PY_FILES)
    job = _make_job(
        profile_id="python-pytest-linux",
        image_digest=manifest.image_digest,
        command_ids=["pytest-targeted"],
        dependency_lock_digest="3" * 64,
        source_archive_digest=hashlib.sha256(tar_bytes).hexdigest(),
    )
    uploads: dict[tuple[str, str], bytes] = {}
    results: dict[str, ResultV1] = {}
    handler = _poll_handler([(job, tar_bytes, None)], uploads, results)
    supervisor, client = _make_supervisor_and_client(tmp_path, _SymlinkDriver(), handler=handler)

    async def _run() -> Any:
        async with client:
            return await supervisor.poll_and_execute_once(client)

    outcome = asyncio.run(_run())
    assert outcome is not None and outcome.disposition == "completed"
    assert outcome.result is not None
    assert outcome.result.termination == "infrastructure_error"
    assert outcome.result.exit_code is None
    assert not supervisor.is_quarantined


def test_dep_cache_mounted_readonly_in_real_run(
    docker_binary: str,
    built_runner_digests: dict[str, str],
    e2e_driver: RootlessOciCliDriver,
    tmp_path: Path,
) -> None:
    """Seeded tenant cache mounts :ro; guest cannot write through it (SEC-036)."""
    digest = built_runner_digests["python-pytest-linux"]
    lock_digest = hashlib.sha256(b"uv.lock:s4-e2e").hexdigest()
    workspace_id = "019a0000-0000-7000-8000-0000000000s4".replace("s", "5")
    cache_mgr = TenantDependencyCacheManager(tmp_path / "dep-cache-root")
    cache_mgr.populate_cache_entry(
        workspace_id=workspace_id,
        profile_id="python-pytest-linux",
        dependency_lock_digest=lock_digest,
        files={"wheels/dummy-1.0.0-py3-none-any.whl": b"verified-fixture-wheel"},
    )
    cache_dir = cache_mgr.resolve_verified_readonly_dir(
        workspace_id=workspace_id,
        profile_id="python-pytest-linux",
        dependency_lock_digest=lock_digest,
    )
    assert cache_dir is not None

    job = _make_job(
        profile_id="python-pytest-linux",
        image_digest=digest,
        command_ids=["pytest-targeted"],
        dependency_lock_digest=lock_digest,
    )
    job = job.model_copy(update={"workspace_id": workspace_id})
    cleaner = EphemeralWorkspaceCleaner(tmp_path / "scratch-cache")
    dirs = cleaner.prepare_job_directories(job.job_id)
    safe_extract_source_archive(_tar_bytes(PYTEST_RED_FILES), worktree_dir=dirs.worktree_dir)
    seccomp_path = write_seccomp_profile(tmp_path / "seccomp-cache")
    invocation = build_hardened_oci_invocation(
        job,
        dirs=dirs,
        seccomp_profile_path=seccomp_path,
        runtime_binary=e2e_driver.runtime_binary_name,
        isolation_mode=e2e_driver.isolation_mode,
        readonly_dep_cache_dir=cache_dir,
    )
    assert any(":/dep-cache:ro" in m for m in invocation.mounts)
    # Green variant: patch the worktree host-side to the fixed source.
    (dirs.worktree_dir / "src" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8"
    )
    result = asyncio.run(
        e2e_driver.execute_job(job, invocation=invocation, dirs=dirs, cancel_event=asyncio.Event())
    )
    assert result.exit_code == 0, result.stderr_bytes.decode("utf-8", "replace")[-2000:]
    _assert_container_gone(docker_binary, str(job.job_id))


def test_custom_runner_image_builds_and_runs(
    docker_binary: str, built_runner_digests: dict[str, str], tmp_path: Path
) -> None:
    """The VM-tier custom Dockerfile at least builds a runnable image."""
    del built_runner_digests  # session fixture already built it
    seccomp_path = write_seccomp_profile(tmp_path / "seccomp-custom")
    proc = subprocess.run(  # noqa: S603 - fixed argv list, no shell
        [
            docker_binary,
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            f"--security-opt=seccomp={seccomp_path}",
            "--user=65534:65534",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=67108864",
            "ghcr.io/nguywnben/red2pr-runner-custom-linux-declared:e2e",
            "python3",
            "-m",
            "pytest",
            "--version",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-2000:]
    assert "pytest" in (proc.stdout + proc.stderr)
