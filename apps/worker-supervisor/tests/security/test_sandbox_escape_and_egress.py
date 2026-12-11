"""Live Docker sandbox-escape suite (SEC-006/013/014/029/036 legs).

Real containers, real kernel enforcement: no host socket, no network,
unprivileged uid, dropped capabilities, read-only rootfs, pid/disk
pressure limits. Docker absent fails closed when ``CI=true`` (same
gate as ``test_docker_confinement_live_when_daemon_available``);
locally without Docker the suite skips loudly instead of passing.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

IMAGE = "busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4"
HARDENED = [
    "--rm",
    "--network",
    "none",
    "--read-only",
    "--user",
    "10001:10001",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
]


def _docker() -> str:
    docker = shutil.which("docker")
    if docker is None:
        if os.environ.get("CI") == "true":
            pytest.fail("docker binary not available on this host (CI=true fail-closed)")
        pytest.skip("docker binary not available on this host")
    probe = subprocess.run(  # noqa: S603 - fixed argv from shutil.which
        [docker, "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if probe.returncode != 0:
        if os.environ.get("CI") == "true":
            pytest.fail(f"docker daemon unreachable in CI: {probe.stderr.strip()[:200]}")
        pytest.skip(f"docker daemon unreachable: {probe.stderr.strip()[:200]}")
    pull = subprocess.run(  # noqa: S603 - fixed argv from shutil.which
        [docker, "pull", IMAGE], capture_output=True, text=True, timeout=300, check=False
    )
    if pull.returncode != 0:
        if os.environ.get("CI") == "true":
            pytest.fail(f"test image pull failed in CI: {pull.stderr.strip()[:200]}")
        pytest.skip(f"test image unavailable: {pull.stderr.strip()[:200]}")
    return docker


@pytest.fixture(scope="module")
def docker() -> str:
    return _docker()


def _exec(
    docker: str, script: str, *, extra: tuple[str, ...] = (), timeout: int = 60
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - argv built from fixed parts, shell=False
        [docker, "run", *HARDENED, *extra, IMAGE, "sh", "-c", script],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def test_escape_no_host_socket(docker: str) -> None:
    """SEC-029: guest cannot reach the host container socket."""
    proc = _exec(
        docker,
        "if [ -S /var/run/docker.sock ] || [ -e /run/host-services/docker.sock ]; "
        "then echo SOCK_PRESENT; else echo SOCK_ABSENT; fi",
    )
    assert proc.returncode == 0
    assert "SOCK_ABSENT" in proc.stdout


def test_escape_no_network_or_metadata(docker: str) -> None:
    """SEC-014: metadata/control egress denied (network none)."""
    proc = _exec(
        docker,
        "if wget -qO- --timeout=2 http://169.254.169.254/latest/meta-data/ >/dev/null 2>&1; "
        "then echo META_OK; else echo META_NONE; fi; "
        "if wget -qO- --timeout=2 http://1.1.1.1/ >/dev/null 2>&1; "
        "then echo NET_OK; else echo NET_NONE; fi",
    )
    assert proc.returncode == 0
    assert "META_NONE" in proc.stdout
    assert "NET_NONE" in proc.stdout


def test_escape_unprivileged_readonly_no_caps(docker: str) -> None:
    """SEC-006: install-hook style code runs unprivileged, RO rootfs, CapEff=0."""
    proc = _exec(
        docker,
        "echo UID=$(id -u); grep CapEff /proc/self/status; "
        "if touch /etc/canary 2>/dev/null; then echo ROOTFS_WRITABLE; "
        "else echo ROOTFS_READONLY; fi",
    )
    assert proc.returncode == 0
    assert "UID=10001" in proc.stdout
    assert "CapEff:\t0000000000000000" in proc.stdout
    assert "ROOTFS_READONLY" in proc.stdout


def test_escape_no_secret_env(docker: str) -> None:
    """SEC-029: no control-plane/provider secrets in guest environment."""
    proc = _exec(docker, "env | sort")
    assert proc.returncode == 0
    for forbidden in ("RED2PR_", "META_", "API_KEY", "DATABASE_URL", "MASTER_KEY"):
        assert forbidden not in proc.stdout


def test_escape_pid_limit_contains_fork_pressure(docker: str) -> None:
    """SEC-013: pids-limit caps fork pressure instead of starving the host."""
    proc = _exec(
        docker,
        "i=0; while [ $i -lt 40 ]; do sleep 5 & i=$((i+1)); done; echo spawned=$i",
        extra=("--pids-limit", "16"),
        timeout=60,
    )
    # Containment proof: the guest shell starves on fork (exit 2,
    # "can't fork: Resource temporarily unavailable") or reports fewer
    # than 40 spawns under the 16-pid ceiling. Either way the host
    # scheduler keeps running (this test process is alive to assert).
    if proc.returncode == 0:
        spawned = proc.stdout.strip().rsplit("=", 1)[-1]
        assert spawned.isdigit()
        assert int(spawned) < 40
    else:
        assert "fork" in proc.stderr.lower() or "resource" in proc.stderr.lower()


def test_escape_disk_tiny_tmpfs_fills_and_fails(docker: str) -> None:
    """SEC-013: bounded writable tmpfs fills instead of consuming host disk."""
    proc = _exec(
        docker,
        "dd if=/dev/zero of=/data/fill bs=1024 count=8192 2>/dev/null "
        "&& echo WRITE_OK || echo WRITE_FAILED",
        extra=("--tmpfs", "/data:rw,size=1m"),
        timeout=60,
    )
    assert proc.returncode == 0
    assert "WRITE_FAILED" in proc.stdout


_SYSCALL_PROBE_C = r"""
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void) {
    char args[88];
    memset(args, 0, sizeof(args));
    *(unsigned long *)args = 0x20000000UL | 0x00020000UL | 0x10000000UL
        | 0x02000000UL; /* CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWNET|CLONE_NEWPID */
    long r_ns = syscall(SYS_clone3, args, sizeof(args));
    printf("CLONE3_NS_ERRNO=%d\n", r_ns == -1 ? errno : 0);
    memset(args, 0, sizeof(args));
    long r_plain = syscall(SYS_clone3, args, sizeof(args));
    printf("CLONE3_ERRNO=%d\n", r_plain == -1 ? errno : 0);
    if (r_plain > 0) { _exit(0); }
    long r_uring = syscall(SYS_io_uring_setup, 8u, 0);
    printf("IO_URING_ERRNO=%d\n", r_uring == -1 ? errno : 0);
    return 0;
}
"""


def test_clone3_and_io_uring_denied_under_reviewed_seccomp(docker: str, tmp_path: Path) -> None:
    """SEC-006: clone3 returns ENOSYS (namespace creation impossible) and
    io_uring_setup returns EPERM under the reviewed default-DENY profile."""
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if cc is None:
        if os.environ.get("CI") == "true":
            pytest.fail("C compiler not available on this host (CI=true fail-closed)")
        pytest.skip("C compiler not available on this host")
    src = tmp_path / "syscall_probe.c"
    binary = tmp_path / "syscall_probe"
    src.write_text(_SYSCALL_PROBE_C, encoding="utf-8")
    compiled = subprocess.run(  # noqa: S603 - fixed argv from shutil.which
        [cc, "-static", "-O2", "-o", str(binary), str(src)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert compiled.returncode == 0, compiled.stderr
    profile = Path(__file__).resolve().parents[4] / "deploy" / "security" / "red2pr-seccomp.v1.json"
    assert profile.is_file(), profile
    proc = _exec(
        docker,
        "/syscall_probe",
        extra=(
            "--security-opt",
            f"seccomp={profile}",
            "--volume",
            f"{binary}:/syscall_probe:ro",
        ),
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    # ENOSYS (38): runtimes fall back to the filtered clone() syscall.
    assert "CLONE3_ERRNO=38" in proc.stdout, proc.stdout
    assert "CLONE3_NS_ERRNO=38" in proc.stdout, proc.stdout
    # EPERM (1): io_uring_setup is absent from the allowlist (default-DENY).
    assert "IO_URING_ERRNO=1" in proc.stdout, proc.stdout


def test_production_launcher_hardening_parity() -> None:
    """Suite HARDENED flags stay bound to the production OCI launcher:
    dropping a mandatory flag in oci_runner.py fails here too."""
    from pathlib import Path

    prod = (Path(__file__).resolve().parents[2] / "src/red2pr_worker/oci_runner.py").read_text(
        encoding="utf-8"
    )
    for fragment in (
        '"--network=none"',
        '"--read-only"',
        '"--cap-drop=ALL"',
        '"--security-opt=no-new-privileges:true"',
        '"--user=65534:65534"',
        '"--pids-limit={pids_limit}"',
        '"--memory-swap={memory_bytes}"',
    ):
        assert fragment in prod, fragment
    # And the suite's own flags must not silently weaken.
    joined = " ".join(HARDENED)
    for fragment in ("--network", "--cap-drop", "no-new-privileges", "--user"):
        assert fragment in joined, fragment
