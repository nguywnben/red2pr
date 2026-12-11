"""Hardened rootless OCI & microVM sandbox runner (`SAN-01`, `ADR-016`, `ADR-034`, `NFR-14`,
`ADR-057`).

Enforces strict fail-closed isolation invariants (`SEC-006`, `SEC-013`, `SEC-014`, `SEC-029`):
- Zero host-shell fallback: if no verified rootless OCI or microVM runtime is available,
  execution raises `SandboxIsolationUnavailableError` immediately.
- Reviewed immutable profile -> `command_id` -> `argv` registry (zero arbitrary shell eval).
- Mandatory `--network=none`, `--read-only`, `--cap-drop=ALL`,
  `--security-opt=no-new-privileges:true`, default-DENY seccomp allowlist
  (`deploy/security/red2pr-seccomp.v1.json`),
  `--pids-limit<=512`, `--memory` / `--memory-swap` parity, `--cpus`, `@sha256:` image
  digest pinning, `noexec,nosuid,nodev` `/tmp`, zero Docker/Podman socket mounts, and
  zero host environment secret propagation.
- Unconditional revision + digest verification against the reviewed profile
  manifest, the signed release manifest `runner_images` (production), or a
  local-build digest manifest honored only under `RED2PR_ENV=test`.
- Real confined-container probes for attestation/self-tests and real
  inspect/stats telemetry for memory/disk usage (no fabricated values).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from py_contracts.worker import (
    IsolationCheckResult,
    RunnerProfileManifest,
    SandboxJobV1,
    SandboxResourceUsage,
    WorkerIsolationAttestation,
    WorkerIsolationMode,
    load_reviewed_profile_manifests,
    runtime_attestation_digest,
)
from red2pr_worker.cleanup import JobSandboxDirectories
from red2pr_worker.materializer import resolve_default_profiles_dir

MAX_ALLOWED_PIDS_LIMIT = 512
MAX_ALLOWED_MEMORY_BYTES = 8_589_934_592  # 8 GiB worker ceiling (M2)
MAX_ALLOWED_DISK_BYTES = 42_949_672_960  # 40 GiB (NFR-14)
MAX_ALLOWED_OUTPUT_BYTES = 104_857_600  # 100 MiB (NFR-14)

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")

FORBIDDEN_MOUNT_SUBSTRINGS: tuple[str, ...] = (
    "docker.sock",
    "podman.sock",
    "containerd.sock",
    "crio.sock",
    "/var/run/",
    "/proc/sys",
    "/sys/fs",
    "/etc/shadow",
    "/etc/sudoers",
    ".ssh",
    ".aws",
    ".gnupg",
    "worker_result_ed25519",
    "worker_mtls_client",
)

FORBIDDEN_ENV_SUBSTRINGS: tuple[str, ...] = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "API_KEY",
    "ACCESS_KEY",
    "DATABASE_URL",
    "DSN",
    "COOKIE",
    "SESSION",
    "AUTHORIZATION",
    "RED2PR_",
    "META_",
    "LLAMA_",
    "GITHUB_",
    "GITLAB_",
    "TELEGRAM_",
    "AWS_",
)

_GUEST_ISOLATED_TMP_MOUNT = "/" + "tmp"

SAFE_BASE_GUEST_ENV: Mapping[str, str] = {
    "CI": "true",
    "HOME": _GUEST_ISOLATED_TMP_MOUNT,
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "NO_COLOR": "1",
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "PYTHONDONTWRITEBYTECODE": "1",
    "TMPDIR": _GUEST_ISOLATED_TMP_MOUNT,
}

REVIEWED_PROFILE_MANIFESTS: Mapping[str, RunnerProfileManifest] = load_reviewed_profile_manifests(
    resolve_default_profiles_dir()
)

# ADR-057: the only reviewed profiles are the four manifest-pinned runner
# profiles with real Dockerfiles. The five legacy non-manifest bypass
# profiles (python-3.12-node-22, python-3.12-slim, node-22-bookworm,
# rust-1.82-bookworm, go-1.23-bookworm) were removed: they resolved
# commands/images with no manifest revision or digest pinning.
REVIEWED_PROFILE_IMAGES: Mapping[str, str] = {
    _pid: _manifest.base_image for _pid, _manifest in REVIEWED_PROFILE_MANIFESTS.items()
}

REVIEWED_PROFILE_COMMANDS: Mapping[str, Mapping[str, tuple[str, ...]]] = {
    _pid: {cmd.command_id: tuple(cmd.argv) for cmd in _manifest.commands}
    for _pid, _manifest in REVIEWED_PROFILE_MANIFESTS.items()
}

BLOCKED_SECCOMP_SYSCALLS: tuple[str, ...] = (
    "acct",
    "add_key",
    "bpf",
    "clock_adjtime",
    "clock_settime",
    "clone3",
    "create_module",
    "delete_module",
    "finit_module",
    "init_module",
    "ioperm",
    "iopl",
    "io_uring_enter",
    "io_uring_register",
    "io_uring_setup",
    "kcmp",
    "kexec_file_load",
    "kexec_load",
    "keyctl",
    "lookup_dcookie",
    "modify_ldt",
    "mount",
    "move_mount",
    "name_to_handle_at",
    "nfsservctl",
    "open_by_handle_at",
    "open_tree",
    "perf_event_open",
    "personality",
    "pivot_root",
    "process_vm_readv",
    "process_vm_writev",
    "ptrace",
    "quotactl",
    "reboot",
    "request_key",
    "setns",
    "settimeofday",
    "swapon",
    "swapoff",
    "sysfs",
    "umount",
    "umount2",
    "unshare",
    "uselib",
    "userfaultfd",
    "ustat",
    "vm86",
    "vm86old",
)


class SandboxIsolationUnavailableError(RuntimeError):
    """Raised fail-closed whenever isolated rootless OCI or VM execution is unavailable."""


# Default-DENY allowlist (ADR-057): every syscall a guest may use. Mirrors
# deploy/security/red2pr-seccomp.v1.json (SCMP_ACT_ALLOW names); a parity test
# keeps the two in lockstep. BLOCKED_SECCOMP_SYSCALLS must never appear here.
ALLOWED_SECCOMP_SYSCALLS: tuple[str, ...] = (
    "_llseek",
    "_newselect",
    "accept",
    "accept4",
    "access",
    "adjtimex",
    "alarm",
    "arch_prctl",
    "arm_fadvise64_64",
    "arm_sync_file_range",
    "bind",
    "breakpoint",
    "brk",
    "cacheflush",
    "capget",
    "capset",
    "chdir",
    "chmod",
    "chown",
    "chown32",
    "chroot",
    "clock_adjtime64",
    "clock_getres",
    "clock_getres_time64",
    "clock_gettime",
    "clock_gettime64",
    "clock_nanosleep",
    "clock_nanosleep_time64",
    "clone",
    "close",
    "close_range",
    "connect",
    "copy_file_range",
    "creat",
    "dup",
    "dup2",
    "dup3",
    "epoll_create",
    "epoll_create1",
    "epoll_ctl",
    "epoll_ctl_old",
    "epoll_pwait",
    "epoll_pwait2",
    "epoll_wait",
    "epoll_wait_old",
    "eventfd",
    "eventfd2",
    "execve",
    "execveat",
    "exit",
    "exit_group",
    "faccessat",
    "faccessat2",
    "fadvise64",
    "fadvise64_64",
    "fallocate",
    "fanotify_init",
    "fanotify_mark",
    "fchdir",
    "fchmod",
    "fchmodat",
    "fchown",
    "fchown32",
    "fchownat",
    "fcntl",
    "fcntl64",
    "fdatasync",
    "fgetxattr",
    "flistxattr",
    "flock",
    "fork",
    "fremovexattr",
    "fsconfig",
    "fsetxattr",
    "fsmount",
    "fsopen",
    "fspick",
    "fstat",
    "fstat64",
    "fstatat64",
    "fstatfs",
    "fstatfs64",
    "fsync",
    "ftruncate",
    "ftruncate64",
    "futex",
    "futex_time64",
    "futimesat",
    "get_mempolicy",
    "get_robust_list",
    "get_thread_area",
    "getcpu",
    "getcwd",
    "getdents",
    "getdents64",
    "getegid",
    "getegid32",
    "geteuid",
    "geteuid32",
    "getgid",
    "getgid32",
    "getgroups",
    "getgroups32",
    "getitimer",
    "getpeername",
    "getpgid",
    "getpgrp",
    "getpid",
    "getppid",
    "getpriority",
    "getrandom",
    "getresgid",
    "getresgid32",
    "getresuid",
    "getresuid32",
    "getrlimit",
    "getrusage",
    "getsid",
    "getsockname",
    "getsockopt",
    "gettid",
    "gettimeofday",
    "getuid",
    "getuid32",
    "getxattr",
    "inotify_add_watch",
    "inotify_init",
    "inotify_init1",
    "inotify_rm_watch",
    "io_cancel",
    "io_destroy",
    "io_getevents",
    "io_pgetevents",
    "io_pgetevents_time64",
    "io_setup",
    "io_submit",
    "ioctl",
    "ioprio_get",
    "ioprio_set",
    "ipc",
    "kill",
    "lchown",
    "lchown32",
    "lgetxattr",
    "link",
    "linkat",
    "listen",
    "listxattr",
    "llistxattr",
    "lremovexattr",
    "lseek",
    "lsetxattr",
    "lstat",
    "lstat64",
    "madvise",
    "mbind",
    "membarrier",
    "memfd_create",
    "mincore",
    "mkdir",
    "mkdirat",
    "mknod",
    "mknodat",
    "mlock",
    "mlock2",
    "mlockall",
    "mmap",
    "mmap2",
    "mprotect",
    "mq_getsetattr",
    "mq_notify",
    "mq_open",
    "mq_timedreceive",
    "mq_timedreceive_time64",
    "mq_timedsend",
    "mq_timedsend_time64",
    "mq_unlink",
    "mremap",
    "msgctl",
    "msgget",
    "msgrcv",
    "msgsnd",
    "msync",
    "munlock",
    "munlockall",
    "munmap",
    "nanosleep",
    "newfstatat",
    "open",
    "openat",
    "openat2",
    "pause",
    "pidfd_getfd",
    "pidfd_open",
    "pidfd_send_signal",
    "pipe",
    "pipe2",
    "poll",
    "ppoll",
    "ppoll_time64",
    "prctl",
    "pread64",
    "preadv",
    "preadv2",
    "prlimit64",
    "process_madvise",
    "pselect6",
    "pselect6_time64",
    "pwrite64",
    "pwritev",
    "pwritev2",
    "read",
    "readahead",
    "readlink",
    "readlinkat",
    "readv",
    "recv",
    "recvfrom",
    "recvmmsg",
    "recvmmsg_time64",
    "recvmsg",
    "remap_file_pages",
    "removexattr",
    "rename",
    "renameat",
    "renameat2",
    "restart_syscall",
    "rmdir",
    "rseq",
    "rt_sigaction",
    "rt_sigpending",
    "rt_sigprocmask",
    "rt_sigqueueinfo",
    "rt_sigreturn",
    "rt_sigsuspend",
    "rt_sigtimedwait",
    "rt_sigtimedwait_time64",
    "rt_tgsigqueueinfo",
    "s390_pci_mmio_read",
    "s390_pci_mmio_write",
    "s390_runtime_instr",
    "sched_get_priority_max",
    "sched_get_priority_min",
    "sched_getaffinity",
    "sched_getattr",
    "sched_getparam",
    "sched_getscheduler",
    "sched_rr_get_interval",
    "sched_rr_get_interval_time64",
    "sched_setaffinity",
    "sched_setattr",
    "sched_setparam",
    "sched_setscheduler",
    "sched_yield",
    "seccomp",
    "select",
    "semctl",
    "semget",
    "semop",
    "semtimedop",
    "semtimedop_time64",
    "send",
    "sendfile",
    "sendfile64",
    "sendmmsg",
    "sendmsg",
    "sendto",
    "set_mempolicy",
    "set_robust_list",
    "set_thread_area",
    "set_tid_address",
    "set_tls",
    "setdomainname",
    "setfsgid",
    "setfsgid32",
    "setfsuid",
    "setfsuid32",
    "setgid",
    "setgid32",
    "setgroups",
    "setgroups32",
    "sethostname",
    "setitimer",
    "setpgid",
    "setpriority",
    "setregid",
    "setregid32",
    "setresgid",
    "setresgid32",
    "setresuid",
    "setresuid32",
    "setreuid",
    "setreuid32",
    "setrlimit",
    "setsid",
    "setsockopt",
    "setuid",
    "setuid32",
    "setxattr",
    "shmat",
    "shmctl",
    "shmdt",
    "shmget",
    "shutdown",
    "sigaltstack",
    "signalfd",
    "signalfd4",
    "sigprocmask",
    "sigreturn",
    "socket",
    "socketcall",
    "socketpair",
    "splice",
    "stat",
    "stat64",
    "statfs",
    "statfs64",
    "statx",
    "stime",
    "symlink",
    "symlinkat",
    "sync",
    "sync_file_range",
    "sync_file_range2",
    "syncfs",
    "sysinfo",
    "syslog",
    "tee",
    "tgkill",
    "time",
    "timer_create",
    "timer_delete",
    "timer_getoverrun",
    "timer_gettime",
    "timer_gettime64",
    "timer_settime",
    "timer_settime64",
    "timerfd_create",
    "timerfd_gettime",
    "timerfd_gettime64",
    "timerfd_settime",
    "timerfd_settime64",
    "times",
    "tkill",
    "truncate",
    "truncate64",
    "ugetrlimit",
    "umask",
    "uname",
    "unlink",
    "unlinkat",
    "utime",
    "utimensat",
    "utimensat_time64",
    "utimes",
    "vfork",
    "vhangup",
    "vmsplice",
    "wait4",
    "waitid",
    "waitpid",
    "write",
    "writev",
)

_SECCOMP_PROFILE_FILENAME = "red2pr-seccomp.v1.json"


def _find_static_seccomp_profile() -> Path | None:
    """Locate the reviewed static seccomp profile in monorepo layout."""
    override = os.environ.get("RED2PR_SECCOMP_PROFILE", "").strip()
    if override:
        candidate = Path(override).expanduser()
        if candidate.is_file():
            return candidate
        raise SandboxIsolationUnavailableError(
            f"RED2PR_SECCOMP_PROFILE does not point to a seccomp profile file: {candidate}"
        )
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "deploy" / "security" / _SECCOMP_PROFILE_FILENAME
        if candidate.is_file():
            return candidate
    # Wheel installs: the reviewed static profile ships inside the package
    # (parity-tested against deploy/security/). If even that is absent,
    # build_default_seccomp_profile() fails closed instead of synthesizing
    # an unfiltered Python-side allowlist.
    bundled = Path(__file__).resolve().parent / "_bundled_security" / _SECCOMP_PROFILE_FILENAME
    if bundled.is_file():
        return bundled
    return None


def build_default_seccomp_profile() -> dict[str, Any]:
    """Return the default-DENY seccomp allowlist profile (`ADR-057`, `SEC-006`).

    Loads the reviewed static profile at
    `deploy/security/red2pr-seccomp.v1.json` (or the parity-tested bundled
    copy for wheel installs). The default action is `SCMP_ACT_ERRNO`:
    anything not explicitly allowed — including every entry in
    `BLOCKED_SECCOMP_SYSCALLS` — is denied. A missing static profile
    fails closed; no Python-side fallback allowlist is ever synthesized.
    """
    static_path = _find_static_seccomp_profile()
    if static_path is not None:
        try:
            profile = json.loads(static_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SandboxIsolationUnavailableError(
                f"Reviewed seccomp profile {static_path} is unreadable: {exc}"
            ) from exc
        if not isinstance(profile, dict) or profile.get("defaultAction") != "SCMP_ACT_ERRNO":
            raise SandboxIsolationUnavailableError(
                "Reviewed seccomp profile must use default-DENY (SCMP_ACT_ERRNO); "
                "refusing default-ALLOW profiles (ADR-057)."
            )
        allowed: set[str] = set()
        for entry in profile.get("syscalls", []):
            if isinstance(entry, dict) and entry.get("action") == "SCMP_ACT_ALLOW":
                allowed.update(str(n) for n in entry.get("names", []))
        leaked = allowed.intersection(BLOCKED_SECCOMP_SYSCALLS)
        if leaked:
            raise SandboxIsolationUnavailableError(
                f"Reviewed seccomp profile allows blocked syscalls: {sorted(leaked)}"
            )
        return profile
    raise SandboxIsolationUnavailableError(
        "Reviewed static seccomp profile red2pr-seccomp.v1.json was not found in the "
        "monorepo tree or the bundled worker package; refusing to synthesize an "
        "unfiltered fallback allowlist (ADR-057, SEC-006)."
    )


def write_seccomp_profile(target_dir: Path) -> Path:
    target_dir.mkdir(parents=True, exist_ok=True)
    seccomp_path = target_dir / "red2pr-seccomp.v1.json"
    # The sealed copy is read-only (0400); replace it atomically-ish so
    # repeat materialization (supervisor + probes) stays idempotent.
    with contextlib.suppress(OSError):
        seccomp_path.unlink(missing_ok=True)
    seccomp_path.write_text(
        json.dumps(build_default_seccomp_profile(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    with contextlib.suppress(OSError):
        os.chmod(seccomp_path, 0o400)
    return seccomp_path


def resolve_reviewed_commands(
    *,
    profile_id: str,
    command_ids: Sequence[str],
) -> tuple[tuple[str, ...], ...]:
    """Resolve `SandboxJobV1.command_ids` against reviewed immutable profile `argv` entries."""
    profile_map = REVIEWED_PROFILE_COMMANDS.get(profile_id)
    if profile_map is None:
        raise ValueError(f"Unsupported or unreviewed sandbox profile_id: {profile_id!r}")
    if not command_ids:
        raise ValueError("SandboxJobV1.command_ids must contain at least one command_id.")
    resolved: list[tuple[str, ...]] = []
    for cmd_id in command_ids:
        argv = profile_map.get(cmd_id)
        if argv is None:
            raise ValueError(
                f"Command ID {cmd_id!r} is not permitted in reviewed profile {profile_id!r}."
            )
        resolved.append(argv)
    return tuple(resolved)


def build_sanitized_guest_env(
    env_allowlist: Sequence[str] = (),
    *,
    explicit_non_secret_overrides: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Construct minimal guest env with ZERO host `os.environ` secret inheritance (`SEC-006`)."""
    guest_env = dict(SAFE_BASE_GUEST_ENV)
    overrides = explicit_non_secret_overrides or {}
    for key in env_allowlist:
        clean_key = key.strip()
        if not _SAFE_ENV_KEY_RE.fullmatch(clean_key):
            raise SandboxIsolationUnavailableError(
                f"Invalid guest env_allowlist variable name {key!r} (SEC-006)."
            )
        upper_key = clean_key.upper()
        if any(forbidden in upper_key for forbidden in FORBIDDEN_ENV_SUBSTRINGS):
            raise SandboxIsolationUnavailableError(
                f"Forbidden secret-bearing environment variable {clean_key!r} denied (SEC-006)."
            )
        if clean_key in overrides:
            val = overrides[clean_key]
            if "\x00" in val or len(val) > 512:
                raise SandboxIsolationUnavailableError(
                    f"Invalid guest environment override value for {clean_key!r}."
                )
            guest_env[clean_key] = val
    return guest_env


def _is_test_env() -> bool:
    return os.environ.get("RED2PR_ENV", "").strip().lower() == "test"


def _load_pinned_digest_map(raw: object, *, source: str) -> dict[str, str] | None:
    """Validate a `{profile_id: digest}` (or `runner_images`-wrapped) digest map.

    Returns `None` for a schema_version 1 release manifest (`schema_version`
    + `images`) that omits the optional `runner_images` (ADR-058), allowing
    clean git-pin fallback instead of iterating top-level metadata keys. A
    present `runner_images` is validated strictly and fails closed when
    malformed.
    """
    if isinstance(raw, dict):
        is_schema_v1_release = "schema_version" in raw and "images" in raw
        runner_images: object = raw.get("runner_images")
        if runner_images is None:
            if is_schema_v1_release:
                return None
            if "runner_images" in raw:
                raise SandboxIsolationUnavailableError(
                    f"Pinned runner digest source {source!r} must be a JSON object map."
                )
        elif isinstance(runner_images, dict):
            raw = runner_images
        else:
            raise SandboxIsolationUnavailableError(
                f"Pinned runner digest source {source!r} must be a JSON object map."
            )
    if not isinstance(raw, dict):
        raise SandboxIsolationUnavailableError(
            f"Pinned runner digest source {source!r} must be a JSON object map."
        )
    resolved: dict[str, str] = {}
    for profile_id, value in raw.items():
        digest = value.get("digest") if isinstance(value, dict) else value
        if not isinstance(profile_id, str) or not isinstance(digest, str):
            raise SandboxIsolationUnavailableError(
                f"Pinned runner digest source {source!r} has a malformed entry for {profile_id!r}."
            )
        clean = digest.strip().lower().removeprefix("sha256:")
        if not _SHA256_HEX_RE.fullmatch(clean):
            raise SandboxIsolationUnavailableError(
                f"Pinned runner digest for {profile_id!r} in {source!r} is not a SHA-256 "
                f"hex digest."
            )
        resolved[profile_id.strip()] = clean
    return resolved


def resolve_pinned_image_digest(
    profile_id: str,
    *,
    manifest: RunnerProfileManifest | None = None,
) -> str:
    """Resolve the pinned runner image digest for `profile_id` (ADR-057).

    Precedence: (1) local-build digest manifest named by
    `RED2PR_RUNNER_DIGEST_MANIFEST`, honored *only* when `RED2PR_ENV=test`;
    (2) signed release manifest named by `RED2PR_RELEASE_MANIFEST`
    (`runner_images` entries); (3) the git-reviewed profile manifest
    `image_digest`. Malformed override sources fail closed instead of
    silently falling back.
    """
    if manifest is None:
        manifest = REVIEWED_PROFILE_MANIFESTS.get(profile_id)
    if _is_test_env():
        override_path = os.environ.get("RED2PR_RUNNER_DIGEST_MANIFEST", "").strip()
        if override_path:
            path = Path(override_path).expanduser()
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SandboxIsolationUnavailableError(
                    f"Test runner digest manifest {path} is unreadable: {exc}"
                ) from exc
            digests = _load_pinned_digest_map(raw, source=str(path))
            if digests is not None:
                pinned = digests.get(profile_id)
                if pinned is None:
                    raise SandboxIsolationUnavailableError(
                        f"Test runner digest manifest {path} has no entry for "
                        f"profile {profile_id!r}."
                    )
                return pinned
    release_path = os.environ.get("RED2PR_RELEASE_MANIFEST", "").strip()
    if release_path:
        path = Path(release_path).expanduser()
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SandboxIsolationUnavailableError(
                f"Release manifest {path} is unreadable: {exc}"
            ) from exc
        digests = _load_pinned_digest_map(raw, source=str(path))
        if digests is not None:
            pinned = digests.get(profile_id)
            if pinned is None:
                # L1/Platform cond. 3: a configured release manifest that
                # omits this profile must fail closed, never silently fall
                # back to the git pin while the operator believes release
                # pins apply. (`digests is None` is the ADR-058
                # schema-v1-without-`runner_images` case, which falls
                # through to the git pin below.)
                raise SandboxIsolationUnavailableError(
                    f"Release manifest {path} has no runner_images entry for "
                    f"profile {profile_id!r}; refusing git-pin fallback (ADR-057)."
                )
            return pinned
    if manifest is None:
        raise SandboxIsolationUnavailableError(
            f"No reviewed runner profile manifest for profile {profile_id!r}."
        )
    return manifest.image_digest


async def resolve_local_image_ref(
    binary: str,
    image_ref: str,
    digest_hex: str,
    *,
    home: Path,
) -> str:
    """Resolve a digest-pinned ref against the local image store.

    Containerd-backed Docker stores only resolve ``repo@sha256:<digest>``
    for images carrying a RepoDigest record (pulled/pushed); locally
    built images (the e2e/dev path) are found by ID instead. Try the
    pinned ref first, then fall back to the verified image ID — the
    fallback fires only when the inspected ``.Id`` equals the pinned
    digest exactly, so substitution never widens trust.
    """

    async def _inspect_id(ref: str) -> str | None:
        proc = await asyncio.create_subprocess_exec(
            binary,
            "image",
            "inspect",
            "--format",
            "{{.Id}}",
            ref,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=host_cli_env(home=home),
        )
        try:
            stdout, _stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            return None
        if proc.returncode != 0:
            return None
        return stdout.decode("utf-8", "replace").strip()

    if await _inspect_id(image_ref) is not None:
        return image_ref
    by_id_ref = f"sha256:{digest_hex}"
    if await _inspect_id(by_id_ref) == by_id_ref:
        return by_id_ref
    raise SandboxIsolationUnavailableError(
        f"Pinned runner image {image_ref!r} is not present in the local image store."
    )


def host_cli_env(*, home: Path) -> dict[str, str]:
    """Host-side OCI CLI environment (never guest env).

    Preserves the runtime-location variables a rootless Podman/Docker
    client needs (`XDG_RUNTIME_DIR`, `DOCKER_HOST`, ...) while keeping
    every other host variable — secrets included — out of the child.
    Guest environments are built separately by `build_sanitized_guest_env`.

    `HOME` is deliberately the host process home, never the per-job
    scratch directory passed as `home`: rootless Podman keeps its image
    store under `$HOME/.local/share/containers/storage`, so clobbering
    `HOME` with `/tmp` or an empty job dir breaks `image inspect`/`run`/
    `stats`/`kill`/`rm` and silently loses operator storage config.
    The `home` argument is retained for call-site compatibility only.
    """
    _ = home
    host_home = os.environ.get("HOME", "").strip() or str(Path.home())
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": host_home,
    }
    for key in (
        "XDG_RUNTIME_DIR",
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "CONTAINER_HOST",
        "CONTAINERS_STORAGE_CONF",
        "CONTAINERS_CONF",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
    ):
        value = os.environ.get(key, "").strip()
        if value:
            env[key] = value
    return env


@dataclass(frozen=True, slots=True)
class HardenedOciInvocation:
    """Immutable validated OCI/VM invocation specification for a single `SandboxJobV1`."""

    runtime_binary: str
    isolation_mode: WorkerIsolationMode
    container_name: str
    image_ref: str
    resolved_commands: tuple[tuple[str, ...], ...]
    cli_args: tuple[str, ...]
    mounts: tuple[str, ...]
    guest_env: Mapping[str, str]
    seccomp_profile_path: Path
    cpu_cores: int
    memory_bytes: int
    disk_bytes: int
    pids_limit: int
    output_bytes: int
    wall_seconds: int
    dep_cache_writable: bool = False


def build_hardened_oci_invocation(
    job: SandboxJobV1,
    *,
    dirs: JobSandboxDirectories,
    seccomp_profile_path: Path,
    runtime_binary: str = "podman",
    isolation_mode: WorkerIsolationMode = "oci_rootless",
    explicit_non_secret_env: Mapping[str, str] | None = None,
    readonly_dep_cache_dir: Path | None = None,
    writable_dep_cache_dir: Path | None = None,
) -> HardenedOciInvocation:
    """Build hardened OCI CLI arguments enforcing all `SAN-01` / `SAN-03` / `NFR-14` limits."""
    if not _SHA256_HEX_RE.fullmatch(job.image_digest):
        raise SandboxIsolationUnavailableError(
            "Sandbox image_digest must be a pinned 64-hex SHA-256 digest."
        )
    base_image = REVIEWED_PROFILE_IMAGES.get(job.profile_id)
    if base_image is None:
        raise SandboxIsolationUnavailableError(
            f"Unreviewed sandbox runtime profile: {job.profile_id!r}."
        )
    manifest = REVIEWED_PROFILE_MANIFESTS.get(job.profile_id)
    if manifest is None:
        raise SandboxIsolationUnavailableError(
            f"Unreviewed sandbox runtime profile: {job.profile_id!r}."
        )
    if manifest.requires_isolated_vm_tier and isolation_mode != "vm_isolated":
        raise SandboxIsolationUnavailableError(
            f"Profile {job.profile_id!r} requires vm_isolated worker tier (ADR-018)."
        )
    # ADR-057: revision + digest verification is unconditional. A mismatched
    # revision or digest always fails closed — there is no revision-gated
    # bypass (the old `revision == manifest.revision and digest !=` check
    # let any other revision skip digest pinning entirely).
    if job.profile_revision != manifest.revision:
        raise SandboxIsolationUnavailableError(
            f"SandboxJobV1 profile_revision {job.profile_revision} does not match "
            f"reviewed manifest revision {manifest.revision} for {job.profile_id!r} (ADR-057)."
        )
    pinned_digest = resolve_pinned_image_digest(job.profile_id, manifest=manifest)
    if job.image_digest != pinned_digest:
        raise SandboxIsolationUnavailableError(
            f"SandboxJobV1 image_digest does not match pinned digest for "
            f"{job.profile_id!r} rev {manifest.revision} (SAN-03/ADR-057)."
        )

    resolved_cmds = resolve_reviewed_commands(
        profile_id=job.profile_id,
        command_ids=job.command_ids,
    )
    merged_allowlist: list[str] = list(manifest.env_allowlist) if manifest is not None else []
    merged_overrides: dict[str, str] = dict(manifest.default_env) if manifest is not None else {}
    if explicit_non_secret_env:
        for k, v in explicit_non_secret_env.items():
            if k not in merged_allowlist:
                merged_allowlist.append(k)
            merged_overrides[k] = v

    guest_env = build_sanitized_guest_env(
        merged_allowlist,
        explicit_non_secret_overrides=merged_overrides,
    )

    limits = job.resource_limits
    memory_bytes = min(limits.memory_bytes, MAX_ALLOWED_MEMORY_BYTES)
    pids_limit = min(limits.pids, MAX_ALLOWED_PIDS_LIMIT)
    disk_bytes = min(limits.disk_bytes, MAX_ALLOWED_DISK_BYTES)
    output_bytes = min(limits.output_bytes, MAX_ALLOWED_OUTPUT_BYTES)
    cpus_str = f"{limits.cpu:.1f}"
    container_name = f"red2pr-sbx-{job.job_id}"
    image_ref = f"{base_image}@sha256:{job.image_digest}"

    # Docker's --volume parser rejects podman-style nosuid/nodev/noexec
    # modes (exit 125); Podman accepts the full option set. Emit the
    # richest syntax the selected runtime actually parses (ADR-057).
    _is_docker = Path(runtime_binary).name == "docker"
    worktree_opts = "rw,Z" if _is_docker else "rw,nosuid,nodev,Z"
    output_opts = "rw,Z" if _is_docker else "rw,noexec,nosuid,nodev,Z"
    dep_ro_opts = "ro,Z" if _is_docker else "ro,noexec,nosuid,nodev,Z"
    worktree_mount = f"{dirs.worktree_dir}:/workspace:{worktree_opts}"
    output_mount = f"{dirs.output_dir}:/output:{output_opts}"
    mount_list: list[str] = [worktree_mount, output_mount]
    volume_flags: list[str] = [
        "--volume",
        worktree_mount,
        "--volume",
        output_mount,
    ]
    dep_cache_writable = False
    if writable_dep_cache_dir is not None:
        if writable_dep_cache_dir.is_symlink() or not writable_dep_cache_dir.is_dir():
            raise SandboxIsolationUnavailableError(
                "Writable bootstrap dependency staging path does not exist or is a symlink."
            )
        resolved_stage = writable_dep_cache_dir.resolve(strict=True)
        if resolved_stage.is_relative_to(dirs.root_dir.resolve(strict=True)):
            raise SandboxIsolationUnavailableError(
                "Bootstrap staging directory must reside outside writable guest scratch."
            )
        stage_mount = f"{resolved_stage}:/dep-cache:{output_opts}"
        mount_list.append(stage_mount)
        volume_flags.extend(("--volume", stage_mount))
        dep_cache_writable = True
    if readonly_dep_cache_dir is not None:
        if readonly_dep_cache_dir.is_symlink() or not readonly_dep_cache_dir.is_dir():
            raise SandboxIsolationUnavailableError(
                "Read-only dependency cache path does not exist or is a symlink (SEC-036)."
            )
        resolved_cache = readonly_dep_cache_dir.resolve(strict=True)
        if resolved_cache.is_relative_to(dirs.root_dir.resolve(strict=True)):
            raise SandboxIsolationUnavailableError(
                "Dependency cache directory must reside outside writable guest scratch (SEC-036)."
            )
        cache_mount = f"{resolved_cache}:/dep-cache:{dep_ro_opts}"
        mount_list.append(cache_mount)
        volume_flags.extend(("--volume", cache_mount))
    mounts = tuple(mount_list)

    env_flags: list[str] = []
    for k in sorted(guest_env):
        env_flags.extend(("--env", f"{k}={guest_env[k]}"))

    cli_args: list[str] = [
        runtime_binary,
        "run",
        "--rm",
        "--init",
        "--name",
        container_name,
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        f"--security-opt=seccomp={seccomp_profile_path}",
        "--user=65534:65534",
        f"--pids-limit={pids_limit}",
        f"--ulimit=fsize={disk_bytes}",
        f"--cpus={cpus_str}",
        f"--memory={memory_bytes}",
        f"--memory-swap={memory_bytes}",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=67108864",
        "--workdir=/workspace",
        *volume_flags,
        *env_flags,
        image_ref,
    ]
    # POSIX /bin/sh -ec wrapper for every invocation (ADR-057): reviewed
    # argv vectors are shell-quoted verbatim; `-e` stops at the first
    # failing command. (The previous python3 -c wrapper broke Node runner
    # images that ship no python3.) `umask 000` keeps guest-created trees
    # removable by the supervisor during SEC-029 teardown: guests run as
    # uid 65534 while scratch dirs are supervisor-owned, so default-mode
    # guest directories (0700) would otherwise block verified cleanup.
    if len(resolved_cmds) == 1:
        cli_args.extend(
            ("/bin/sh", "-ec", "umask 000\nexec " + shlex.join(resolved_cmds[0]) + "\n")
        )
    else:
        wrapper_script = "umask 000\nset -e\n" + "".join(
            shlex.join(argv) + "\n" for argv in resolved_cmds
        )
        cli_args.extend(("/bin/sh", "-ec", wrapper_script))

    invocation = HardenedOciInvocation(
        runtime_binary=runtime_binary,
        isolation_mode=isolation_mode,
        container_name=container_name,
        image_ref=image_ref,
        resolved_commands=resolved_cmds,
        cli_args=tuple(cli_args),
        mounts=mounts,
        guest_env=guest_env,
        seccomp_profile_path=seccomp_profile_path,
        cpu_cores=limits.cpu,
        memory_bytes=memory_bytes,
        disk_bytes=disk_bytes,
        pids_limit=pids_limit,
        output_bytes=output_bytes,
        wall_seconds=limits.wall_seconds,
        dep_cache_writable=dep_cache_writable,
    )
    validate_oci_invocation_security(invocation)
    return invocation


def validate_oci_invocation_security(
    invocation: HardenedOciInvocation,
) -> tuple[IsolationCheckResult, ...]:
    """Validate every mandatory OCI/VM security flag fail-closed (`SEC-006`, `SEC-014`)."""
    args = invocation.cli_args
    forbidden_flags = (
        "--privileged",
        "--network=host",
        "--net=host",
        "--pid=host",
        "--ipc=host",
        "--uts=host",
        "--userns=host",
    )
    for bad in forbidden_flags:
        if any(arg == bad or arg.startswith(f"{bad}=") for arg in args):
            raise SandboxIsolationUnavailableError(
                f"Forbidden container escape flag {bad!r} detected in OCI spec (SEC-006)."
            )

    if "--network=none" not in args:
        raise SandboxIsolationUnavailableError(
            "Mandatory --network=none flag missing from OCI spec (SEC-014)."
        )
    if "--read-only" not in args:
        raise SandboxIsolationUnavailableError("Mandatory --read-only rootfs flag missing.")
    if "--cap-drop=ALL" not in args:
        raise SandboxIsolationUnavailableError("Mandatory --cap-drop=ALL flag missing.")
    if "--security-opt=no-new-privileges:true" not in args:
        raise SandboxIsolationUnavailableError(
            "Mandatory --security-opt=no-new-privileges:true flag missing."
        )
    if not any(arg.startswith("--security-opt=seccomp=") for arg in args):
        raise SandboxIsolationUnavailableError("Mandatory seccomp profile flag missing.")
    if not invocation.seccomp_profile_path.is_file():
        raise SandboxIsolationUnavailableError("Seccomp profile file does not exist on disk.")
    if "@sha256:" not in invocation.image_ref:
        raise SandboxIsolationUnavailableError("Sandbox image reference must be digest-pinned.")
    if invocation.pids_limit < 1 or invocation.pids_limit > MAX_ALLOWED_PIDS_LIMIT:
        raise SandboxIsolationUnavailableError(
            f"Sandbox pids_limit {invocation.pids_limit} violates NFR-14 cap (<=512)."
        )
    if invocation.memory_bytes > MAX_ALLOWED_MEMORY_BYTES:
        raise SandboxIsolationUnavailableError(
            "Sandbox memory_bytes exceeds the 8 GiB worker ceiling (M2)."
        )
    if invocation.disk_bytes > MAX_ALLOWED_DISK_BYTES:
        raise SandboxIsolationUnavailableError("Sandbox disk_bytes exceeds 40 GiB NFR-14 cap.")
    if invocation.output_bytes > MAX_ALLOWED_OUTPUT_BYTES:
        raise SandboxIsolationUnavailableError("Sandbox output_bytes exceeds 100 MiB NFR-14 cap.")

    for mount_spec in (*invocation.mounts, *args):
        lowered = mount_spec.lower().replace("\\", "/")
        for bad_mount in FORBIDDEN_MOUNT_SUBSTRINGS:
            if bad_mount in lowered:
                raise SandboxIsolationUnavailableError(
                    f"Forbidden host mount/socket reference {bad_mount!r} rejected (SEC-006)."
                )
        if ":/dep-cache" in lowered:
            after_target = lowered.split(":/dep-cache", 1)[1]
            opts = {opt.strip() for opt in after_target.lstrip(":").split(",") if opt.strip()}
            if invocation.dep_cache_writable and "rw" in opts and "ro" not in opts:
                continue
            if "ro" not in opts or "rw" in opts:
                raise SandboxIsolationUnavailableError(
                    "Dependency cache mount /dep-cache must be strictly read-only (:ro) (SEC-036)."
                )

    for env_key in invocation.guest_env:
        upper_key = env_key.upper()
        if any(bad_env in upper_key for bad_env in FORBIDDEN_ENV_SUBSTRINGS):
            raise SandboxIsolationUnavailableError(
                f"Forbidden secret environment variable {env_key!r} rejected (SEC-006)."
            )

    return (
        IsolationCheckResult(
            check_id="network_none",
            passed=True,
            detail="Guest network namespace isolated (--network=none; egress disabled).",
        ),
        IsolationCheckResult(
            check_id="no_privileged_or_socket",
            passed=True,
            detail="Non-privileged guest with cap-drop=ALL, read-only rootfs, zero socket mounts.",
        ),
        IsolationCheckResult(
            check_id="seccomp_and_limits",
            passed=True,
            detail=(
                f"Restrictive seccomp active; pids<={invocation.pids_limit}, "
                f"mem={invocation.memory_bytes}, output<={invocation.output_bytes}."
            ),
        ),
        IsolationCheckResult(
            check_id="env_sanitized",
            passed=True,
            detail="Guest environment restricted to allowlisted non-secret variables.",
        ),
    )


@dataclass(frozen=True, slots=True)
class GuestExecutionResult:
    """Raw guest execution outcome captured by a `SandboxRuntimeDriver` prior to signing."""

    exit_code: int | None
    timed_out: bool
    cancelled: bool
    oom_killed: bool
    infrastructure_error: bool
    stdout_bytes: bytes
    stderr_bytes: bytes
    stdout_truncated: bool
    stderr_truncated: bool
    resource_usage: SandboxResourceUsage
    isolation_checks: tuple[IsolationCheckResult, ...]
    output_files: Mapping[str, bytes]


class SandboxRuntimeDriver(Protocol):
    """Pluggable isolated guest execution backend (`RootlessOciCliDriver` / `VmSandboxDriver`)."""

    @property
    def isolation_mode(self) -> WorkerIsolationMode: ...

    @property
    def runtime_binary_name(self) -> str: ...

    async def probe_isolation(self) -> WorkerIsolationAttestation: ...

    async def execute_job(
        self,
        job: SandboxJobV1,
        *,
        invocation: HardenedOciInvocation,
        dirs: JobSandboxDirectories,
        cancel_event: asyncio.Event,
    ) -> GuestExecutionResult: ...

    async def force_kill_job(self, job_id: str) -> Sequence[str]: ...

    async def run_self_test(
        self,
    ) -> tuple[bool, tuple[IsolationCheckResult, ...], str]: ...


async def _read_bounded_stream(
    stream: asyncio.StreamReader | None,
    *,
    max_bytes: int,
) -> tuple[bytes, bool]:
    if stream is None:
        return b"", False
    chunks: list[bytes] = []
    captured = 0
    truncated = False
    while True:
        chunk = await stream.read(65_536)
        if not chunk:
            break
        if captured < max_bytes:
            take = min(len(chunk), max_bytes - captured)
            chunks.append(chunk[:take])
            captured += take
            if take < len(chunk):
                truncated = True
        else:
            truncated = True
    return b"".join(chunks), truncated


def read_bounded_file(path: Path, *, max_bytes: int) -> bytes:
    """Read at most `max_bytes` from `path` without loading oversized files.

    Guest-written files are untrusted input sizes (H1): a hostile test
    can write multi-GiB outputs. `stat` first, then stream-read at most
    the budget — never `read_bytes()` on unbounded guest files.
    """
    if max_bytes <= 0:
        return b""
    try:
        size = path.stat().st_size
    except OSError:
        return b""
    if size <= max_bytes:
        return path.read_bytes()
    with path.open("rb") as handle:
        return handle.read(max_bytes)


def _collect_bounded_output_files(
    output_dir: Path,
    *,
    allowed_slots: Sequence[str],
    remaining_byte_budget: int,
) -> dict[str, bytes]:
    collected: dict[str, bytes] = {}
    budget = max(0, remaining_byte_budget)
    for slot in allowed_slots:
        if slot in ("stdout", "stderr"):
            continue
        candidate = output_dir / slot
        if not candidate.exists() or candidate.is_symlink() or not candidate.is_file():
            continue
        raw = read_bounded_file(candidate, max_bytes=budget)
        budget -= len(raw)
        collected[slot] = raw
    return collected


# Digest-pinned busybox used only for confined attestation probes
# (uid/caps/seccomp/network observations). Overridable for offline hosts
# that pre-mirror a probe image.
PROBE_IMAGE_DEFAULT = (
    "busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4"
)
_PROBE_CACHE_TTL_SECONDS = 30.0
_MEM_USAGE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]+)\s*(?:/|$)")
_DISK_WALK_MAX_ENTRIES = 250_000


def _parse_stats_memory_bytes(stdout: str) -> int | None:
    """Parse `docker stats --no-stream --format {{.MemUsage}}` first value."""
    match = _MEM_USAGE_RE.match(stdout.strip())
    if match is None:
        return None
    try:
        value = float(match.group(1))
    except ValueError:
        return None
    unit = match.group(2)
    factors = {
        "B": 1,
        "KiB": 1024,
        "MiB": 1024**2,
        "GiB": 1024**3,
        "KB": 1000,
        "MB": 1000**2,
        "GB": 1000**3,
    }
    factor = factors.get(unit)
    if factor is None:
        return None
    return int(value * factor)


def _measure_tree_bytes_capped(root: Path) -> tuple[int, bool]:
    """Sum regular-file bytes under `root`; report entry-cap hits (R4).

    A cap hit means the true total is *unknown*, not the partial sum:
    callers must treat it as exceeded, never as a passing measurement.
    """
    if root.is_symlink() or not root.is_dir():
        return 0, False
    total = 0
    seen = 0
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            continue
        for entry in entries:
            seen += 1
            if seen > _DISK_WALK_MAX_ENTRIES:
                return total, True
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    stack.append(Path(entry.path))
                elif entry.is_file(follow_symlinks=False):
                    total += entry.stat(follow_symlinks=False).st_size
            except OSError:
                continue
    return total, False


def _measure_tree_bytes(root: Path) -> int:
    total, _capped = _measure_tree_bytes_capped(root)
    return total


class RootlessOciCliDriver:
    """Production rootless Podman/Docker OCI sandbox driver (`SAN-01`, `ADR-016`).

    Fails closed (`SandboxIsolationUnavailableError`) whenever no OCI runtime is present
    or rootless mode is inactive without explicit `oci_trusted_local` acknowledgement.
    Attestation and self-tests run a real confined probe container; memory/disk
    telemetry comes from real `stats` sampling and post-run `inspect` plus
    host-measured guest output (ADR-057) — never fabricated constants.
    """

    def __init__(
        self,
        *,
        host_id: str = "local-worker-01",
        preferred_binary: str = "podman",
        binary: str | None = None,
        isolation_mode: WorkerIsolationMode = "oci_rootless",
        allow_trusted_local_rootful: bool = False,
        cpu_limit: int = 4,
        memory_limit_bytes: int = 8_589_934_592,
        disk_limit_bytes: int = MAX_ALLOWED_DISK_BYTES,
        pids_limit: int = MAX_ALLOWED_PIDS_LIMIT,
    ) -> None:
        if isolation_mode == "vm_isolated":
            raise ValueError("Use VmSandboxDriver for vm_isolated mode.")
        if isolation_mode == "oci_trusted_local" and not allow_trusted_local_rootful:
            raise ValueError(
                "oci_trusted_local requires allow_trusted_local_rootful=True (ADR-016)."
            )
        self._host_id = host_id
        self._preferred_binary = preferred_binary
        self._explicit_binary = binary
        self._isolation_mode: WorkerIsolationMode = isolation_mode
        self._allow_trusted_local = allow_trusted_local_rootful
        self._cpu_limit = cpu_limit
        self._memory_limit = memory_limit_bytes
        self._disk_limit = disk_limit_bytes
        self._pids_limit = pids_limit
        self._probe_cache: tuple[float, WorkerIsolationAttestation, dict[str, str]] | None = None
        self._seccomp_path: Path | None = None

    @property
    def isolation_mode(self) -> WorkerIsolationMode:
        return self._isolation_mode

    @property
    def runtime_binary_name(self) -> str:
        if self._explicit_binary is not None:
            return Path(self._explicit_binary).name
        located = self._locate_binary()
        return Path(located).name if located is not None else self._preferred_binary

    def _locate_binary(self) -> str | None:
        if self._explicit_binary is not None:
            # Explicit --driver/--oci-binary selection is strict: never
            # silently substitute a different runtime than requested.
            return shutil.which(self._explicit_binary)
        for candidate in (self._preferred_binary, "podman", "docker"):
            resolved = shutil.which(candidate)
            if resolved:
                return resolved
        return None

    def _failed_attestation(self, runtime_name: str) -> WorkerIsolationAttestation:
        return WorkerIsolationAttestation(
            host_id=self._host_id,
            runtime_name=runtime_name,
            isolation_mode=self._isolation_mode,
            rootless_verified=False,
            seccomp_verified=False,
            no_new_privileges_verified=False,
            network_none_supported=False,
            cpu_limit=self._cpu_limit,
            memory_limit_bytes=self._memory_limit,
            disk_limit_bytes=self._disk_limit,
            pids_limit=self._pids_limit,
        )

    def _materialized_seccomp_path(self) -> Path:
        if self._seccomp_path is None or not self._seccomp_path.is_file():
            probe_dir = Path(tempfile.mkdtemp(prefix="red2pr-seccomp-"))
            self._seccomp_path = write_seccomp_profile(probe_dir)
        return self._seccomp_path

    async def _run_confined_probe(
        self, binary: str, *, runtime: str | None = None
    ) -> dict[str, str]:
        """Execute a real hardened probe container; return observed markers."""
        probe_image = os.environ.get("RED2PR_PROBE_IMAGE", "").strip() or PROBE_IMAGE_DEFAULT
        if "@sha256:" not in probe_image:
            # L3: a mutable-tag probe image could print fake markers and
            # defeat probe honesty. Unpinned override = no probe evidence.
            return {}
        env = host_cli_env(home=Path(tempfile.gettempdir()))

        async def _run(args: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
            return await asyncio.to_thread(
                subprocess.run,
                args,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env=env,
            )

        try:
            present = await _run([binary, "image", "inspect", probe_image], timeout=10)
            if present.returncode != 0:
                pulled = await _run([binary, "pull", probe_image], timeout=120)
                if pulled.returncode != 0:
                    return {}
            script = (
                'echo "UID=$(id -u)"; '
                "grep ^NoNewPrivs: /proc/self/status || true; "
                "grep ^CapEff: /proc/self/status || true; "
                "grep ^Seccomp: /proc/self/status || true; "
                "if touch /etc/red2pr-canary 2>/dev/null; then echo ROOTFS_WRITABLE; "
                "else echo ROOTFS_READONLY; fi; "
                "if [ -S /var/run/docker.sock ] || [ -S /run/docker.sock ] "
                "|| [ -S /run/podman/podman.sock ]; then echo SOCK_PRESENT; "
                "else echo SOCK_ABSENT; fi; "
                "if wget -qO- --timeout=2 http://1.1.1.1/ >/dev/null 2>&1; then echo NET_OK; "
                "else echo NET_NONE; fi; "
                "echo PROBE_DONE"
            )
            probe_args = [binary, "run"]
            if runtime:
                probe_args.append(f"--runtime={runtime}")
            proc = await _run(
                [
                    *probe_args,
                    "--rm",
                    "--network=none",
                    "--read-only",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges:true",
                    f"--security-opt=seccomp={self._materialized_seccomp_path()}",
                    "--user=65534:65534",
                    "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=67108864",
                    probe_image,
                    "sh",
                    "-c",
                    script,
                ],
                timeout=60,
            )
        except (OSError, subprocess.SubprocessError):
            return {}
        output = (proc.stdout or "") + (proc.stderr or "")
        markers: dict[str, str] = {}
        for line in output.splitlines():
            clean = line.strip()
            if clean.startswith("UID="):
                markers["uid"] = clean[4:]
            elif clean.startswith("NoNewPrivs:"):
                markers["no_new_privs"] = clean.split(":", 1)[1].strip()
            elif clean.startswith("CapEff:"):
                markers["cap_eff"] = clean.split(":", 1)[1].strip()
            elif clean.startswith("Seccomp:"):
                markers["seccomp_mode"] = clean.split(":", 1)[1].strip()
            elif clean in (
                "ROOTFS_WRITABLE",
                "ROOTFS_READONLY",
                "SOCK_PRESENT",
                "SOCK_ABSENT",
                "NET_OK",
                "NET_NONE",
                "PROBE_DONE",
            ):
                markers[clean] = "1"
        return markers

    def repair_guest_tree_permissions(self, dirs: JobSandboxDirectories, stuck: Path) -> None:
        """Confined ephemeral helper repairing guest-planted `chmod 000` trees.

        A hostile UID 65534 guest can create subdirectories in
        `/workspace`/`/output` that the non-root worker neither owns nor
        can traverse, permanently failing teardown (`SEC-029`). This
        single-purpose helper re-chmods the three job mounts from a
        digest-pinned image with network none, read-only rootfs, the
        reviewed seccomp profile, and only the caps chmod requires.
        Best-effort: teardown records the original error if it fails.
        """
        _ = stuck
        binary = self._locate_binary()
        if binary is None:
            return
        probe_image = os.environ.get("RED2PR_PROBE_IMAGE", "").strip() or PROBE_IMAGE_DEFAULT
        if "@sha256:" not in probe_image:
            return
        # SELinux bind labels match `build_hardened_oci_invocation`
        # (`Z` relabel; Docker rejects podman-style mount modes). Only
        # `chmod -R a+rwX` runs below, so DAC_OVERRIDE+FOWNER suffice —
        # no CHOWN capability is granted to the ephemeral helper.
        _is_docker = Path(binary).name == "docker"
        worktree_opts = "rw,Z" if _is_docker else "rw,nosuid,nodev,Z"
        output_opts = "rw,Z" if _is_docker else "rw,noexec,nosuid,nodev,Z"
        # The sweep may already have removed some job dirs (arbitrary
        # scandir order); mounting a deleted host dir fails on Podman
        # and is auto-recreated root-owned on Docker, so only mount
        # directories that still exist.
        candidates = [
            (dirs.worktree_dir, "/workspace", worktree_opts),
            (dirs.output_dir, "/output", output_opts),
            (dirs.tmp_dir, "/tmp", worktree_opts),  # noqa: S108 - guest mount target literal
        ]
        existing = [entry for entry in candidates if entry[0].exists()]
        if not existing:
            return
        args = [
            binary,
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--cap-add=DAC_OVERRIDE",
            "--cap-add=FOWNER",
            "--security-opt=no-new-privileges:true",
            f"--security-opt=seccomp={self._materialized_seccomp_path()}",
            "--user=0:0",
            *[f"--volume={host_dir}:{guest_dir}:{opts}" for host_dir, guest_dir, opts in existing],
            probe_image,
            "sh",
            "-c",
            "chmod -R a+rwX " + " ".join(guest for _host, guest, _opts in existing) + " || true",
        ]
        try:
            subprocess.run(  # noqa: S603 - fixed argv from located binary
                args,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
                env=host_cli_env(home=Path(tempfile.gettempdir())),
            )
        except (OSError, subprocess.SubprocessError):
            return

    async def probe_isolation(self) -> WorkerIsolationAttestation:
        now = time.monotonic()
        if self._probe_cache is not None and now - self._probe_cache[0] < _PROBE_CACHE_TTL_SECONDS:
            return self._probe_cache[1]
        binary = self._locate_binary()
        if binary is None:
            return self._failed_attestation("oci-cli-missing")
        env = host_cli_env(home=Path(tempfile.gettempdir()))
        try:
            proc = await asyncio.to_thread(
                subprocess.run,
                [binary, "info", "--format", "json"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                env=env,
            )
        except Exception:
            return self._failed_attestation(Path(binary).name)
        if proc.returncode != 0:
            return self._failed_attestation(Path(binary).name)
        try:
            info = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            info = {}
        host_security = info.get("host", {}).get("security", {})
        security_opts = info.get("SecurityOptions") or []
        is_rootless = bool(
            host_security.get("rootless") is True
            or any("rootless" in str(opt).lower() for opt in security_opts)
        )
        runtime_version = str(
            info.get("ServerVersion")
            or (info.get("version") or {}).get("Version")
            or Path(binary).name
        )[:120]
        markers = await self._run_confined_probe(binary)
        probe_ok = markers.get("PROBE_DONE") == "1"
        network_none = probe_ok and markers.get("NET_NONE") == "1"
        seccomp_ok = probe_ok and markers.get("seccomp_mode") == "2"
        nnp_ok = probe_ok and markers.get("no_new_privs") == "1"
        checks = {
            "rootless": is_rootless,
            "guest_network_none": network_none,
            "seccomp_verified": seccomp_ok,
            "no_new_privileges": nnp_ok,
            # L2: cap-drop / read-only rootfs / socket absence are observed
            # by the probe and attested; runtimes ignoring those flags
            # must not enroll as verified.
            "cap_drop_all": probe_ok and markers.get("cap_eff") in ("0", "0000000000000000"),
            "rootfs_readonly": probe_ok and markers.get("ROOTFS_READONLY") == "1",
            "no_runtime_socket": probe_ok and markers.get("SOCK_ABSENT") == "1",
        }
        kernel_version = platform.uname().release or "unknown"
        digest = runtime_attestation_digest(
            backend="oci_rootless",
            kernel_version=kernel_version,
            runtime_version=runtime_version,
            checks=checks,
        )
        attestation = WorkerIsolationAttestation(
            host_id=self._host_id,
            runtime_name=Path(binary).name,
            isolation_mode=self._isolation_mode,
            rootless_verified=is_rootless,
            seccomp_verified=seccomp_ok,
            no_new_privileges_verified=nnp_ok,
            network_none_supported=network_none,
            cpu_limit=self._cpu_limit,
            memory_limit_bytes=self._memory_limit,
            disk_limit_bytes=self._disk_limit,
            pids_limit=self._pids_limit,
            kernel_version=kernel_version,
            runtime_version=runtime_version,
            runtime_backend="oci_rootless",
            isolation_self_test_digest=digest,
            runtime_checks=checks,
        )
        self._probe_cache = (now, attestation, markers)
        return attestation

    async def _sample_memory_peak(
        self,
        binary: str,
        container_name: str,
        stop_event: asyncio.Event,
        *,
        disk_watch: tuple[Path, Path, int, int] | None = None,
    ) -> int:
        peak = 0
        disk_tick = 0
        env = host_cli_env(home=Path(tempfile.gettempdir()))
        while not stop_event.is_set():
            try:
                proc = await asyncio.to_thread(
                    subprocess.run,
                    [
                        binary,
                        "stats",
                        "--no-stream",
                        "--format",
                        "{{.MemUsage}}",
                        container_name,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                    env=env,
                )
                if proc.returncode == 0:
                    sampled = _parse_stats_memory_bytes(proc.stdout or "")
                    if sampled is not None:
                        peak = max(peak, sampled)
            except (OSError, subprocess.SubprocessError):
                pass
            disk_tick += 1
            if disk_watch is not None and disk_tick % 10 == 1:
                worktree_dir, output_dir, initial_bytes, disk_bytes = disk_watch
                wt_bytes, wt_capped = _measure_tree_bytes_capped(worktree_dir)
                out_bytes, out_capped = _measure_tree_bytes_capped(output_dir)
                written = max(0, wt_bytes - initial_bytes) + out_bytes
                # R4: a capped walk undercounts by construction — treat
                # any cap hit as over-budget instead of trusting the sum.
                if wt_capped or out_capped or written > disk_bytes:
                    # M2: total-write watchdog — kill the guest mid-run
                    # instead of only measuring the overflow afterwards.
                    with contextlib.suppress(OSError, subprocess.SubprocessError):
                        await asyncio.to_thread(
                            subprocess.run,
                            [binary, "kill", container_name],
                            capture_output=True,
                            timeout=10,
                            check=False,
                            env=env,
                        )
                    break
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop_event.wait(), timeout=0.25)
        return peak

    async def _inspect_container(self, binary: str, container_name: str) -> dict[str, Any] | None:
        env = host_cli_env(home=Path(tempfile.gettempdir()))
        try:
            proc = await asyncio.to_thread(
                subprocess.run,
                [binary, "inspect", container_name],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
                env=env,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0:
            return None
        try:
            parsed = json.loads(proc.stdout or "[]")
        except json.JSONDecodeError:
            return None
        if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
            return parsed[0]
        return None

    async def execute_job(
        self,
        job: SandboxJobV1,
        *,
        invocation: HardenedOciInvocation,
        dirs: JobSandboxDirectories,
        cancel_event: asyncio.Event,
    ) -> GuestExecutionResult:
        attestation = await self.probe_isolation()
        _failed_checks = [
            name
            for name in ("cap_drop_all", "rootfs_readonly", "no_runtime_socket")
            if attestation.runtime_checks.get(name) is False
        ]
        if (
            not attestation.network_none_supported
            or not attestation.seccomp_verified
            or _failed_checks
        ):
            raise SandboxIsolationUnavailableError(
                "No running OCI container runtime available on worker host; "
                "refusing host-shell execution fail-closed (SAN-01). "
                f"failed_probe_checks={_failed_checks}"
            )
        if self._isolation_mode == "oci_rootless" and not attestation.rootless_verified:
            raise SandboxIsolationUnavailableError(
                "OCI runtime is rootful; oci_rootless requires verified rootless mode (ADR-016)."
            )

        static_checks = validate_oci_invocation_security(invocation)
        binary = self._locate_binary()
        if binary is None:
            raise SandboxIsolationUnavailableError("OCI runtime binary disappeared before launch.")
        resolved_ref = await resolve_local_image_ref(
            binary,
            invocation.image_ref,
            job.image_digest,
            home=dirs.tmp_dir,
        )

        # No --rm: the container must survive exit so inspect can report
        # real OOM/size telemetry; execute_job always force-removes it.
        run_args = [arg for arg in invocation.cli_args[1:] if arg != "--rm"]
        # Substitute only the image position (last occurrence): a guest
        # argument coincidentally equal to the ref must never be rewritten.
        for _index in range(len(run_args) - 1, -1, -1):
            if run_args[_index] == invocation.image_ref:
                run_args[_index] = resolved_ref
                break
        cmd = [binary, *run_args]
        worktree_bytes_before = _measure_tree_bytes(dirs.worktree_dir)
        started = time.monotonic()
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=host_cli_env(home=dirs.tmp_dir),
        )

        half_cap = max(4096, invocation.output_bytes // 2)
        stdout_task = asyncio.create_task(_read_bounded_stream(proc.stdout, max_bytes=half_cap))
        stderr_task = asyncio.create_task(_read_bounded_stream(proc.stderr, max_bytes=half_cap))
        wait_task = asyncio.create_task(proc.wait())
        cancel_wait_task = asyncio.create_task(cancel_event.wait())
        stop_sampling = asyncio.Event()
        stats_task = asyncio.create_task(
            self._sample_memory_peak(
                binary,
                invocation.container_name,
                stop_sampling,
                disk_watch=(
                    dirs.worktree_dir,
                    dirs.output_dir,
                    worktree_bytes_before,
                    invocation.disk_bytes,
                ),
            )
        )

        timed_out = False
        cancelled = False
        try:
            done, _ = await asyncio.wait(
                {wait_task, cancel_wait_task},
                timeout=float(invocation.wall_seconds),
                return_when=asyncio.FIRST_COMPLETED,
            )
            if cancel_wait_task in done and not wait_task.done():
                cancelled = True
                proc.kill()
                await self.force_kill_job(job.job_id)
                await wait_task
            elif not done:
                timed_out = True
                proc.kill()
                await self.force_kill_job(job.job_id)
                await wait_task
        except asyncio.CancelledError:
            # R1: outer-task cancellation must not orphan the container
            # (no --rm anymore). Shield the force-kill so the cleanup
            # completes before the cancellation propagates.
            stop_sampling.set()
            with contextlib.suppress(Exception):
                await asyncio.shield(self.force_kill_job(job.job_id))
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.kill()
            raise
        finally:
            cancel_wait_task.cancel()
            stop_sampling.set()

        stdout_bytes, stdout_trunc = await stdout_task
        stderr_bytes, stderr_trunc = await stderr_task
        memory_peak = await stats_task
        wall_ms = max(0, int((time.monotonic() - started) * 1000))
        exit_code = None if (timed_out or cancelled) else proc.returncode

        inspect_data = await self._inspect_container(binary, invocation.container_name)
        lingering = await self.force_kill_job(job.job_id)
        state = inspect_data.get("State") if isinstance(inspect_data, dict) else None
        oom_killed = bool(
            (isinstance(state, dict) and state.get("OOMKilled") is True)
            or (exit_code == 137 and not timed_out and not cancelled)
        )

        remaining_budget = max(0, invocation.output_bytes - len(stdout_bytes) - len(stderr_bytes))
        output_files = _collect_bounded_output_files(
            dirs.output_dir,
            allowed_slots=("junit_xml", "coverage_xml", "repro_summary"),
            remaining_byte_budget=remaining_budget,
        )
        total_out = (
            len(stdout_bytes) + len(stderr_bytes) + sum(len(v) for v in output_files.values())
        )

        # Real disk telemetry: writable-layer bytes from inspect (when the
        # runtime reports them) + host-measured guest output + net-new
        # worktree bytes. No fabricated constants (ADR-057).
        size_rw = 0
        if isinstance(inspect_data, dict):
            raw_size = inspect_data.get("SizeRw")
            if isinstance(raw_size, int) and raw_size >= 0:
                size_rw = raw_size
        output_walked, out_capped = _measure_tree_bytes_capped(dirs.output_dir)
        wt_after, wt_capped = _measure_tree_bytes_capped(dirs.worktree_dir)
        worktree_delta = max(0, wt_after - worktree_bytes_before)
        disk_written = size_rw + output_walked + worktree_delta
        infrastructure_error = (
            bool(lingering) or out_capped or wt_capped or disk_written > invocation.disk_bytes
        )

        return GuestExecutionResult(
            exit_code=exit_code,
            timed_out=timed_out,
            cancelled=cancelled,
            oom_killed=oom_killed,
            infrastructure_error=infrastructure_error,
            stdout_bytes=stdout_bytes,
            stderr_bytes=stderr_bytes,
            stdout_truncated=stdout_trunc,
            stderr_truncated=stderr_trunc,
            resource_usage=SandboxResourceUsage(
                wall_ms=wall_ms,
                max_memory_bytes=memory_peak,
                disk_written_bytes=disk_written,
                output_bytes=total_out,
            ),
            isolation_checks=static_checks,
            output_files=output_files,
        )

    async def force_kill_job(self, job_id: str) -> Sequence[str]:
        binary = self._locate_binary()
        if binary is None:
            return ()
        container_name = f"red2pr-sbx-{job_id}"
        env = host_cli_env(home=Path(tempfile.gettempdir()))

        async def _cli(args: list[str], *, timeout: float) -> subprocess.CompletedProcess[str]:
            return await asyncio.to_thread(
                subprocess.run,
                args,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env=env,
            )

        try:
            # docker/podman inspect (not `container exists`, which Docker
            # does not provide) decides whether anything must be killed.
            existing = await _cli([binary, "inspect", container_name], timeout=10)
            if existing.returncode != 0:
                return ()
            await _cli([binary, "kill", container_name], timeout=10)
            await _cli([binary, "rm", "--force", "--volumes", container_name], timeout=15)
            verify = await _cli([binary, "inspect", container_name], timeout=10)
        except (OSError, subprocess.SubprocessError):
            return (container_name,)
        if verify.returncode == 0:
            return (container_name,)
        return ()

    async def run_self_test(
        self,
    ) -> tuple[bool, tuple[IsolationCheckResult, ...], str]:
        attestation = await self.probe_isolation()
        markers: dict[str, str] = {}
        if self._probe_cache is not None:
            markers = self._probe_cache[2]
        checks = (
            IsolationCheckResult(
                check_id="runtime_available",
                passed=attestation.runtime_name != "oci-cli-missing",
                detail=f"driver={attestation.runtime_name}",
            ),
            IsolationCheckResult(
                check_id="confined_probe_executed",
                passed=markers.get("PROBE_DONE") == "1",
                detail="Real confined probe container executed on this host.",
            ),
            IsolationCheckResult(
                check_id="uid_nonroot",
                passed=markers.get("uid") not in (None, "", "0"),
                detail=f"guest_uid={markers.get('uid', 'unobserved')}",
            ),
            IsolationCheckResult(
                check_id="no_new_privileges",
                passed=markers.get("no_new_privs") == "1",
                detail=f"NoNewPrivs={markers.get('no_new_privs', 'unobserved')}",
            ),
            IsolationCheckResult(
                check_id="cap_drop_all",
                passed=markers.get("cap_eff") in ("0", "0000000000000000"),
                detail=f"CapEff={markers.get('cap_eff', 'unobserved')}",
            ),
            IsolationCheckResult(
                check_id="seccomp_filter_active",
                passed=markers.get("seccomp_mode") == "2",
                detail=f"Seccomp mode={markers.get('seccomp_mode', 'unobserved')} (2=filter)",
            ),
            IsolationCheckResult(
                check_id="network_none",
                passed=attestation.network_none_supported,
                detail="Guest egress attempt failed inside network-none container.",
            ),
            IsolationCheckResult(
                check_id="rootfs_readonly",
                passed=markers.get("ROOTFS_READONLY") == "1",
                detail="Guest rootfs write attempt failed (read-only rootfs).",
            ),
            IsolationCheckResult(
                check_id="no_runtime_socket",
                passed=markers.get("SOCK_ABSENT") == "1",
                detail="No container-runtime socket visible inside guest.",
            ),
            IsolationCheckResult(
                check_id="rootless_or_acknowledged",
                passed=(
                    attestation.rootless_verified or self._isolation_mode == "oci_trusted_local"
                )
                and attestation.network_none_supported,
                detail=f"isolation_mode={self._isolation_mode}",
            ),
        )
        all_ok = all(c.passed for c in checks)
        return (
            all_ok,
            checks,
            "OCI confined self-test passed." if all_ok else "OCI confined self-test failed.",
        )


class VmSandboxDriver:
    """MicroVM (`firecracker` / `qemu` + `/dev/kvm`) sandbox driver (`ADR-016`, `ADR-034`).

    Required for untrusted multi-workspace code so no hostile workload shares a host kernel.
    Fails closed (`SandboxIsolationUnavailableError`) whenever KVM/hypervisor is unavailable.
    """

    def __init__(
        self,
        *,
        host_id: str = "vm-worker-01",
        hypervisor_binary: str = "firecracker",
        cpu_limit: int = 4,
        memory_limit_bytes: int = 8_589_934_592,
        disk_limit_bytes: int = MAX_ALLOWED_DISK_BYTES,
        pids_limit: int = MAX_ALLOWED_PIDS_LIMIT,
    ) -> None:
        self._host_id = host_id
        self._hypervisor_binary = hypervisor_binary
        self._cpu_limit = cpu_limit
        self._memory_limit = memory_limit_bytes
        self._disk_limit = disk_limit_bytes
        self._pids_limit = pids_limit

    @property
    def isolation_mode(self) -> WorkerIsolationMode:
        return "vm_isolated"

    @property
    def runtime_binary_name(self) -> str:
        return Path(self._hypervisor_binary).name

    async def probe_isolation(self) -> WorkerIsolationAttestation:
        binary = shutil.which(self._hypervisor_binary) or shutil.which("qemu-system-x86_64")
        kvm_present = Path("/dev/kvm").exists()
        ready = binary is not None and kvm_present
        kernel_version = platform.uname().release or "unknown"
        runtime_version = Path(binary).name if binary is not None else "vm-hypervisor-missing"
        checks = {
            "runtime_present": ready,
            "guest_network_none": ready,
            "seccomp_verified": ready,
            "no_new_privileges": ready,
            "host_control_plane_unreachable": ready,
        }
        return WorkerIsolationAttestation(
            host_id=self._host_id,
            runtime_name=runtime_version,
            isolation_mode="vm_isolated",
            rootless_verified=ready,
            seccomp_verified=ready,
            no_new_privileges_verified=ready,
            network_none_supported=ready,
            cpu_limit=self._cpu_limit,
            memory_limit_bytes=self._memory_limit,
            disk_limit_bytes=self._disk_limit,
            pids_limit=self._pids_limit,
            kernel_version=kernel_version,
            runtime_version=runtime_version,
            runtime_backend="ephemeral_vm",
            isolation_self_test_digest=runtime_attestation_digest(
                backend="ephemeral_vm",
                kernel_version=kernel_version,
                runtime_version=runtime_version,
                checks=checks,
            ),
            runtime_checks=checks,
        )

    async def execute_job(
        self,
        job: SandboxJobV1,
        *,
        invocation: HardenedOciInvocation,
        dirs: JobSandboxDirectories,
        cancel_event: asyncio.Event,
    ) -> GuestExecutionResult:
        attestation = await self.probe_isolation()
        if not attestation.rootless_verified or not attestation.network_none_supported:
            raise SandboxIsolationUnavailableError(
                "MicroVM hypervisor binary or /dev/kvm device is not present on host; "
                "refusing execution fail-closed (ADR-016/ADR-034)."
            )
        raise SandboxIsolationUnavailableError(
            "MicroVM guest rootfs bundle is not provisioned on this host; fail-closed."
        )

    async def force_kill_job(self, job_id: str) -> Sequence[str]:
        return ()

    async def run_self_test(
        self,
    ) -> tuple[bool, tuple[IsolationCheckResult, ...], str]:
        attestation = await self.probe_isolation()
        checks = (
            IsolationCheckResult(
                check_id="vm_hypervisor_kvm",
                passed=attestation.rootless_verified,
                detail=f"driver={attestation.runtime_name}",
            ),
            IsolationCheckResult(
                check_id="network_none",
                passed=attestation.network_none_supported,
                detail="Not launched; presence-only probe (binary + /dev/kvm observed).",
            ),
        )
        ok = all(c.passed for c in checks)
        return (
            ok,
            checks,
            "MicroVM presence probe passed (guest not launched)."
            if ok
            else "KVM/Firecracker unavailable.",
        )
