"""PAND-61 (C7a) post-RC hardening regressions.

AppArmor profile contract (``abi <abi/3.0>,`` plus slash-containing
abstract-Unix-socket denies ``addr=@**`` / ``peer=(addr=@**)`` with a
live ``apparmor_parser -Q -K`` compile) and the gVisor
``probe_isolation()`` concurrency contract: concurrent probes on one
shared driver instance are serialized so the confined-probe cache
attribution stays consistent and the probe runs once.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from py_contracts.worker import WorkerIsolationAttestation
from red2pr_worker.backends.gvisor import GvisorSandboxDriver
from red2pr_worker.oci_runner import RootlessOciCliDriver

REPO_ROOT = Path(__file__).resolve().parents[3]
PROFILE_PATH = REPO_ROOT / "deploy" / "security" / "red2pr-apparmor.v1"

_GOOD_MARKERS: dict[str, str] = {
    "PROBE_DONE": "1",
    "NET_NONE": "1",
    "seccomp_mode": "2",
    "no_new_privs": "1",
    "cap_eff": "0",
    "ROOTFS_READONLY": "1",
    "SOCK_ABSENT": "1",
}


def test_apparmor_profile_pins_abi3_and_abstract_socket_denies() -> None:
    profile = PROFILE_PATH.read_text(encoding="utf-8")
    lines = [line.strip() for line in profile.splitlines()]
    assert "abi <abi/3.0>," in lines
    # The abi directive governs the profile that follows it.
    assert lines.index("abi <abi/3.0>,") < next(
        index for index, line in enumerate(lines) if line.startswith("profile red2pr-guest")
    )
    # `@*` cannot cross `/`, so slash-containing abstract names need `@**`.
    assert "deny unix (connect, bind, send, receive) addr=@**," in lines
    assert "deny unix (connect, send, receive) peer=(addr=@**)," in lines
    assert "addr=@*," not in profile


def test_apparmor_profile_compiles_with_live_parser_qk() -> None:
    parser = shutil.which("apparmor_parser")
    if parser is None and Path("/usr/sbin/apparmor_parser").exists():
        parser = "/usr/sbin/apparmor_parser"
    if parser is None:
        pytest.skip("apparmor_parser not available on this host")
    proc = subprocess.run(  # noqa: S603 - fixed argv, located parser binary
        [parser, "-Q", "-K", str(PROFILE_PATH)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


class _SlowFakeRuntime:
    """Fake OCI runtime whose confined probe yields, forcing overlap."""

    def __init__(self, markers: dict[str, str]) -> None:
        self.markers = dict(markers)
        self.probe_calls = 0

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fake_which(name: str) -> str | None:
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
            await asyncio.sleep(0.02)
            return dict(self.markers)

        monkeypatch.setattr(shutil, "which", fake_which)
        monkeypatch.setattr(subprocess, "run", fake_run)
        monkeypatch.setattr(RootlessOciCliDriver, "_run_confined_probe", fake_confined_probe)


def _make_driver() -> GvisorSandboxDriver:
    return GvisorSandboxDriver(gvisor_runtime="runsc", preferred_binary="podman")


def test_gvisor_concurrent_cold_probes_run_confined_probe_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = _SlowFakeRuntime(_GOOD_MARKERS)
    runtime.install(monkeypatch)
    driver = _make_driver()

    async def probe_concurrently() -> list[WorkerIsolationAttestation]:
        return list(await asyncio.gather(*(driver.probe_isolation() for _ in range(4))))

    attestations = asyncio.run(probe_concurrently())
    assert len(attestations) == 4
    for attestation in attestations:
        assert attestation.runtime_checks.get("confined_probe_under_runsc") is True
        assert all(attestation.runtime_checks.values())
    # Serialized probes share the first confined run via the base cache.
    assert runtime.probe_calls == 1
    assert driver._probe_cache is not None
    assert driver._confined_probe_cache_ts == driver._probe_cache[0]


def test_gvisor_concurrent_failing_probes_stay_consistently_unconfined(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = _SlowFakeRuntime({})
    runtime.install(monkeypatch)
    driver = _make_driver()

    async def probe_concurrently() -> list[WorkerIsolationAttestation]:
        return list(await asyncio.gather(*(driver.probe_isolation() for _ in range(4))))

    attestations = asyncio.run(probe_concurrently())
    for attestation in attestations:
        assert attestation.runtime_checks.get("confined_probe_under_runsc") is False
    assert runtime.probe_calls == 1
    assert driver._confined_probe_cache_ts is None
