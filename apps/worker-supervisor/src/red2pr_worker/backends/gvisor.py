"""gVisor `runsc` availability and attestation helpers (`SAN-04`)."""

from __future__ import annotations

import asyncio
import platform
import shutil
import subprocess
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from py_contracts.worker import SandboxJobV1, WorkerIsolationAttestation
from red2pr_worker.backends.attestation import RuntimeAttestationReport, build_runtime_attestation
from red2pr_worker.cleanup import JobSandboxDirectories
from red2pr_worker.oci_runner import (
    GuestExecutionResult,
    HardenedOciInvocation,
    RootlessOciCliDriver,
    SandboxIsolationUnavailableError,
)


class GvisorRuntimeBackend:
    """Probe a configured gVisor runtime without treating presence as isolation proof."""

    def __init__(self, *, binary: str = "runsc") -> None:
        self._binary = binary

    async def probe(
        self,
        *,
        kernel_version: str,
        checks: Mapping[str, bool],
    ) -> RuntimeAttestationReport:
        resolved = shutil.which(self._binary)
        version = "unavailable"
        runtime_present = resolved is not None
        if resolved is not None:
            try:
                proc = await asyncio.to_thread(
                    subprocess.run,
                    [resolved, "--version"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                runtime_present = proc.returncode == 0
                version = (proc.stdout or proc.stderr).strip().splitlines()[0][:120]
            except (OSError, subprocess.SubprocessError, IndexError):
                runtime_present = False
        report_checks = dict(checks)
        report_checks["runtime_present"] = runtime_present
        report_checks.setdefault("confined_probe_under_runsc", False)
        return build_runtime_attestation(
            backend="gvisor_runsc",
            kernel_version=kernel_version,
            runtime_version=version,
            checks=report_checks,
        )


class GvisorSandboxDriver(RootlessOciCliDriver):
    """Rootless OCI execution explicitly pinned to gVisor `runsc`."""

    def __init__(self, *, gvisor_runtime: str = "runsc", **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._gvisor_runtime = gvisor_runtime
        self._confined_probe_ran = False
        self._confined_probe_cache_ts: float | None = None
        self._probe_lock = asyncio.Lock()

    async def _run_confined_probe(
        self, binary: str, *, runtime: str | None = None
    ) -> dict[str, str]:
        """Run the confined probe under runsc so its markers are gVisor evidence."""
        markers = await super()._run_confined_probe(binary, runtime=runtime or self._gvisor_runtime)
        self._confined_probe_ran = markers.get("PROBE_DONE") == "1"
        return markers

    async def probe_isolation(self) -> WorkerIsolationAttestation:
        # Serialize probes on this shared driver instance: the confined-probe
        # flag and base cache binding below are instance state, so concurrent
        # callers would each re-run the confined probe and race its cache
        # attribution (PAND-61). Current WorkerSupervisor callers are
        # sequential, so the lock is uncontended there; it guards future
        # concurrent callers on the same instance.
        async with self._probe_lock:
            return await self._probe_isolation_serialized()

    async def _probe_isolation_serialized(self) -> WorkerIsolationAttestation:
        # Never trust a confined-probe success from an earlier probe:
        # reset before the base probe runs (which may serve its cache
        # without executing a fresh probe at all). Cache validity is
        # bound to the base probe cache timestamp below so a warm-cache
        # hit still credits the confined probe that produced that entry.
        prev_cache_ts = self._probe_cache[0] if self._probe_cache is not None else None
        self._confined_probe_ran = False
        base = await super().probe_isolation()
        cache_hit = (
            self._probe_cache is not None
            and prev_cache_ts is not None
            and self._probe_cache[0] == prev_cache_ts
            and base is self._probe_cache[1]
        )
        if cache_hit:
            confined_ran = self._confined_probe_cache_ts == prev_cache_ts
        else:
            if (
                self._confined_probe_ran
                and self._probe_cache is not None
                and base is self._probe_cache[1]
            ):
                self._confined_probe_cache_ts = self._probe_cache[0]
            else:
                self._confined_probe_cache_ts = None
            confined_ran = self._confined_probe_ran
        resolved = shutil.which(self._gvisor_runtime)
        runtime_version = "unavailable"
        present = resolved is not None
        if resolved is not None:
            try:
                proc = await asyncio.to_thread(
                    subprocess.run,
                    [resolved, "--version"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                present = proc.returncode == 0
                runtime_version = (proc.stdout or proc.stderr).strip().splitlines()[0][:120]
            except (OSError, subprocess.SubprocessError, IndexError):
                present = False
        # ADR-057: every hardened check is gated on the real runsc probe.
        # Without a working runsc binary the driver must attest *nothing*
        # (the previous probe inherited base OCI booleans and omitted the
        # mandatory host_control_plane_unreachable check, so enrollment
        # accepted a non-gVisor host as gVisor-hardened).
        kernel_version = platform.uname().release or "unknown"
        # R3/L2b: merge the base probe checks (gated on the confined
        # runsc probe) instead of replacing them, so cap/rootfs/socket
        # evidence is never silently dropped on the gVisor path.
        # ADR-057 hardening requires a real confined probe executed under
        # --runtime=runsc; a present runsc binary alone proves nothing.
        confined = present and confined_ran
        checks = {
            "confined_probe_under_runsc": confined,
            "runtime_present": present,
            "guest_network_none": confined and base.network_none_supported,
            "seccomp_verified": confined and base.seccomp_verified,
            "no_new_privileges": confined and base.no_new_privileges_verified,
            "host_control_plane_unreachable": confined and base.network_none_supported,
            "cap_drop_all": confined and base.runtime_checks.get("cap_drop_all") is True,
            "rootfs_readonly": confined and base.runtime_checks.get("rootfs_readonly") is True,
            "no_runtime_socket": confined and base.runtime_checks.get("no_runtime_socket") is True,
        }
        report = build_runtime_attestation(
            backend="gvisor_runsc",
            kernel_version=kernel_version,
            runtime_version=runtime_version,
            checks=checks,
        )
        return base.model_copy(
            update={
                "runtime_name": self._gvisor_runtime,
                "runtime_backend": "gvisor_runsc",
                "kernel_version": kernel_version,
                "runtime_version": runtime_version,
                "rootless_verified": confined and base.rootless_verified,
                "seccomp_verified": checks["seccomp_verified"],
                "no_new_privileges_verified": checks["no_new_privileges"],
                "network_none_supported": checks["guest_network_none"],
                "runtime_checks": checks,
                "isolation_self_test_digest": report.self_test_digest,
            }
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
        if not attestation.runtime_checks.get("runtime_present"):
            raise SandboxIsolationUnavailableError("gVisor runsc runtime is unavailable.")
        if not attestation.runtime_checks.get("confined_probe_under_runsc"):
            raise SandboxIsolationUnavailableError(
                "gVisor confined probe did not execute under runsc; refusing hardened execution."
            )
        args = list(invocation.cli_args)
        if len(args) < 2 or args[1] != "run":
            raise SandboxIsolationUnavailableError("Invalid OCI run invocation for gVisor.")
        args.insert(2, f"--runtime={self._gvisor_runtime}")
        return await super().execute_job(
            job,
            invocation=replace(invocation, cli_args=tuple(args)),
            dirs=dirs,
            cancel_event=cancel_event,
        )
