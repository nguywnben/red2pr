"""Standalone Z3 Worker Supervisor loop (`SAN-01`, `S-21`, `W-04`, `W-08`, `NFR-02`).

Coordinates fail-closed preflight, mTLS job polling, safe archive extraction,
15s lease heartbeats with cooperative cancellation & 409 stale-fence abort,
write-only artifact uploads (`<=100 MiB`), verified ephemeral cleanup, and
external Ed25519 `ResultV1` signing (`ADR-035`, `SEC-021`, `SEC-029`, `SEC-030`).
"""

# ruff: noqa: S103
# Guest-uid chmod sites below carry per-site ADR-032 C9b CodeQL suppressions.

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import os
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import httpx

from py_contracts.crypto import sha256_canonical_json
from py_contracts.worker import (
    WORKER_PROTOCOL_V1,
    ResultArtifactRef,
    ResultTermination,
    ResultV1,
    SandboxJobV1,
    SandboxResourceUsage,
    WorkerArtifactUploadRequest,
    WorkerArtifactUploadResponse,
    WorkerCancelAckRequest,
    WorkerCancelAckResponse,
    WorkerIsolationAttestation,
    WorkerJobHeartbeatRequest,
    WorkerJobHeartbeatResponse,
    WorkerJobResultReceipt,
    WorkerPollRequest,
    WorkerPollResponse,
)
from red2pr_worker.cleanup import (
    CleanupVerificationResult,
    EphemeralWorkspaceCleaner,
    JobSandboxDirectories,
    UnsafeSourceArchiveError,
    _remove_tree_no_follow,
    safe_extract_source_archive,
)
from red2pr_worker.enroll import (
    MtlsWorkerCredentials,
    WorkerEnrollmentError,
    validate_attestation_fail_closed,
)
from red2pr_worker.materializer import (
    DependencyCacheIntegrityError,
    PatchApplyError,
    TenantDependencyCacheManager,
    apply_unified_diff_to_worktree,
)
from red2pr_worker.oci_runner import (
    REVIEWED_PROFILE_COMMANDS,
    GuestExecutionResult,
    SandboxIsolationUnavailableError,
    SandboxRuntimeDriver,
    build_hardened_oci_invocation,
    read_bounded_file,
    validate_oci_invocation_security,
    write_seccomp_profile,
)
from red2pr_worker.signer import ExternalResultSigner

DEFAULT_SUPERVISOR_HEARTBEAT_SECONDS = 15.0

CycleDisposition = Literal[
    "completed",
    "cancelled",
    "aborted_stale_lease",
    "quarantined",
]


@dataclass(frozen=True, slots=True)
class SupervisorCycleOutcome:
    """Deterministic summary of a single polled & executed `SandboxJobV1` cycle."""

    job_id: str
    lease_epoch: int
    disposition: CycleDisposition
    result: ResultV1 | None
    receipt: WorkerJobResultReceipt | None
    cleanup: CleanupVerificationResult


class WorkerSupervisor:
    """Isolated `Z3` worker supervisor process with zero control-plane imports."""

    def __init__(
        self,
        *,
        credentials: MtlsWorkerCredentials,
        signer: ExternalResultSigner,
        driver: SandboxRuntimeDriver,
        scratch_dir: Path,
        state_dir: Path,
        supported_profiles: Sequence[str] | None = None,
        heartbeat_interval_seconds: float = DEFAULT_SUPERVISOR_HEARTBEAT_SECONDS,
        allow_trusted_local_mode: bool = False,
        dep_cache_manager: TenantDependencyCacheManager | None = None,
    ) -> None:
        if heartbeat_interval_seconds <= 0:
            raise ValueError("heartbeat_interval_seconds must be > 0")
        self._credentials = credentials
        self._signer = signer
        self._driver = driver
        self._cleaner = EphemeralWorkspaceCleaner(scratch_dir)
        self._signer.assert_outside_guest_workspace(self._cleaner.base_dir)
        self._seccomp_path = write_seccomp_profile(state_dir)
        self._dep_cache = dep_cache_manager or TenantDependencyCacheManager(state_dir / "dep-cache")
        if self._dep_cache.root_dir.is_relative_to(self._cleaner.base_dir):
            raise ValueError(
                "Tenant dependency cache root must reside outside writable guest scratch (SEC-036)."
            )
        self._supported_profiles = tuple(
            supported_profiles
            if supported_profiles is not None
            else sorted(REVIEWED_PROFILE_COMMANDS.keys())
        )
        self._heartbeat_interval = heartbeat_interval_seconds
        self._allow_trusted_local = allow_trusted_local_mode
        self._quarantined = False

    @property
    def dep_cache(self) -> TenantDependencyCacheManager:
        return self._dep_cache

    @property
    def worker_id(self) -> str:
        return self._credentials.worker_id

    @property
    def is_quarantined(self) -> bool:
        return self._quarantined

    async def preflight(self) -> WorkerIsolationAttestation:
        """Verify isolated OCI/VM posture fail-closed before accepting any work (`SAN-01`)."""
        if self._quarantined:
            raise SandboxIsolationUnavailableError(
                "Worker supervisor is quarantined and cannot accept new sandbox jobs."
            )
        attestation = await self._driver.probe_isolation()
        try:
            validate_attestation_fail_closed(attestation)
        except WorkerEnrollmentError as exc:
            raise SandboxIsolationUnavailableError(str(exc)) from exc

        if attestation.isolation_mode == "oci_trusted_local" and not self._allow_trusted_local:
            raise SandboxIsolationUnavailableError(
                "Worker is in oci_trusted_local mode without local operator acknowledgement."
            )
        self._signer.assert_outside_guest_workspace(self._cleaner.base_dir)
        return attestation

    async def _teardown_verified(
        self,
        dirs: JobSandboxDirectories,
        *,
        kill_runtime: Callable[[], Awaitable[Sequence[str]]] | None = None,
    ) -> CleanupVerificationResult:
        repair = getattr(self._driver, "repair_guest_tree_permissions", None)
        return await self._cleaner.teardown_and_verify(
            dirs,
            kill_runtime=kill_runtime,
            repair_permissions=((lambda stuck: repair(dirs, stuck)) if callable(repair) else None),
        )

    async def _upload_slot_bytes(
        self,
        client: httpx.AsyncClient,
        *,
        job: SandboxJobV1,
        slot_name: str,
        mime: str,
        payload: bytes,
    ) -> ResultArtifactRef:
        digest = hashlib.sha256(payload).hexdigest()
        req = WorkerArtifactUploadRequest(
            lease_epoch=job.lease_epoch,
            capability_nonce=job.capability_nonce,
            slot_name=slot_name,
            mime=mime,
            content_b64=base64.b64encode(payload).decode("ascii"),
            digest=digest,
        )
        resp = await client.post(
            f"/internal/v1/jobs/{job.job_id}/upload",
            json=req.model_dump(mode="json"),
            headers={"X-Upload-Capability": job.artifact_upload_capability},
        )
        if resp.status_code == 409:
            raise _StaleLeaseAbortError(resp.text[:240])
        if resp.status_code not in (200, 201):
            raise RuntimeError(
                f"Artifact upload failed for slot {slot_name!r} (HTTP {resp.status_code}): "
                f"{resp.text[:240]}"
            )
        parsed = WorkerArtifactUploadResponse.model_validate(resp.json())
        return parsed.artifact_ref

    async def fetch_source_archive(
        self, client: httpx.AsyncClient, job: SandboxJobV1
    ) -> bytes | None:
        """Fetch staged source bytes over mTLS (ADR-057 poll-loop wiring).

        The poll response carries inline base64 only up to its wire cap;
        larger archives are streamed from
        `GET /internal/v1/jobs/{id}/source-archive`. A definitive 404
        returns `None` (no staged archive for this job). Transient
        failures (network/5xx/other statuses) retry with bounded
        backoff and raise `SourceArchiveUnavailableError` when exhausted
        (M4): the cycle must fail/retry, never execute sourceless and
        sign false evidence.
        """
        attempts = 4
        last_error = "unavailable"
        for attempt in range(attempts):
            try:
                resp = await client.get(f"/internal/v1/jobs/{job.job_id}/source-archive")
            except httpx.HTTPError as exc:
                last_error = f"transport:{exc}"
                if attempt + 1 < attempts:
                    await asyncio.sleep(min(0.1 * (2**attempt), 1.0))
                    continue
                break
            if resp.status_code == 200:
                return resp.content
            if resp.status_code == 404:
                return None
            last_error = f"http_{resp.status_code}"
            if attempt + 1 < attempts:
                await asyncio.sleep(min(0.1 * (2**attempt), 1.0))
                continue
            break
        raise SourceArchiveUnavailableError(
            f"Source archive fetch for job {job.job_id} unavailable after "
            f"{attempts} attempts ({last_error}); refusing sourceless execution (M4)."
        )

    def _seed_bootstrap_staging(self, staging: Path) -> None:
        """Seed bootstrap staging host-side from `RED2PR_DEP_CACHE_SEED_DIR` (C1).

        Cold in-guest `bootstrap-deps` is offline (`--network=none`), so its
        wheelhouse/store must be staged from a verified host-side source.
        Unset seed dir = empty staging (local-project installs still work);
        symlinks/non-regular files or >500 MiB seeds fail closed.
        """
        seed_raw = os.environ.get("RED2PR_DEP_CACHE_SEED_DIR", "").strip()
        if not seed_raw:
            return
        seed = Path(seed_raw).expanduser()
        if seed.is_symlink() or not seed.is_dir():
            raise SandboxIsolationUnavailableError(
                f"RED2PR_DEP_CACHE_SEED_DIR must point to a directory: {seed}"
            )
        total = 0
        for root_str, dir_names, file_names in os.walk(seed, followlinks=False):
            for d_name in dir_names:
                if (Path(root_str) / d_name).is_symlink():
                    raise UnsafeSourceArchiveError(
                        "Dependency seed directory contains a symlink; refusing to stage."
                    )
            for f_name in file_names:
                fpath = Path(root_str) / f_name
                if fpath.is_symlink() or not fpath.is_file():
                    raise UnsafeSourceArchiveError(
                        "Dependency seed directory contains a non-regular file."
                    )
                size = fpath.stat().st_size
                total += size
                if total > 524_288_000:
                    raise UnsafeSourceArchiveError(
                        "Dependency seed exceeds the 500 MiB staging cap."
                    )
                dest = staging / fpath.relative_to(seed).as_posix()
                dest.parent.mkdir(parents=True, exist_ok=True)
                # codeql[py/overly-permissive-file]
                # Guest uid 65534 seed inside the owner-only 0o700
                # cache root (ADR-032 C9b dismissal).
                os.chmod(dest.parent, 0o777)
                dest.write_bytes(read_bounded_file(fpath, max_bytes=size))
                # codeql[py/overly-permissive-file]
                # Guest uid 65534 seed inside the owner-only 0o700
                # cache root (ADR-032 C9b dismissal).
                os.chmod(dest, 0o666)

    async def _bootstrap_dependency_cache(
        self, job: SandboxJobV1, dirs: JobSandboxDirectories, cancel_event: asyncio.Event
    ) -> None:
        """Run reviewed `bootstrap-deps` in-guest and seal the tenant cache.

        The guest executes offline (`--network=none`) against a writable
        staging bind at `/dep-cache`; afterwards the staging tree is sealed
        via `TenantDependencyCacheManager.populate_cache_entry` and later
        jobs mount it strictly read-only (SEC-036).
        """
        if "bootstrap-deps" not in REVIEWED_PROFILE_COMMANDS.get(job.profile_id, {}):
            raise SandboxIsolationUnavailableError(
                f"Profile {job.profile_id!r} has no bootstrap-deps command; "
                "cannot populate an empty dependency cache (ADR-057)."
            )
        staging_root = self._dep_cache.root_dir / ".bootstrap-staging"
        staging = staging_root / f"{job.workspace_id}-{job.job_id}"
        staging_root.mkdir(parents=True, exist_ok=True)
        if staging.exists() or staging.is_symlink():
            _remove_tree_no_follow(staging)
        staging.mkdir(parents=True, exist_ok=True)
        # C1: guest uid 65534 must write the staging bind (store/site-packages);
        # supervisor-owned 0755 staging made every cold bootstrap EACCES.
        # codeql[py/overly-permissive-file]
        # Guest uid 65534 writes staging inside the owner-only
        # 0o700 cache root (ADR-032 C9b dismissal).
        os.chmod(staging_root, 0o777)
        # codeql[py/overly-permissive-file]
        # Guest uid 65534 writes staging inside the owner-only
        # 0o700 cache root (ADR-032 C9b dismissal).
        os.chmod(staging, 0o777)
        self._seed_bootstrap_staging(staging)
        try:
            bootstrap_job = job.model_copy(update={"command_ids": ["bootstrap-deps"]})
            invocation = build_hardened_oci_invocation(
                bootstrap_job,
                dirs=dirs,
                seccomp_profile_path=self._seccomp_path,
                runtime_binary=getattr(self._driver, "runtime_binary_name", "podman"),
                isolation_mode=self._driver.isolation_mode,
                writable_dep_cache_dir=staging,
            )
            result = await self._driver.execute_job(
                bootstrap_job,
                invocation=invocation,
                dirs=dirs,
                cancel_event=cancel_event,
            )
            failed = (
                result.exit_code != 0
                or result.timed_out
                or result.cancelled
                or result.oom_killed
                or result.infrastructure_error
            )
            if failed:
                raise SandboxIsolationUnavailableError(
                    f"bootstrap-deps failed for profile {job.profile_id!r} "
                    f"(exit_code={result.exit_code}, timed_out={result.timed_out}, "
                    f"oom_killed={result.oom_killed}); refusing to run without a "
                    "verified dependency cache (ADR-057)."
                )
            files: dict[str, bytes] = {}
            total = 0
            _BOOTSTRAP_CAP = 524_288_000  # 500 MiB (SEC-026), checked pre-read (H1)
            for root_str, dir_names, file_names in os.walk(staging, followlinks=False):
                for d_name in dir_names:
                    if (Path(root_str) / d_name).is_symlink():
                        raise UnsafeSourceArchiveError(
                            "bootstrap-deps staging contains a symlink; refusing to seal."
                        )
                for f_name in file_names:
                    fpath = Path(root_str) / f_name
                    if fpath.is_symlink() or not fpath.is_file():
                        raise UnsafeSourceArchiveError(
                            "bootstrap-deps staging contains a non-regular file; refusing to seal."
                        )
                    remaining_cap = _BOOTSTRAP_CAP - total
                    _stat_size = fpath.stat().st_size
                    if _stat_size > remaining_cap:
                        raise UnsafeSourceArchiveError(
                            "bootstrap-deps staging exceeds the 500 MiB cache cap "
                            "(rejected by stat before reading, H1)."
                        )
                    payload = read_bounded_file(fpath, max_bytes=remaining_cap)
                    if len(payload) > remaining_cap:
                        raise UnsafeSourceArchiveError(
                            "bootstrap-deps staging exceeds the 500 MiB cache cap."
                        )
                    total += len(payload)
                    files[fpath.relative_to(staging).as_posix()] = payload
            if not files:
                raise SandboxIsolationUnavailableError(
                    "bootstrap-deps produced no dependency files; "
                    "refusing to seal an empty cache (ADR-057)."
                )
            assert job.dependency_lock_digest is not None
            self._dep_cache.populate_cache_entry(
                workspace_id=job.workspace_id,
                profile_id=job.profile_id,
                dependency_lock_digest=job.dependency_lock_digest,
                files=files,
            )
        finally:
            if staging.exists() or staging.is_symlink():
                _remove_tree_no_follow(staging)

    async def poll_and_execute_once(
        self,
        client: httpx.AsyncClient,
        *,
        source_fetcher: Callable[[SandboxJobV1], Awaitable[bytes | None]] | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> SupervisorCycleOutcome | None:
        """Poll one leased `SandboxJobV1`, execute in isolated guest, clean up, and sign result."""
        clock = now_fn or (lambda: datetime.now(tz=UTC))
        await self.preflight()

        poll_req = WorkerPollRequest(
            status_hint="ready",
            capabilities={
                "network_none": True,
                "seccomp": True,
                "external_ed25519_signer": True,
            },
            protocol_versions=[WORKER_PROTOCOL_V1],
        )
        poll_http = await client.post(
            f"/internal/v1/workers/{self.worker_id}/poll",
            json=poll_req.model_dump(mode="json"),
        )
        if poll_http.status_code == 403:
            if "quarantine" in poll_http.text.lower():
                self._quarantined = True
            raise SandboxIsolationUnavailableError(
                f"Control plane denied worker poll (HTTP 403): {poll_http.text[:240]}"
            )
        if poll_http.status_code != 200:
            raise RuntimeError(
                f"Worker poll failed (HTTP {poll_http.status_code}): {poll_http.text[:240]}"
            )

        poll_resp = WorkerPollResponse.model_validate(poll_http.json())
        if poll_resp.worker_status == "quarantined":
            self._quarantined = True
            return None
        if poll_resp.sandbox_job is None:
            return None

        job = poll_resp.sandbox_job
        dirs = self._cleaner.prepare_job_directories(job.job_id)

        cancel_event = asyncio.Event()
        stale_fence_detected = False
        cancel_requested = False
        stop_heartbeat = asyncio.Event()

        async def _heartbeat_loop() -> None:
            nonlocal stale_fence_detected, cancel_requested
            first_tick = True
            while not stop_heartbeat.is_set():
                if not first_tick:
                    try:
                        await asyncio.wait_for(
                            stop_heartbeat.wait(),
                            timeout=self._heartbeat_interval,
                        )
                        break
                    except TimeoutError:
                        pass
                first_tick = False

                hb_req = WorkerJobHeartbeatRequest(
                    lease_epoch=job.lease_epoch,
                    capability_nonce=job.capability_nonce,
                )
                hb_http = await client.post(
                    f"/internal/v1/jobs/{job.job_id}/heartbeat",
                    json=hb_req.model_dump(mode="json"),
                )
                if hb_http.status_code == 409:
                    stale_fence_detected = True
                    cancel_event.set()
                    return
                if hb_http.status_code == 200:
                    hb_body = WorkerJobHeartbeatResponse.model_validate(hb_http.json())
                    if hb_body.cancel_requested:
                        cancel_requested = True
                        cancel_event.set()
                        return

        try:
            archive_bytes: bytes | None = None
            if poll_resp.source_archive_b64:
                archive_bytes = base64.b64decode(poll_resp.source_archive_b64.encode("ascii"))
            elif source_fetcher is not None:
                archive_bytes = await source_fetcher(job)
            else:
                archive_bytes = await self.fetch_source_archive(client, job)

            if archive_bytes is not None:
                actual_archive_digest = hashlib.sha256(archive_bytes).hexdigest()
                if not hmac.compare_digest(actual_archive_digest, job.source_archive_digest):
                    raise UnsafeSourceArchiveError(
                        "Source archive SHA-256 digest does not match SandboxJobV1."
                    )
                safe_extract_source_archive(
                    archive_bytes,
                    worktree_dir=dirs.worktree_dir,
                )

            if job.patch_digest is not None:
                if archive_bytes is None:
                    raise PatchApplyError(
                        "Sandbox B job with patch_digest requires materialized base_sha archive."
                    )
                if not poll_resp.patch_diff_text:
                    raise PatchApplyError(
                        "Sandbox B job declared patch_digest without patch_diff_text."
                    )
                apply_unified_diff_to_worktree(
                    dirs.worktree_dir,
                    poll_resp.patch_diff_text,
                    expected_patch_digest=job.patch_digest,
                )

            readonly_cache_dir: Path | None = None
            bootstrap_failed = False
            if job.dependency_lock_digest is not None:
                readonly_cache_dir = self._dep_cache.resolve_verified_readonly_dir(
                    workspace_id=job.workspace_id,
                    profile_id=job.profile_id,
                    dependency_lock_digest=job.dependency_lock_digest,
                )
                if readonly_cache_dir is None:
                    # ADR-057/C1: run reviewed bootstrap-deps in-guest, seal
                    # the tenant cache, then mount it read-only. A bootstrap
                    # failure fails THIS JOB as infrastructure_error (signed
                    # result + teardown below) — never the daemon.
                    try:
                        await self._bootstrap_dependency_cache(job, dirs, cancel_event)
                    except (
                        SandboxIsolationUnavailableError,
                        UnsafeSourceArchiveError,
                        DependencyCacheIntegrityError,
                    ):
                        # Sealing/seed integrity failures (e.g. hostile
                        # bootstrap planting symlinks in staging) fail the
                        # job exactly like bootstrap execution failures.
                        bootstrap_failed = True
                    else:
                        readonly_cache_dir = self._dep_cache.resolve_verified_readonly_dir(
                            workspace_id=job.workspace_id,
                            profile_id=job.profile_id,
                            dependency_lock_digest=job.dependency_lock_digest,
                        )
                        if readonly_cache_dir is None:
                            bootstrap_failed = True

            invocation = build_hardened_oci_invocation(
                job,
                dirs=dirs,
                seccomp_profile_path=self._seccomp_path,
                runtime_binary=getattr(self._driver, "runtime_binary_name", "podman"),
                isolation_mode=self._driver.isolation_mode,
                readonly_dep_cache_dir=readonly_cache_dir,
            )

            started_at = clock().astimezone(UTC)
            if bootstrap_failed:
                exec_res = GuestExecutionResult(
                    exit_code=None,
                    timed_out=False,
                    cancelled=False,
                    oom_killed=False,
                    infrastructure_error=True,
                    stdout_bytes=b"",
                    stderr_bytes=(
                        b"bootstrap-deps failed; refusing to run without a "
                        b"verified dependency cache (C1)."
                    ),
                    stdout_truncated=False,
                    stderr_truncated=False,
                    resource_usage=SandboxResourceUsage(
                        wall_ms=0, max_memory_bytes=0, disk_written_bytes=0, output_bytes=0
                    ),
                    isolation_checks=validate_oci_invocation_security(invocation),
                    output_files={},
                )
            else:
                hb_task = asyncio.create_task(_heartbeat_loop())
                try:
                    exec_res = await self._driver.execute_job(
                        job,
                        invocation=invocation,
                        dirs=dirs,
                        cancel_event=cancel_event,
                    )
                finally:
                    stop_heartbeat.set()
                    await hb_task

            if stale_fence_detected:
                cleanup_res = await self._teardown_verified(
                    dirs,
                    kill_runtime=lambda: self._driver.force_kill_job(job.job_id),
                )
                if not cleanup_res.passed:
                    self._quarantined = True
                return SupervisorCycleOutcome(
                    job_id=job.job_id,
                    lease_epoch=job.lease_epoch,
                    disposition="aborted_stale_lease",
                    result=None,
                    receipt=None,
                    cleanup=cleanup_res,
                )

            if cancel_requested or exec_res.cancelled:
                cleanup_res = await self._teardown_verified(
                    dirs,
                    kill_runtime=lambda: self._driver.force_kill_job(job.job_id),
                )
                if not cleanup_res.passed:
                    self._quarantined = True
                ack_req = WorkerCancelAckRequest(
                    lease_epoch=job.lease_epoch,
                    capability_nonce=job.capability_nonce,
                    ended_at=clock().astimezone(UTC),
                    container_killed=True,
                    cleanup_verified=cleanup_res.passed,
                    isolation_checks=[cleanup_res.to_isolation_check()],
                )
                ack_http = await client.post(
                    f"/internal/v1/jobs/{job.job_id}/cancel-ack",
                    json=ack_req.model_dump(mode="json"),
                )
                if ack_http.status_code == 200:
                    ack_resp = WorkerCancelAckResponse.model_validate(ack_http.json())
                    if ack_resp.worker_quarantined:
                        self._quarantined = True
                return SupervisorCycleOutcome(
                    job_id=job.job_id,
                    lease_epoch=job.lease_epoch,
                    disposition="cancelled",
                    result=None,
                    receipt=None,
                    cleanup=cleanup_res,
                )

            artifact_refs: list[ResultArtifactRef] = []
            max_out_bytes = job.resource_limits.output_bytes
            emitted_so_far = 0

            try:
                slot_candidates: list[tuple[str, str, bytes]] = []
                if exec_res.stdout_bytes:
                    slot_candidates.append(("stdout", "text/plain", exec_res.stdout_bytes))
                if exec_res.stderr_bytes:
                    slot_candidates.append(("stderr", "text/plain", exec_res.stderr_bytes))
                for slot_name, file_bytes in exec_res.output_files.items():
                    if file_bytes:
                        mime = (
                            "application/json"
                            if slot_name.endswith("json")
                            else "text/xml"
                            if slot_name.endswith("xml")
                            else "application/octet-stream"
                        )
                        slot_candidates.append((slot_name, mime, file_bytes))

                for slot_name, mime, raw_bytes in slot_candidates:
                    remaining = max_out_bytes - emitted_so_far
                    if remaining <= 0:
                        break
                    capped = raw_bytes[:remaining]
                    if not capped:
                        continue
                    ref = await self._upload_slot_bytes(
                        client,
                        job=job,
                        slot_name=slot_name,
                        mime=mime,
                        payload=capped,
                    )
                    artifact_refs.append(ref)
                    emitted_so_far += len(capped)
            except _StaleLeaseAbortError:
                cleanup_res = await self._teardown_verified(
                    dirs,
                    kill_runtime=lambda: self._driver.force_kill_job(job.job_id),
                )
                if not cleanup_res.passed:
                    self._quarantined = True
                return SupervisorCycleOutcome(
                    job_id=job.job_id,
                    lease_epoch=job.lease_epoch,
                    disposition="aborted_stale_lease",
                    result=None,
                    receipt=None,
                    cleanup=cleanup_res,
                )

            # Destroy ephemeral scratch & container BEFORE signing ResultV1 so cleanup proof
            # is cryptographically sealed inside ResultV1.isolation_checks (SEC-029/SEC-030).
            cleanup_res = await self._teardown_verified(
                dirs,
                kill_runtime=lambda: self._driver.force_kill_job(job.job_id),
            )
            all_checks = [*exec_res.isolation_checks, cleanup_res.to_isolation_check()]

            termination: ResultTermination
            if exec_res.infrastructure_error:
                termination = "infrastructure_error"
            elif exec_res.timed_out:
                termination = "timeout"
            elif exec_res.oom_killed:
                termination = "oom"
            else:
                termination = "exited"

            ended_at = max(started_at, clock().astimezone(UTC))
            cmd_digest = sha256_canonical_json(list(invocation.resolved_commands))
            env_digest = sha256_canonical_json(dict(invocation.guest_env))

            unsigned_result = ResultV1(
                job_id=job.job_id,
                lease_epoch=job.lease_epoch,
                capability_nonce=job.capability_nonce,
                worker_id=self.worker_id,
                started_at=started_at,
                ended_at=ended_at,
                exit_code=exec_res.exit_code,
                termination=termination,
                command_digest=cmd_digest,
                image_digest=job.image_digest,
                environment_digest=env_digest,
                source_digest=job.source_archive_digest,
                patch_digest=job.patch_digest,
                resource_usage=exec_res.resource_usage,
                artifact_refs=artifact_refs,
                isolation_checks=all_checks,
                signer_key_id=self._signer.key_id,
                signature="ed25519:unsigned-placeholder",
            )
            signed_result = self._signer.sign_result(
                unsigned_result,
                guest_workspace_root=self._cleaner.base_dir,
            )

            res_http = await client.post(
                f"/internal/v1/jobs/{job.job_id}/result",
                json=signed_result.model_dump(mode="json"),
            )
            if res_http.status_code == 409 and "stale_job_lease" in res_http.text:
                if not cleanup_res.passed:
                    self._quarantined = True
                return SupervisorCycleOutcome(
                    job_id=job.job_id,
                    lease_epoch=job.lease_epoch,
                    disposition="aborted_stale_lease",
                    result=signed_result,
                    receipt=None,
                    cleanup=cleanup_res,
                )
            if res_http.status_code != 200:
                if not cleanup_res.passed:
                    self._quarantined = True
                raise RuntimeError(
                    f"Result submission rejected (HTTP {res_http.status_code}): "
                    f"{res_http.text[:240]}"
                )

            receipt = WorkerJobResultReceipt.model_validate(res_http.json())
            if not cleanup_res.passed or receipt.worker_quarantined:
                self._quarantined = True
                return SupervisorCycleOutcome(
                    job_id=job.job_id,
                    lease_epoch=job.lease_epoch,
                    disposition="quarantined",
                    result=signed_result,
                    receipt=receipt,
                    cleanup=cleanup_res,
                )

            return SupervisorCycleOutcome(
                job_id=job.job_id,
                lease_epoch=job.lease_epoch,
                disposition="completed",
                result=signed_result,
                receipt=receipt,
                cleanup=cleanup_res,
            )
        finally:
            if dirs.root_dir.exists() or dirs.root_dir.is_symlink():
                residual_check = await self._teardown_verified(
                    dirs,
                    kill_runtime=lambda: self._driver.force_kill_job(job.job_id),
                )
                if not residual_check.passed:
                    self._quarantined = True


class SourceArchiveUnavailableError(RuntimeError):
    """Raised when mTLS source-archive fetch exhausts transient retries (M4)."""


class _StaleLeaseAbortError(RuntimeError):
    """Internal marker raised when upload hits a 409 stale lease fence."""
