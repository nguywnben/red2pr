"""PAND-33 (S3B) repair-loop evidence on real PostgreSQL 16.

Covers the nine state-machine deadlocks and supporting fixes: triaging
resume, 429 auto-clear, cancel propagation, publish-reconcile sweep,
empty required checks -> remote_unknown, ArtifactStore source staging,
queue trust-domain/no-burn requeue, timeline audit filter + steps route,
and budget settlement conservation.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import sys
import tarfile
from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from py_contracts.crypto import (
    KeyRing,
    MasterKeyRing,
    export_ed25519_public_key_record,
    sha256_canonical_json,
)
from py_contracts.models import BudgetPolicyDefaults, ModelPricingRate
from py_contracts.primitives import Money, new_uuid7
from red2pr_control.db.base import (
    ApprovalRequestModel,
    ArtifactModel,
    BudgetAccountModel,
    ConsentModel,
    InstanceModel,
    PublicationRecordModel,
    RepairSessionModel,
    RepositoryModel,
    RepositoryPolicyModel,
    RequiredCheckSetModel,
    TaskJobModel,
    WorkspaceModelConfigModel,
)
from red2pr_control.db.budget_accounts import ensure_repair_session_budget_account_in_tx
from red2pr_control.db.rls import instance_rls_session, workspace_rls_session
from red2pr_control.inference.budgets import AtomicBudgetLedger
from red2pr_control.orchestrator import DurableTaskQueueService, WorkerBrokerService
from red2pr_control.orchestrator.operations_router import build_internal_worker_router
from red2pr_control.publisher.remote_observer import RemoteCiObserver
from red2pr_control.repositories import RepositoryCatalogService
from red2pr_control.runtime_pipeline import RuntimePipelineCoordinator
from red2pr_control.triage_evidence import CiRunCollectorService
from red2pr_control.verification.service import VerificationService
from red2pr_control.verification.verifier import DeterministicVerifier

_U17_PATH = Path(__file__).with_name("test_agents_and_state_machine.py")
_U17_SPEC = importlib.util.spec_from_file_location("red2pr_pand33_u17_support", _U17_PATH)
assert _U17_SPEC is not None and _U17_SPEC.loader is not None
_U17 = importlib.util.module_from_spec(_U17_SPEC)
sys.modules[_U17_SPEC.name] = _U17
_U17_SPEC.loader.exec_module(_U17)

ManualClock = _U17.ManualClock
_bootstrap_workspace_and_repo = _U17._bootstrap_workspace_and_repo
_build_u17_harness = _U17._build_u17_harness
_seed_ci_run_job_and_log_artifact = _U17._seed_ci_run_job_and_log_artifact
_csrf_headers = _U17._csrf_headers


@pytest.fixture(scope="module")
def pg_urls() -> Iterator[Any]:
    yield from _U17.pg_urls.__wrapped__()


@pytest.fixture
async def migrated_db(pg_urls: Any) -> AsyncIterator[Any]:
    async for result in _U17.migrated_db.__wrapped__(pg_urls):
        yield result


def _budget_policy() -> BudgetPolicyDefaults:
    return BudgetPolicyDefaults(
        max_calls_per_session=30,
        max_tokens_per_session=800_000,
        max_patch_attempts=2,
        max_wall_seconds=1800,
        max_cost_per_session=Money(amount=Decimal("3.500000"), currency="USD"),
        daily_workspace_cap=Money(amount=Decimal("25.000000"), currency="USD"),
    )


def _tar_bytes() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, text in {
            "pyproject.toml": "[project]\nname = 'calc'\n",
            "src/calc.py": "def add(a, b):\n    return a - b\n",
        }.items():
            data = text.encode()
            info = tarfile.TarInfo(name=rel)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


async def _seed_policy_and_budget(
    harness: Any, clock: Any, ws_id: str, repo_id: str, owner_id: str
) -> None:
    async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
        repo = await db.get(RepositoryModel, repo_id)
        assert repo is not None
        repo.mode = "approval"
        repo.policy_revision = 1
        db.add(
            RepositoryPolicyModel(
                id=new_uuid7(now=clock()),
                workspace_id=ws_id,
                repository_id=repo_id,
                revision=1,
                mode="approval",
                paused=False,
                branch_allowlist_json=["refs/heads/main"],
                branch_denylist_json=[],
                file_allowlist_json=[],
                file_denylist_json=[],
                sensitive_rules_json=[],
                required_check_names_json=[],
                allow_test_edits=False,
                allow_config_edits=False,
                max_attempts=2,
                max_diff_lines=500,
                require_baseline=True,
                runtime_profile_id="python-pytest-linux",
                created_by_user_id=owner_id,
                created_at=clock(),
                updated_at=clock(),
            )
        )
        db.add(
            WorkspaceModelConfigModel(
                id=new_uuid7(now=clock()),
                workspace_id=ws_id,
                endpoint_base_url="https://api.meta.ai/v1",
                pricing_json={},
                budget_policy_json={
                    "max_calls_per_session": 30,
                    "max_tokens_per_session": 800000,
                    "max_patch_attempts": 2,
                    "max_wall_seconds": 1800,
                    "max_cost_per_session": {"amount": "3.500000", "currency": "USD"},
                    "daily_workspace_cap": {"amount": "25.000000", "currency": "USD"},
                    "alert_threshold_percent": 80,
                },
                escalation_policy_json={},
                updated_by_user_id=owner_id,
                version=1,
                created_at=clock(),
                updated_at=clock(),
            )
        )


async def _seed_repair(
    harness: Any,
    clock: Any,
    ws_id: str,
    repo_id: str,
    run_id: str,
    *,
    target_state: str = "received",
) -> str:
    async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
        budget = await ensure_repair_session_budget_account_in_tx(
            db,
            workspace_id=ws_id,
            scope_key=f"session:{new_uuid7(now=clock())}",
            policy=_budget_policy(),
            repository_id=repo_id,
            now=clock(),
        )
        row, _created = await harness.state_machine.create_or_get_session_in_tx(
            db,
            workspace_id=ws_id,
            repository_id=repo_id,
            ci_run_id=run_id,
            semantic_trigger_key=f"pand33:{new_uuid7(now=clock())}",
            base_sha="e" * 40,
            target_ref="refs/heads/main",
            policy_revision=1,
            budget_account_id=budget.id,
            correlation_id="corr-pand33-seed",
            actor="system:test_seed",
        )
        repair_id = str(row.id)
        budget.repair_id = repair_id
        walk: dict[str, tuple[str, str | None]] = {
            "authorized": ("received", None),
            "collecting": ("authorized", None),
            "triaging": ("collecting", None),
            "reproducing": ("triaging", None),
        }
        chain: list[str] = []
        cursor = target_state
        while cursor in walk:
            chain.append(cursor)
            cursor = walk[cursor][0]
        for step in reversed(chain):
            await harness.state_machine.transition_in_tx(
                db,
                workspace_id=ws_id,
                repair_id=repair_id,
                target_state=step,
                reason_code="pand33_seed_walk",
                actor="system:test_seed",
                correlation_id="corr-pand33-seed",
                emit_phase_event=False,
            )
    return repair_id


def _make_coordinator(harness: Any, clock: Any, **overrides: Any) -> RuntimePipelineCoordinator:
    queue_svc = DurableTaskQueueService(
        session_factory=harness.app_factory,
        signing_key=harness.iam.csrf_signing_key,
        redactor=harness.redactor,
    )
    evidence_priv = Ed25519PrivateKey.generate()
    evidence_key_id = "pand33-manifest-key"
    trust_domain = "control-plane-verifier"
    manifest_keyring = KeyRing(
        [
            export_ed25519_public_key_record(
                private_key=evidence_priv,
                key_id=evidence_key_id,
                not_before=clock() - timedelta(days=1),
                trust_domain=trust_domain,
            )
        ]
    )
    verifier = DeterministicVerifier(keyring=manifest_keyring)
    kwargs: dict[str, Any] = {
        "session_factory": harness.app_factory,
        "queue_service": queue_svc,
        "collector_service": CiRunCollectorService(
            session_factory=harness.app_factory,
            artifact_store=harness.artifact_store,
            redactor=harness.redactor,
            clock=clock,
        ),
        "state_machine": harness.state_machine,
        "diagnosis_agent": harness.diagnosis_agent,
        "patch_agent": harness.patch_agent,
        "reproducer": harness.reproducer,
        "catalog_service": RepositoryCatalogService(
            session_factory=harness.app_factory,
            signing_key=harness.iam.csrf_signing_key,
            redactor=harness.redactor,
            clock=clock,
        ),
        "artifact_store": harness.artifact_store,
        "profile_registry": harness.profile_registry,
        "verifier": verifier,
        "verification_service": VerificationService(
            session_factory=harness.app_factory,
            verifier=verifier,
            state_machine=harness.state_machine,
            manifest_keyring=manifest_keyring,
            evidence_trust_domain=trust_domain,
        ),
        "manifest_signer": evidence_priv,
        "manifest_key_id": evidence_key_id,
        "manifest_keyring": manifest_keyring,
        "evidence_trust_domain": trust_domain,
        "clock": clock,
    }
    kwargs.update(overrides)
    return RuntimePipelineCoordinator(**kwargs)


@pytest.mark.asyncio
async def test_triaging_session_resumes_instead_of_deadlocking(
    migrated_db: Any, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _build_u17_harness(
        migrated_db.app_url, clock=clock, store_dir=tmp_path / "artifacts-pand33-triaging"
    )
    client, _csrf, owner_id, ws_id, repo_id = await _bootstrap_workspace_and_repo(
        harness, clock=clock, ws_slug="pand33-triaging"
    )
    await client.aclose()
    try:
        await _seed_policy_and_budget(harness, clock, ws_id, repo_id, owner_id)
        run_id, _job_id, _art_id, _fp = await _seed_ci_run_job_and_log_artifact(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            head_sha="e" * 40,
            job_name="pytest (ubuntu-latest)",
            ci_failure_log="FAILED tests/test_calc.py::test_add - AssertionError",
            now=clock(),
        )
        repair_id = await _seed_repair(
            harness, clock, ws_id, repo_id, run_id, target_state="triaging"
        )

        async def _fetch_archive(_ws: str, _repo: str, _sha: str) -> bytes:
            return _tar_bytes()

        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            profile_rows = await harness.agent_profiles.ensure_default_profiles_in_tx(
                db, workspace_id=ws_id, now=clock()
            )
            for profile_row in profile_rows:
                if profile_row.role_key == "triage_diagnosis":
                    profile_row.enabled = False
            await db.flush()

        coordinator = _make_coordinator(harness, clock, archive_fetcher=_fetch_archive)
        progressed = await coordinator._step_session(
            workspace_id=ws_id,
            repair_id=repair_id,
            expected_state="triaging",
            correlation_id="corr-pand33-triaging",
            ref_now=clock(),
        )
        assert progressed is True
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            row = await db.get(RepairSessionModel, repair_id)
            assert row is not None
            assert row.state != "triaging"
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_model_unavailable_suspension_auto_clears_after_retry_time(
    migrated_db: Any, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _build_u17_harness(
        migrated_db.app_url, clock=clock, store_dir=tmp_path / "artifacts-pand33-429"
    )
    client, _csrf, owner_id, ws_id, repo_id = await _bootstrap_workspace_and_repo(
        harness, clock=clock, ws_slug="pand33-429"
    )
    await client.aclose()
    try:
        await _seed_policy_and_budget(harness, clock, ws_id, repo_id, owner_id)
        run_id, _job_id, _art_id, _fp = await _seed_ci_run_job_and_log_artifact(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            head_sha="e" * 40,
            job_name="pytest (ubuntu-latest)",
            ci_failure_log="FAILED tests/test_calc.py::test_add - AssertionError",
            now=clock(),
        )
        repair_id = await _seed_repair(harness, clock, ws_id, repo_id, run_id)

        coordinator = _make_coordinator(harness, clock)
        past = clock() - timedelta(seconds=5)
        await harness.state_machine.suspend_session(
            workspace_id=ws_id,
            repair_id=repair_id,
            reason="model_unavailable",
            requested_by="system:test",
            correlation_id="corr-pand33-429",
            retry_after_until=past,
        )
        await coordinator._resume_due_model_unavailable_sessions(ref_now=clock())
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            row = await db.get(RepairSessionModel, repair_id)
            assert row is not None
            assert row.suspension_json is None

        future = clock() + timedelta(hours=1)
        await harness.state_machine.suspend_session(
            workspace_id=ws_id,
            repair_id=repair_id,
            reason="model_unavailable",
            requested_by="system:test",
            correlation_id="corr-pand33-429b",
            retry_after_until=future,
        )
        await coordinator._resume_due_model_unavailable_sessions(ref_now=clock())
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            row = await db.get(RepairSessionModel, repair_id)
            assert row is not None
            assert row.suspension_json is not None
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_instance_maintenance_pauses_effective_policy(
    migrated_db: Any, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _build_u17_harness(
        migrated_db.app_url, clock=clock, store_dir=tmp_path / "artifacts-pand33-paused"
    )
    client, _csrf, owner_id, ws_id, repo_id = await _bootstrap_workspace_and_repo(
        harness, clock=clock, ws_slug="pand33-paused"
    )
    await client.aclose()
    try:
        await _seed_policy_and_budget(harness, clock, ws_id, repo_id, owner_id)
        catalog = RepositoryCatalogService(
            session_factory=harness.app_factory,
            signing_key=harness.iam.csrf_signing_key,
            redactor=harness.redactor,
            clock=clock,
        )
        _repo_policy, effective, _ctx, _rev = await catalog.resolve_repository_policy_bundle(
            workspace_id=ws_id, repository_id=repo_id, now=clock()
        )
        assert effective.effective_paused is False

        async with instance_rls_session(harness.app_factory, mode="instance_admin") as inst_db:
            inst = await inst_db.scalar(select(InstanceModel).limit(1))
            assert inst is not None
            inst.maintenance_enabled = True
            inst.maintenance_reason = "pand33 test maintenance"
            inst.maintenance_started_at = clock()
            await inst_db.flush()

        _repo_policy2, effective2, _ctx2, _rev2 = await catalog.resolve_repository_policy_bundle(
            workspace_id=ws_id, repository_id=repo_id, now=clock()
        )
        assert effective2.effective_paused is True
    finally:
        await harness.app_engine.dispose()


async def _create_repair_via_api(
    harness: Any, clock: Any, ws_slug: str
) -> tuple[Any, str, str, str, str, str]:
    """Bootstrap workspace, seed approval policy/budget, create one repair via API."""

    client, csrf, owner_id, ws_id, repo_id = await _bootstrap_workspace_and_repo(
        harness, clock=clock, ws_slug=ws_slug
    )
    await _seed_policy_and_budget(harness, clock, ws_id, repo_id, owner_id)
    models_get = await client.get(f"/api/v1/workspaces/{ws_slug}/models")
    assert models_get.status_code == 200, models_get.text
    cfg_ver = int(models_get.json()["version"])
    patch_cfg = await client.patch(
        f"/api/v1/workspaces/{ws_slug}/models/config",
        headers=_csrf_headers(
            csrf,
            extra={"Idempotency-Key": new_uuid7(now=clock()), "If-Match": f'"v{cfg_ver}"'},
        ),
        json={
            "expected_version": cfg_ver,
            "budget_policy": {
                "max_calls_per_session": 30,
                "max_tokens_per_session": 800000,
                "max_patch_attempts": 2,
                "max_wall_seconds": 1800,
                "max_cost_per_session": {"amount": "3.500000", "currency": "USD"},
                "daily_workspace_cap": {"amount": "25.000000", "currency": "USD"},
                "alert_threshold_percent": 80,
            },
        },
    )
    assert patch_cfg.status_code == 200, patch_cfg.text
    run_id, _j, _a, _f = await _seed_ci_run_job_and_log_artifact(
        harness,
        workspace_id=ws_id,
        repository_id=repo_id,
        head_sha="e" * 40,
        job_name="pytest-1",
        ci_failure_log="FAILED tests/test_one.py::test_a - AssertionError",
        now=clock(),
    )
    created = await client.post(
        f"/api/v1/workspaces/{ws_slug}/repairs",
        headers=_csrf_headers(csrf, extra={"Idempotency-Key": new_uuid7(now=clock())}),
        json={"run_id": run_id, "mode": "approval", "reason": "pand33 api seed"},
    )
    assert created.status_code == 202, created.text
    repair_id = str(created.json()["resource_id"])
    return client, csrf, ws_id, repo_id, repair_id, ws_slug


@pytest.mark.asyncio
async def test_cancel_propagates_to_queued_sandbox_job_and_timeline(
    migrated_db: Any, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _build_u17_harness(
        migrated_db.app_url, clock=clock, store_dir=tmp_path / "artifacts-pand33-cancel"
    )
    client, csrf, ws_id, repo_id, repair_id, ws_slug = await _create_repair_via_api(
        harness, clock, "pand33-cancel"
    )
    try:
        queue_svc = DurableTaskQueueService(
            session_factory=harness.app_factory,
            signing_key=harness.iam.csrf_signing_key,
            redactor=harness.redactor,
        )
        job = await queue_svc.enqueue_job(
            workspace_id=ws_id,
            repository_id=repo_id,
            repair_id=repair_id,
            kind="sandbox.execute",
            resource_id=repair_id,
            correlation_id="corr-pand33-cancel-job",
            payload={"profile_id": "python-pytest-linux"},
            now=clock(),
        )
        detail = (await client.get(f"/api/v1/workspaces/{ws_slug}/repairs/{repair_id}")).json()
        cancelled = await client.post(
            f"/api/v1/workspaces/{ws_slug}/repairs/{repair_id}/actions",
            headers=_csrf_headers(csrf, extra={"Idempotency-Key": new_uuid7(now=clock())}),
            json={
                "action": "cancel",
                "reason": "pand33 cancel propagation",
                "expected_version": detail["version"],
            },
        )
        assert cancelled.status_code == 200, cancelled.text

        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            job_row = await db.get(TaskJobModel, job.id)
            assert job_row is not None
            assert job_row.state == "cancelled"
            assert job_row.repair_id == repair_id

        timeline = await client.get(f"/api/v1/workspaces/{ws_slug}/repairs/{repair_id}/timeline")
        assert timeline.status_code == 200, timeline.text
        types = {item["type"] for item in timeline.json()["items"]}
        assert "repair.state.transition" in types

        steps = await client.get(f"/api/v1/workspaces/{ws_slug}/repairs/{repair_id}/steps")
        assert steps.status_code == 200, steps.text
    finally:
        await client.aclose()
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_queue_trust_domain_and_no_attempt_burn_requeue(
    migrated_db: Any, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _build_u17_harness(
        migrated_db.app_url, clock=clock, store_dir=tmp_path / "artifacts-pand33-queue"
    )
    client, _csrf, _owner, ws_id, repo_id = await _bootstrap_workspace_and_repo(
        harness, clock=clock, ws_slug="pand33-queue"
    )
    await client.aclose()
    try:
        queue_svc = DurableTaskQueueService(
            session_factory=harness.app_factory,
            signing_key=harness.iam.csrf_signing_key,
            redactor=harness.redactor,
        )
        job = await queue_svc.enqueue_job(
            workspace_id=ws_id,
            repository_id=repo_id,
            kind="sandbox.execute",
            resource_id=new_uuid7(now=clock()),
            correlation_id="corr-pand33-queue",
            payload={
                "profile_id": "python-pytest-linux",
                "requires_vm_isolation": True,
                "required_trust_domain": None,
            },
            now=clock(),
        )
        worker_id = new_uuid7(now=clock())
        leased = await queue_svc.acquire_next_lease(
            worker_id=worker_id,
            now=clock(),
            allowed_kinds={"sandbox.execute"},
            worker_trust_domain="worker-zone-a",
            worker_multi_tenant_hardened=True,
        )
        assert leased is not None and leased.job.id == job.id

        failed = await queue_svc.fail_lease(
            job_id=job.id,
            worker_id=worker_id,
            lease_epoch=leased.job.lease_epoch,
            error_code="worker_profile_or_isolation_incompatible",
            error_detail="test mismatch",
            now=clock(),
            recoverable=True,
            burn_attempt=False,
        )
        assert failed.state == "queued"
        assert failed.attempt == 1

        leased2 = await queue_svc.acquire_next_lease(
            worker_id=worker_id,
            now=clock(),
            allowed_kinds={"sandbox.execute"},
            worker_trust_domain="worker-zone-a",
            worker_multi_tenant_hardened=True,
        )
        assert leased2 is not None
        failed2 = await queue_svc.fail_lease(
            job_id=job.id,
            worker_id=worker_id,
            lease_epoch=leased2.job.lease_epoch,
            error_code="worker_execution_failed",
            error_detail="boom",
            now=clock(),
            recoverable=True,
        )
        assert failed2.attempt == 2
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_source_archive_artifactstore_staging_and_route(
    migrated_db: Any, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _build_u17_harness(
        migrated_db.app_url, clock=clock, store_dir=tmp_path / "artifacts-pand33-staging"
    )
    client, _csrf, _owner, ws_id, repo_id = await _bootstrap_workspace_and_repo(
        harness, clock=clock, ws_slug="pand33-staging"
    )
    await client.aclose()
    try:
        queue_svc = DurableTaskQueueService(
            session_factory=harness.app_factory,
            signing_key=harness.iam.csrf_signing_key,
            redactor=harness.redactor,
        )
        broker = WorkerBrokerService(
            session_factory=harness.app_factory,
            signing_key=harness.iam.csrf_signing_key,
            queue_service=queue_svc,
            artifact_store=harness.artifact_store,
            master_key_ring=MasterKeyRing(active_version=1, keys={1: b"\x77" * 32}),
            redactor=harness.redactor,
            clock=clock,
        )
        payload = _tar_bytes()
        digest = await broker.stage_source_archive(
            workspace_id=ws_id,
            repository_id=repo_id,
            source_archive_bytes=payload,
            now=clock(),
        )
        assert digest == hashlib.sha256(payload).hexdigest()
        loaded = await broker._load_staged_source_archive(
            workspace_id=ws_id,
            repository_id=repo_id,
            source_archive_digest=digest,
            now=clock(),
        )
        assert loaded == payload

        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            row = await db.scalar(
                select(ArtifactModel).where(
                    ArtifactModel.workspace_id == ws_id,
                    ArtifactModel.kind == "source_archive",
                    ArtifactModel.digest == digest,
                )
            )
            assert row is not None

        internal_paths = {
            str(getattr(route, "path", "")) for route in build_internal_worker_router().routes
        }
        assert "/internal/v1/jobs/{job_id}/source-archive" in internal_paths

        task_job = await queue_svc.enqueue_job(
            workspace_id=ws_id,
            repository_id=repo_id,
            repair_id=new_uuid7(now=clock()),
            kind="sandbox.execute",
            resource_id=new_uuid7(now=clock()),
            correlation_id="corr-pand33-staging-job",
            payload={"source_archive_digest": digest},
            now=clock(),
        )
        assert task_job.repair_id is not None
    finally:
        await harness.app_engine.dispose()


async def _walk_repair(harness: Any, clock: Any, ws_id: str, repair_id: str, target: str) -> None:
    """Walk a seeded repair through canonical transitions to ``target``."""
    chains: dict[str, list[tuple[str, str | None]]] = {
        "remote_validating": [
            ("authorized", None),
            ("collecting", None),
            ("triaging", None),
            ("reproducing", None),
            ("repro_confirmed", "baseline_confirmed"),
            ("patching", "baseline_confirmed"),
            ("verifying", "baseline_confirmed"),
            ("policy_gate", "locally_verified"),
            ("publishing", "locally_verified"),
            ("remote_validating", "locally_verified"),
        ],
        "publish_reconcile": [
            ("authorized", None),
            ("collecting", None),
            ("triaging", None),
            ("reproducing", None),
            ("repro_confirmed", "baseline_confirmed"),
            ("patching", "baseline_confirmed"),
            ("verifying", "baseline_confirmed"),
            ("policy_gate", "locally_verified"),
            ("publishing", "locally_verified"),
            ("publish_reconcile", "locally_verified"),
        ],
    }
    async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
        for step_state, proof in chains[target]:
            await harness.state_machine.transition_in_tx(
                db,
                workspace_id=ws_id,
                repair_id=repair_id,
                target_state=step_state,
                target_proof_grade=proof,
                reason_code="pand33_seed_walk",
                actor="system:test_seed",
                correlation_id="corr-pand33-walk",
                emit_phase_event=False,
            )


def _seed_publication(
    db: Any, clock: Any, ws_id: str, repo_id: str, repair_id: str, status: str
) -> PublicationRecordModel:
    approval_id = new_uuid7(now=clock())
    db.add(
        ApprovalRequestModel(
            id=approval_id,
            workspace_id=ws_id,
            repository_id=repo_id,
            repair_id=repair_id,
            intent_type="publish_draft_pr",
            patch_digest="a" * 64,
            base_sha="e" * 40,
            target_ref="refs/heads/main",
            policy_revision=1,
            requested_by=None,
            risk_level="review",
            scope_description="pand33 seed approval",
            sensitive_change=False,
            expires_at=clock() + timedelta(days=1),
            status="approved",
            decision="approve",
            decision_actor=None,
            decided_at=clock(),
            correlation_id="corr-pand33-approval",
            created_at=clock(),
            version=1,
        )
    )
    pub = PublicationRecordModel(
        id=new_uuid7(now=clock()),
        workspace_id=ws_id,
        repository_id=repo_id,
        repair_id=repair_id,
        approval_request_id=approval_id,
        provider="github",
        operation="publish_draft",
        intent_id=new_uuid7(now=clock()),
        correlation_id="corr-pand33-pub",
        marker="pand33-marker",
        branch="red2pr/fix-test",
        base_sha="e" * 40,
        expected_commit_sha="f" * 40,
        required_check_set_digest=None,
        target_ref="refs/heads/main",
        policy_revision=1,
        status=status,
        created_at=clock(),
        updated_at=clock(),
    )
    db.add(pub)
    return pub


@pytest.mark.asyncio
async def test_empty_required_checks_resolve_remote_unknown(
    migrated_db: Any, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _build_u17_harness(
        migrated_db.app_url, clock=clock, store_dir=tmp_path / "artifacts-pand33-remote"
    )
    client, _csrf, owner_id, ws_id, repo_id = await _bootstrap_workspace_and_repo(
        harness, clock=clock, ws_slug="pand33-remote"
    )
    await client.aclose()
    try:
        await _seed_policy_and_budget(harness, clock, ws_id, repo_id, owner_id)
        run_id, _j, _a, _f = await _seed_ci_run_job_and_log_artifact(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            head_sha="e" * 40,
            job_name="pytest (ubuntu-latest)",
            ci_failure_log="FAILED tests/test_calc.py::test_add - AssertionError",
            now=clock(),
        )
        repair_id = await _seed_repair(harness, clock, ws_id, repo_id, run_id)
        await _walk_repair(harness, clock, ws_id, repair_id, "remote_validating")

        empty_digest = sha256_canonical_json([])
        pub_id = new_uuid7(now=clock())
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            pub = _seed_publication(db, clock, ws_id, repo_id, repair_id, "published")
            pub.id = pub_id
            pub.required_check_set_digest = empty_digest
            db.add(
                RequiredCheckSetModel(
                    id=new_uuid7(now=clock()),
                    workspace_id=ws_id,
                    repository_id=repo_id,
                    policy_revision=1,
                    names_json=[],
                    digest=empty_digest,
                    created_at=clock(),
                )
            )
            await db.flush()

        class _Adapter:
            async def get_remote_checks(self, *_a: Any, **_k: Any) -> list[Any]:
                return []

        class _Integrations:
            async def resolve_publisher_target(
                self, *, workspace_id: str, repository_id: str
            ) -> tuple[Any, Any, str]:
                from red2pr_control.integrations.base import ProviderConnectionContext

                return (
                    _Adapter(),
                    ProviderConnectionContext(
                        workspace_id=workspace_id,
                        connection_id="conn-pand33",
                        provider="github",
                        base_url="https://api.github.com",
                        app_id=None,
                        client_id=None,
                        installation_id="inst-pand33",
                        credential_secret_ref="sec-pand33",
                        webhook_secret_ref=None,
                    ),
                    "acme/calc",
                )

        observer = RemoteCiObserver(
            session_factory=harness.app_factory,
            integrations=cast(Any, _Integrations()),
            state_machine=harness.state_machine,
        )
        _pub, remote = await observer.reconcile(
            workspace_id=ws_id,
            publication_id=pub_id,
            correlation_id="corr-pand33-remote",
            now=clock(),
        )
        assert remote.outcome == "unknown"
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            row = await db.get(RepairSessionModel, repair_id)
            assert row is not None
            assert row.state == "remote_unknown"
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_publish_reconcile_sweep_redrives_stuck_publication(
    migrated_db: Any, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _build_u17_harness(
        migrated_db.app_url, clock=clock, store_dir=tmp_path / "artifacts-pand33-pubrecon"
    )
    client, _csrf, owner_id, ws_id, repo_id = await _bootstrap_workspace_and_repo(
        harness, clock=clock, ws_slug="pand33-pubrecon"
    )
    await client.aclose()
    try:
        await _seed_policy_and_budget(harness, clock, ws_id, repo_id, owner_id)
        run_id, _j, _a, _f = await _seed_ci_run_job_and_log_artifact(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            head_sha="e" * 40,
            job_name="pytest (ubuntu-latest)",
            ci_failure_log="FAILED tests/test_calc.py::test_add - AssertionError",
            now=clock(),
        )
        repair_id = await _seed_repair(harness, clock, ws_id, repo_id, run_id)
        await _walk_repair(harness, clock, ws_id, repair_id, "publish_reconcile")
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            pub = _seed_publication(db, clock, ws_id, repo_id, repair_id, "reconciling")
            await db.flush()
            pub_id = pub.id

        calls: list[tuple[str, str]] = []

        class _StubSaga:
            async def reconcile(self, *, workspace_id: str, publication_id: str) -> None:
                calls.append((workspace_id, publication_id))

        coordinator = _make_coordinator(harness, clock, publisher_saga=cast(Any, _StubSaga()))
        await coordinator.run_periodic_sweeps(now=clock())
        assert (ws_id, pub_id) in calls
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_budget_settle_conserves_with_concurrent_reservation(
    migrated_db: Any, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _build_u17_harness(
        migrated_db.app_url, clock=clock, store_dir=tmp_path / "artifacts-pand33-settle"
    )
    client, _csrf, owner_id, ws_id, repo_id = await _bootstrap_workspace_and_repo(
        harness, clock=clock, ws_slug="pand33-settle"
    )
    await client.aclose()
    try:
        _ = repo_id
        consent_id = new_uuid7(now=clock())
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            db.add(
                ConsentModel(
                    id=consent_id,
                    workspace_id=ws_id,
                    repository_id=None,
                    scope="workspace",
                    purpose="inference",
                    destination="https://api.meta.ai/v1",
                    data_classes_json=["public"],
                    policy_version=1,
                    granted_by_user_id=owner_id,
                    granted_at=clock(),
                    revoked_at=None,
                    revoked_by_user_id=None,
                    created_at=clock(),
                    updated_at=clock(),
                    version=1,
                )
            )
            await db.flush()

        ledger: AtomicBudgetLedger = harness.budget_ledger
        acct = await ledger.ensure_repair_session_account(
            workspace_id=ws_id,
            repair_id=new_uuid7(now=clock()),
            policy=_budget_policy(),
            now=clock(),
        )
        pricing = ModelPricingRate(
            pricing_revision="meta-2026-10",
            input_per_1m_tokens=Money(amount=Decimal("0.500000"), currency="USD"),
            output_per_1m_tokens=Money(amount=Decimal("2.000000"), currency="USD"),
            configured=True,
        )
        res1 = await ledger.reserve_for_call(
            workspace_id=ws_id,
            primary_account_id=acct.id,
            consent_id=consent_id,
            model_id="muse-spark-1.3",
            pricing=pricing,
            estimated_input_tokens=100_000,
            max_output_tokens=25_000,
            prompt_redacted_digest="a" * 64,
            correlation_id=new_uuid7(now=clock()),
            now=clock(),
        )
        _res2 = await ledger.reserve_for_call(
            workspace_id=ws_id,
            primary_account_id=acct.id,
            consent_id=consent_id,
            model_id="muse-spark-1.3",
            pricing=pricing,
            estimated_input_tokens=100_000,
            max_output_tokens=25_000,
            prompt_redacted_digest="b" * 64,
            correlation_id=new_uuid7(now=clock()),
            now=clock(),
        )
        outcome = await ledger.settle_reservation(
            workspace_id=ws_id,
            reservation_id=res1.id,
            pricing=pricing,
            actual_input_tokens=160_000,
            actual_output_tokens=0,
            provider_request_id="req-pand33-settle",
            response_redacted_digest="c" * 64,
            now=clock(),
        )
        assert outcome.usage_record.settled_cost is not None
        assert outcome.usage_record.settled_cost.amount == Decimal("0.080000")
        assert outcome.primary_account.settled_cost.amount == Decimal("0.080000")
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            acct_row = await db.get(BudgetAccountModel, acct.id)
            assert acct_row is not None
            assert acct_row.settled_cost == Decimal("0.080000")
            assert acct_row.reserved_calls == 1
    finally:
        await harness.app_engine.dispose()
