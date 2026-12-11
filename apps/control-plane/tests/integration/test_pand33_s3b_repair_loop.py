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
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from py_contracts.crypto import (
    DOMAIN_RESULT_V1,
    KeyRing,
    MasterKeyRing,
    canonical_json_bytes,
    export_ed25519_public_key_record,
    sha256_canonical_json,
    sign_model_ed25519,
)
from py_contracts.models import BudgetPolicyDefaults, ModelPricingRate
from py_contracts.primitives import Money, new_uuid7
from py_contracts.worker import ResultV1
from red2pr_control.db.base import (
    ApprovalRequestModel,
    ArtifactModel,
    BudgetAccountModel,
    ConsentModel,
    InstanceModel,
    PatchAttemptModel,
    PublicationRecordModel,
    RepairSessionModel,
    RepositoryModel,
    RepositoryPolicyModel,
    RequiredCheckSetModel,
    SandboxLeaseModel,
    SessionModel,
    TaskJobModel,
    WorkerModel,
    WorkspaceModelConfigModel,
)
from red2pr_control.db.budget_accounts import ensure_repair_session_budget_account_in_tx
from red2pr_control.db.rls import instance_rls_session, workspace_rls_session
from red2pr_control.inference.budgets import AtomicBudgetLedger
from red2pr_control.integrations.base import (
    ProviderConnectionContext,
    ProviderDraftReviewRecord,
)
from red2pr_control.orchestrator import DurableTaskQueueService, WorkerBrokerService
from red2pr_control.orchestrator.operations_router import build_internal_worker_router
from red2pr_control.publisher.remote_observer import RemoteCiObserver
from red2pr_control.publisher.saga import PublisherSaga
from red2pr_control.repositories import RepositoryCatalogService
from red2pr_control.runtime_pipeline import RuntimePipelineCoordinator
from red2pr_control.triage_evidence import CiRunCollectorService
from red2pr_control.triage_evidence.artifact_store import persist_encrypted_artifact
from red2pr_control.verification.service import VerificationService
from red2pr_control.verification.verifier import (
    DeterministicVerifier,
    create_signed_evidence_manifest,
)

_U17_PATH = Path(__file__).with_name("test_agents_and_state_machine.py")
_U17_SPEC = importlib.util.spec_from_file_location("red2pr_pand33_u17_support", _U17_PATH)
assert _U17_SPEC is not None and _U17_SPEC.loader is not None
_U17 = importlib.util.module_from_spec(_U17_SPEC)
sys.modules[_U17_SPEC.name] = _U17
_U17_SPEC.loader.exec_module(_U17)

_U18_PATH = Path(__file__).with_name("test_deterministic_verifier.py")
_U18_SPEC = importlib.util.spec_from_file_location("red2pr_pand33_u18_support2", _U18_PATH)
assert _U18_SPEC is not None and _U18_SPEC.loader is not None
_U18 = importlib.util.module_from_spec(_U18_SPEC)
sys.modules[_U18_SPEC.name] = _U18
_U18_SPEC.loader.exec_module(_U18)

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
            now=clock() + timedelta(seconds=60),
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
            now=clock() + timedelta(seconds=60),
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


@pytest.mark.asyncio
async def test_sensitive_intent_approval_publishes_via_router_and_saga(
    migrated_db: Any, tmp_path: Path
) -> None:
    """R4(1): a sensitive_path_change approval decides over HTTP and publishes."""
    clock = ManualClock(datetime.now(tz=UTC))
    harness = _build_u17_harness(
        migrated_db.app_url, clock=clock, store_dir=tmp_path / "artifacts-pand33-sensitive"
    )
    client, csrf, owner_id, ws_id, repo_id = await _bootstrap_workspace_and_repo(
        harness, clock=clock, ws_slug="pand33-sensitive"
    )
    try:
        base_sha = "a" * 40
        run_id, _job_id, _art, _fp = await _seed_ci_run_job_and_log_artifact(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            head_sha=base_sha,
            job_name="pytest",
            ci_failure_log="FAILED tests/test_sample.py::test_sample - AssertionError",
            now=clock(),
        )
        repair_id, _budget_id = await _U17._create_repair_session_with_budget(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            ci_run_id=run_id,
            base_sha=base_sha,
            semantic_key="pand33-sensitive",
            now=clock(),
        )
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
                    required_check_names_json=["build"],
                    allow_test_edits=False,
                    allow_config_edits=False,
                    max_attempts=2,
                    max_diff_lines=500,
                    require_baseline=True,
                    runtime_profile_id="default-isolated",
                    created_by_user_id=owner_id,
                    created_at=clock(),
                    updated_at=clock(),
                )
            )
            await db.flush()

        sensitive_path = ".github/workflows/ci.yml"
        diff_text = (
            f"diff --git a/{sensitive_path} b/{sensitive_path}\n"
            f"--- a/{sensitive_path}\n"
            f"+++ b/{sensitive_path}\n"
            "@@ -1 +1 @@\n-on: push\n+on: [push]\n"
        )
        diff_digest = hashlib.sha256(diff_text.encode()).hexdigest()
        (
            manifest,
            _orig_keyring,
            proof_blobs,
            trust_domain,
            evidence_private_key,
            _old_diff,
        ) = _U18._make_signed_manifest_case(
            workspace_id=ws_id,
            repository_id=repo_id,
            repair_id=repair_id,
            base_sha=base_sha,
            now=clock(),
        )
        worker_private_key = Ed25519PrivateKey.generate()
        baseline_result = ResultV1.model_validate_json(proof_blobs[manifest.baseline_result_job_id])
        patched_result = ResultV1.model_validate_json(proof_blobs[manifest.patched_result_job_id])
        baseline_result = sign_model_ed25519(
            baseline_result,
            private_key=worker_private_key,
            key_id="worker-proof-key",
            domain=DOMAIN_RESULT_V1,
        )
        patched_result = sign_model_ed25519(
            patched_result.model_copy(
                update={"patch_digest": diff_digest, "signature": "ed25519:pending"}
            ),
            private_key=worker_private_key,
            key_id="worker-proof-key",
            domain=DOMAIN_RESULT_V1,
        )
        proof_blobs[manifest.baseline_result_job_id] = canonical_json_bytes(
            baseline_result.model_dump(mode="json", by_alias=True)
        )
        proof_blobs[manifest.patched_result_job_id] = canonical_json_bytes(
            patched_result.model_dump(mode="json", by_alias=True)
        )
        manifest_payload = manifest.model_dump(mode="json", by_alias=True)
        manifest_payload["diff_digest"] = diff_digest
        manifest_payload["baseline_result_digest"] = hashlib.sha256(
            proof_blobs[manifest.baseline_result_job_id]
        ).hexdigest()
        manifest_payload["patched_result_digest"] = hashlib.sha256(
            proof_blobs[manifest.patched_result_job_id]
        ).hexdigest()
        manifest = create_signed_evidence_manifest(
            manifest_payload, private_key=evidence_private_key, key_id=manifest.signer_key_id
        )
        manifest_keyring = KeyRing(
            [
                export_ed25519_public_key_record(
                    private_key=worker_private_key,
                    key_id="worker-proof-key",
                    not_before=clock() - timedelta(days=1),
                    trust_domain="worker-trust-zone",
                ),
                export_ed25519_public_key_record(
                    private_key=evidence_private_key,
                    key_id=manifest.signer_key_id,
                    not_before=clock() - timedelta(days=1),
                    trust_domain=trust_domain,
                ),
            ]
        )
        worker_id = baseline_result.worker_id
        async with instance_rls_session(harness.app_factory, mode="instance_only") as inst_db:
            inst_db.add(
                WorkerModel(
                    id=worker_id,
                    host_id="pand33-sensitive-worker",
                    trust_domain="worker-trust-zone",
                    isolation_mode="vm_isolated",
                    runtime_name="firecracker",
                    profile_ids_json=["python-pytest-linux"],
                    capabilities_json={"network_none": True, "rootless": True},
                    cpu_limit=2,
                    memory_limit_bytes=2_147_483_648,
                    disk_limit_bytes=10_737_418_240,
                    pids_limit=256,
                    status="online",
                    heartbeat_at=clock(),
                    mtls_cert_serial="pand33-sensitive-01",
                    mtls_cert_fingerprint_sha256=hashlib.sha256(worker_id.encode()).hexdigest(),
                    mtls_cert_pem="-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
                    mtls_cert_expires_at=clock() + timedelta(days=1),
                    active_signer_key_id="worker-proof-key",
                    last_workspace_id=ws_id,
                    host_escape_risk_acknowledged=True,
                    created_at=clock(),
                    updated_at=clock(),
                )
            )
            await inst_db.flush()
        for result in (baseline_result, patched_result):
            result_json = result.model_dump(mode="json")
            async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
                db.add(
                    TaskJobModel(
                        id=result.job_id,
                        workspace_id=ws_id,
                        repository_id=repo_id,
                        repair_id=repair_id,
                        kind="sandbox.execute",
                        is_repair_job=True,
                        resource_id=repair_id,
                        state="succeeded",
                        priority=100,
                        dedup_key=None,
                        logical_effect_key=f"pand33-proof:{result.job_id}",
                        budget_key=None,
                        correlation_id="pand33-sensitive-proof",
                        payload_json={"repair_id": repair_id},
                        attempt=1,
                        max_attempts=1,
                        lease_epoch=1,
                        leased_by_worker_id=worker_id,
                        heartbeat_at=clock(),
                        lease_expires_at=clock() + timedelta(minutes=5),
                        not_before=clock(),
                        deadline=clock() + timedelta(hours=1),
                        recoverable=True,
                        reconcile_required=False,
                        version=1,
                        created_at=clock(),
                        updated_at=clock(),
                    )
                )
                await db.flush()
                db.add(
                    SandboxLeaseModel(
                        id=new_uuid7(now=clock()),
                        workspace_id=ws_id,
                        repository_id=repo_id,
                        repair_id=repair_id,
                        job_id=result.job_id,
                        worker_id=worker_id,
                        lease_epoch=result.lease_epoch,
                        capability_nonce=result.capability_nonce,
                        expected_worker_trust_domain="worker-trust-zone",
                        profile_id="python-pytest-linux",
                        profile_revision=2,  # ADR-057 reviewed manifest revision
                        image_digest=result.image_digest,
                        base_sha=base_sha,
                        source_archive_digest=result.source_digest,
                        patch_digest=result.patch_digest,
                        network_policy_digest="d" * 64,
                        supervisor_policy_digest="e" * 64,
                        sandbox_job_json={"job_id": result.job_id},
                        upload_slots_json=[],
                        uploaded_artifacts_json=[],
                        output_bytes_uploaded=0,
                        status="completed",
                        issued_at=result.started_at,
                        heartbeat_at=result.ended_at,
                        lease_expires_at=result.ended_at + timedelta(minutes=5),
                        ended_at=result.ended_at,
                        result_digest=sha256_canonical_json(result_json),
                        result_json=result_json,
                        cleanup_verified=True,
                        version=1,
                        created_at=result.started_at,
                        updated_at=result.ended_at,
                    )
                )
                await db.flush()

        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            diff_artifact = await persist_encrypted_artifact(
                db,
                store=harness.artifact_store,
                workspace_id=ws_id,
                repository_id=repo_id,
                name="verified-sensitive.patch",
                kind="patch_diff",
                mime="text/x-diff",
                plaintext=diff_text.encode(),
                expected_digest=diff_digest,
                now=clock(),
            )
            db.add(
                PatchAttemptModel(
                    id=new_uuid7(now=clock()),
                    workspace_id=ws_id,
                    repository_id=repo_id,
                    repair_id=repair_id,
                    attempt_number=1,
                    base_sha=base_sha,
                    patch_digest=diff_digest,
                    diff_artifact_id=diff_artifact.id,
                    changed_paths_json=[sensitive_path],
                    diff_lines_added=1,
                    diff_lines_removed=1,
                    claimed_root_cause="Sensitive workflow fix",
                    target_test_selection_id=None,
                    integrity_outcome="accepted",
                    sandbox_reproduction_id=None,
                    provenance_json=[],
                    version=1,
                    created_at=clock(),
                    updated_at=clock(),
                )
            )
            await db.flush()

        for state in ("authorized", "collecting", "triaging", "reproducing"):
            await harness.state_machine.transition_session(
                workspace_id=ws_id,
                repair_id=repair_id,
                target_state=state,
                correlation_id="pand33-sensitive-setup",
            )
        await harness.state_machine.transition_session(
            workspace_id=ws_id,
            repair_id=repair_id,
            target_state="repro_confirmed",
            target_proof_grade="baseline_confirmed",
            correlation_id="pand33-sensitive-setup",
        )
        for state in ("patching", "verifying"):
            await harness.state_machine.transition_session(
                workspace_id=ws_id,
                repair_id=repair_id,
                target_state=state,
                correlation_id="pand33-sensitive-setup",
            )

        verification_service = VerificationService(
            session_factory=harness.app_factory,
            verifier=DeterministicVerifier(keyring=manifest_keyring),
            state_machine=harness.state_machine,
            manifest_keyring=manifest_keyring,
            evidence_trust_domain=trust_domain,
        )
        sensitive_facts = replace(
            _U18._facts_for_signed_manifest(manifest, proof_blobs, diff_text),
            changed_paths=(sensitive_path,),
            allowed_paths=(sensitive_path,),
            diff_digest=diff_digest,
        )
        proof = await verification_service.verify(
            workspace_id=ws_id,
            repair_id=repair_id,
            verification_id=new_uuid7(now=clock()),
            idempotency_key="pand33-sensitive-verification",
            facts=sensitive_facts,
            signed_manifest=manifest,
            evidence_blobs=proof_blobs,
            correlation_id="pand33-sensitive-verification",
            now=clock(),
        )
        assert proof.status == "verified"
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            approval_row = await db.scalar(
                select(ApprovalRequestModel).where(
                    ApprovalRequestModel.workspace_id == ws_id,
                    ApprovalRequestModel.repair_id == repair_id,
                    ApprovalRequestModel.status == "pending",
                )
            )
            assert approval_row is not None
            assert approval_row.intent_type == "sensitive_path_change"
            assert approval_row.sensitive_change is True
            approval_id = approval_row.id
            expected_digest = approval_row.patch_digest
            expected_revision = approval_row.policy_revision

        class _SensitiveProvider:
            def __init__(self) -> None:
                self.branches: dict[str, str] = {"refs/heads/main": base_sha}
                self.files: dict[str, str | None] = {sensitive_path: "on: push\n"}
                self.review: ProviderDraftReviewRecord | None = None
                self.review_body = ""
                self.commit_sha = "c" * 40

            async def get_branch_head(
                self, _db: Any, _ctx: Any, *, branch_name: str, **_kw: Any
            ) -> str | None:
                return self.branches.get(branch_name)

            async def get_file_contents_at_ref(
                self, _db: Any, _ctx: Any, *, path: str, ref: str, **_kw: Any
            ) -> str | None:
                return self.files.get(path)

            async def create_branch(
                self, _db: Any, _ctx: Any, *, branch_name: str, from_sha: str, **_kw: Any
            ) -> None:
                self.branches[branch_name] = from_sha

            async def push_commit(
                self,
                _db: Any,
                _ctx: Any,
                *,
                branch_name: str,
                file_changes: dict[str, str | None],
                **_kw: Any,
            ) -> str:
                self.branches[branch_name] = self.commit_sha
                self.files.update(file_changes)
                return self.commit_sha

            async def find_review_by_marker(
                self, _db: Any, _ctx: Any, **_kw: Any
            ) -> ProviderDraftReviewRecord | None:
                return self.review

            async def create_draft_review(
                self,
                _db: Any,
                _ctx: Any,
                *,
                head_branch: str,
                base_branch: str,
                body: str = "",
                **_kw: Any,
            ) -> ProviderDraftReviewRecord:
                self.review_body = body
                self.review = ProviderDraftReviewRecord(
                    external_review_id="pand33-pr-1",
                    number="1",
                    html_url="https://github.com/acme/calc/pull/1",
                    head_branch=head_branch,
                    base_branch=base_branch,
                    head_sha=self.commit_sha,
                    draft=True,
                    state="open",
                )
                return self.review

        provider = _SensitiveProvider()

        class _SensitiveIntegrations:
            async def resolve_publisher_target(
                self, *, workspace_id: str, repository_id: str
            ) -> tuple[Any, ProviderConnectionContext, str]:
                _ = repository_id
                return (
                    provider,
                    ProviderConnectionContext(
                        workspace_id=workspace_id,
                        connection_id="conn-pand33-sensitive",
                        provider="github",
                        base_url="https://api.github.com",
                        app_id=None,
                        client_id=None,
                        installation_id="inst-pand33-sensitive",
                        credential_secret_ref="sec-pand33",
                        webhook_secret_ref=None,
                    ),
                    "acme/calc",
                )

        publisher = PublisherSaga(
            session_factory=harness.app_factory,
            integrations=cast(Any, _SensitiveIntegrations()),
            artifact_store=harness.artifact_store,
            manifest_keyring=manifest_keyring,
            evidence_trust_domain=trust_domain,
            intent_signing_key=b"pand33-sensitive-intent-key-32-bytes!",
            state_machine=harness.state_machine,
        )
        harness.api_app.state.publisher_saga = publisher

        async with instance_rls_session(harness.app_factory, mode="instance_admin") as db:
            session_rows = list(
                (
                    await db.scalars(select(SessionModel).where(SessionModel.user_id == owner_id))
                ).all()
            )
            assert session_rows
            for session_row in session_rows:
                session_row.step_up_at = clock()
                session_row.auth_strength = "mfa"
            await db.flush()

        decided = await client.post(
            f"/api/v1/workspaces/pand33-sensitive/approvals/{approval_id}/decisions",
            headers=_csrf_headers(csrf, extra={"Idempotency-Key": new_uuid7(now=clock())}),
            json={
                "decision": "approve",
                "reason": "pand33 sensitive approval publish",
                "expected_patch_digest": expected_digest,
                "expected_policy_revision": expected_revision,
            },
        )
        assert decided.status_code == 200, decided.text
        assert decided.json()["status"] == "approved"
        assert provider.review is not None and provider.review.draft is True
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            pub = await db.scalar(
                select(PublicationRecordModel).where(PublicationRecordModel.repair_id == repair_id)
            )
            assert pub is not None and pub.status == "published"
    finally:
        await client.aclose()
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_retry_preserves_budget_floors(migrated_db: Any, tmp_path: Path) -> None:
    """R4(2): retry carries parent spend/attempt floors onto the new account."""
    clock = ManualClock()
    harness = _build_u17_harness(
        migrated_db.app_url, clock=clock, store_dir=tmp_path / "artifacts-pand33-retryfloors"
    )
    client, csrf, ws_id, _repo_id, repair_id, ws_slug = await _create_repair_via_api(
        harness, clock, "pand33-retryfloors"
    )
    try:
        detail = (await client.get(f"/api/v1/workspaces/{ws_slug}/repairs/{repair_id}")).json()
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            parent_budget = await db.get(BudgetAccountModel, detail["budget_id"])
            assert parent_budget is not None
            parent_budget.patch_attempts_used = 2
            parent_budget.settled_cost = Decimal("1.250000")
            parent_budget.settled_tokens = 12345
            parent_budget.settled_calls = 3
            await db.flush()

        cancelled = await client.post(
            f"/api/v1/workspaces/{ws_slug}/repairs/{repair_id}/actions",
            headers=_csrf_headers(csrf, extra={"Idempotency-Key": new_uuid7(now=clock())}),
            json={
                "action": "cancel",
                "reason": "pand33 retry floors setup",
                "expected_version": detail["version"],
            },
        )
        assert cancelled.status_code == 200, cancelled.text
        cancelled_detail = (
            await client.get(f"/api/v1/workspaces/{ws_slug}/repairs/{repair_id}")
        ).json()
        retried = await client.post(
            f"/api/v1/workspaces/{ws_slug}/repairs/{repair_id}/actions",
            headers=_csrf_headers(csrf, extra={"Idempotency-Key": new_uuid7(now=clock())}),
            json={
                "action": "retry",
                "reason": "pand33 retry floors",
                "expected_version": cancelled_detail["version"],
            },
        )
        assert retried.status_code == 200, retried.text
        child_id = str(retried.json()["resource_id"])
        child_detail = (await client.get(f"/api/v1/workspaces/{ws_slug}/repairs/{child_id}")).json()
        assert child_detail["budget_id"] != detail["budget_id"]
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            child_budget = await db.get(BudgetAccountModel, child_detail["budget_id"])
            assert child_budget is not None
            assert child_budget.patch_attempts_used == 2
            assert child_budget.settled_cost == Decimal("1.250000")
            assert child_budget.settled_tokens == 12345
            assert child_budget.settled_calls == 3
            child_row = await db.get(RepairSessionModel, child_id)
            assert child_row is not None
            assert child_row.parent_id == repair_id
            chain = await harness.patch_agent._repair_chain_ids(
                db, workspace_id=ws_id, repair_id=child_id, parent_id=child_row.parent_id
            )
            assert chain == [child_id, repair_id]
    finally:
        await client.aclose()
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_patching_state_resumes_patch_generation(migrated_db: Any, tmp_path: Path) -> None:
    """R4(3): a session stuck in `patching` re-enters patch generation."""
    clock = ManualClock()
    harness = _build_u17_harness(
        migrated_db.app_url, clock=clock, store_dir=tmp_path / "artifacts-pand33-patching"
    )
    client, _csrf, owner_id, ws_id, repo_id = await _bootstrap_workspace_and_repo(
        harness, clock=clock, ws_slug="pand33-patching"
    )
    await client.aclose()
    try:
        await _seed_policy_and_budget(harness, clock, ws_id, repo_id, owner_id)
        run_id, job_id, _art, fp_hash = await _seed_ci_run_job_and_log_artifact(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            head_sha="e" * 40,
            job_name="pytest (ubuntu-latest)",
            ci_failure_log="FAILED tests/test_calc.py::test_add - AssertionError",
            now=clock(),
        )
        parent_id, _budget = await _U17._create_repair_session_with_budget(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            ci_run_id=run_id,
            base_sha="e" * 40,
            semantic_key="pand33-patching-resume",
            now=clock(),
        )
        await _U17._seed_sealed_sandbox_a_reproduction(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            repair_id=parent_id,
            ci_run_id=run_id,
            ci_job_id=job_id,
            base_sha="e" * 40,
            fingerprint_hash=fp_hash,
            confirmed=True,
            now=clock(),
        )
        for state, proof in (
            ("authorized", None),
            ("collecting", None),
            ("triaging", None),
            ("reproducing", None),
            ("repro_confirmed", "baseline_confirmed"),
            ("patching", "baseline_confirmed"),
        ):
            await harness.state_machine.transition_session(
                workspace_id=ws_id,
                repair_id=parent_id,
                target_state=state,
                target_proof_grade=proof,
                correlation_id="pand33-patching-setup",
            )
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            profile_rows = await harness.agent_profiles.ensure_default_profiles_in_tx(
                db, workspace_id=ws_id, now=clock()
            )
            for profile_row in profile_rows:
                if profile_row.role_key == "bounded_patch":
                    profile_row.enabled = False
            await db.flush()
            catalog = RepositoryCatalogService(
                session_factory=harness.app_factory,
                signing_key=harness.iam.csrf_signing_key,
                redactor=harness.redactor,
                clock=clock,
            )
            (
                repo_policy,
                effective_policy,
                policy_ctx,
                _rev,
            ) = await catalog.resolve_repository_policy_bundle(
                workspace_id=ws_id, repository_id=repo_id, now=clock()
            )
        from red2pr_control.inference.tool_broker import InMemoryRepoSnapshot

        outcome = await harness.patch_agent.generate_candidate_patch(
            workspace_id=ws_id,
            repair_id=parent_id,
            snapshot=InMemoryRepoSnapshot(
                base_sha="e" * 40, files={"src/calc.py": "def add(a, b):\n    return a - b\n"}
            ),
            repo_policy=repo_policy,
            effective_policy=effective_policy,
            policy_ctx=policy_ctx,
            correlation_id="corr-pand33-patching-resume",
        )
        assert outcome.repair.state == "needs_human"
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_prior_attempt_feedback_walks_parent_chain(migrated_db: Any, tmp_path: Path) -> None:
    """R4: attempt-2 feedback includes parent Sandbox B failure + prior diff."""
    clock = ManualClock()
    harness = _build_u17_harness(
        migrated_db.app_url, clock=clock, store_dir=tmp_path / "artifacts-pand33-feedback"
    )
    client, _csrf, owner_id, ws_id, repo_id = await _bootstrap_workspace_and_repo(
        harness, clock=clock, ws_slug="pand33-feedback"
    )
    await client.aclose()
    try:
        await _seed_policy_and_budget(harness, clock, ws_id, repo_id, owner_id)
        run_id, _job_id, _art, _fp = await _seed_ci_run_job_and_log_artifact(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            head_sha="e" * 40,
            job_name="pytest (ubuntu-latest)",
            ci_failure_log="FAILED tests/test_calc.py::test_add - AssertionError",
            now=clock(),
        )
        parent_id, _budget = await _U17._create_repair_session_with_budget(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            ci_run_id=run_id,
            base_sha="e" * 40,
            semantic_key="pand33-feedback-parent",
            now=clock(),
        )
        for state in ("authorized", "collecting", "triaging", "diagnosed_only"):
            await harness.state_machine.transition_session(
                workspace_id=ws_id,
                repair_id=parent_id,
                target_state=state,
                correlation_id="pand33-feedback-setup",
            )
        child_id, _child_budget = await _U17._create_repair_session_with_budget(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            ci_run_id=run_id,
            base_sha="e" * 40,
            semantic_key="pand33-feedback-child",
            now=clock(),
            parent_id=parent_id,
        )
        baseline_repro_id = await _U17._seed_sealed_sandbox_a_reproduction(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            repair_id=parent_id,
            ci_run_id=run_id,
            ci_job_id=_job_id,
            base_sha="e" * 40,
            fingerprint_hash=_fp,
            confirmed=True,
            now=clock(),
        )
        prior_diff_text = (
            "diff --git a/src/calc.py b/src/calc.py\n"
            "--- a/src/calc.py\n"
            "+++ b/src/calc.py\n"
            "@@ -1 +1 @@\n-old_prior_marker\n+new_prior_marker\n"
        )
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            diff_art = await persist_encrypted_artifact(
                db,
                store=harness.artifact_store,
                workspace_id=ws_id,
                repository_id=repo_id,
                run_id=run_id,
                name="prior.patch",
                kind="patch_diff",
                mime="text/x-diff",
                plaintext=prior_diff_text.encode(),
                expected_digest=hashlib.sha256(prior_diff_text.encode()).hexdigest(),
                now=clock(),
            )
            db.add(
                PatchAttemptModel(
                    id=new_uuid7(now=clock()),
                    workspace_id=ws_id,
                    repository_id=repo_id,
                    repair_id=parent_id,
                    attempt_number=1,
                    base_sha="e" * 40,
                    patch_digest=hashlib.sha256(prior_diff_text.encode()).hexdigest(),
                    diff_artifact_id=diff_art.id,
                    changed_paths_json=["src/calc.py"],
                    diff_lines_added=1,
                    diff_lines_removed=1,
                    claimed_root_cause="prior attempt",
                    target_test_selection_id=None,
                    integrity_outcome="accepted",
                    sandbox_reproduction_id=None,
                    provenance_json=[],
                    version=1,
                    created_at=clock(),
                    updated_at=clock(),
                )
            )
            from red2pr_control.db.base import ReproductionRunModel

            baseline_row = await db.get(ReproductionRunModel, baseline_repro_id)
            assert baseline_row is not None
            patched_b_job_id = new_uuid7(now=clock())
            db.add(
                TaskJobModel(
                    id=patched_b_job_id,
                    workspace_id=ws_id,
                    repository_id=repo_id,
                    repair_id=parent_id,
                    kind="sandbox.execute",
                    is_repair_job=True,
                    resource_id=parent_id,
                    state="succeeded",
                    priority=100,
                    dedup_key=None,
                    logical_effect_key=f"pand33-feedback-b:{patched_b_job_id}",
                    budget_key=None,
                    correlation_id="pand33-feedback-b",
                    payload_json={"repair_id": parent_id},
                    attempt=1,
                    max_attempts=1,
                    lease_epoch=1,
                    leased_by_worker_id=None,
                    heartbeat_at=clock(),
                    lease_expires_at=clock() + timedelta(minutes=5),
                    not_before=clock(),
                    deadline=clock() + timedelta(hours=1),
                    recoverable=True,
                    reconcile_required=False,
                    version=1,
                    created_at=clock(),
                    updated_at=clock(),
                )
            )
            await db.flush()
            db.add(
                ReproductionRunModel(
                    id=new_uuid7(now=clock()),
                    workspace_id=ws_id,
                    repository_id=repo_id,
                    repair_id=parent_id,
                    ci_run_id=run_id,
                    ci_job_id=_job_id,
                    phase="patched_b",
                    baseline_reproduction_id=baseline_repro_id,
                    sandbox_job_id=patched_b_job_id,
                    sandbox_lease_id=None,
                    profile_revision_id=baseline_row.profile_revision_id,
                    profile_id=baseline_row.profile_id,
                    profile_revision=baseline_row.profile_revision,
                    profile_digest=baseline_row.profile_digest,
                    image_digest=baseline_row.image_digest,
                    base_sha=baseline_row.base_sha,
                    source_archive_digest=baseline_row.source_archive_digest,
                    dependency_lock_digest=baseline_row.dependency_lock_digest,
                    cache_key=baseline_row.cache_key,
                    patch_digest=hashlib.sha256(prior_diff_text.encode()).hexdigest(),
                    command_ids_json=["pytest-repro"],
                    command_digest=None,
                    environment_digest=None,
                    expected_fingerprint_hash="f" * 64,
                    observed_fingerprint_hash=None,
                    fingerprint_matched=False,
                    executed_tests_count=4,
                    passed_tests_count=3,
                    failed_tests_count=1,
                    skipped_tests_count=0,
                    exit_code=1,
                    termination="exited",
                    status="patched_failed",
                    fidelity_grade="F1_TARGETED",
                    fidelity_differences_json=[],
                    handoff_outcome="patch_still_failing",
                    allow_patching=False,
                    allow_publication=False,
                    failure_reason_code="patched_tests_still_failing",
                    failure_detail="prior failure marker detail",
                    result_digest=None,
                    artifact_refs_json=[],
                    immutable_sealed=True,
                    started_at=clock(),
                    finished_at=clock(),
                    version=1,
                    created_at=clock(),
                    updated_at=clock(),
                )
            )
            await db.flush()

            chain = await harness.patch_agent._repair_chain_ids(
                db, workspace_id=ws_id, repair_id=child_id, parent_id=parent_id
            )
            assert chain == [child_id, parent_id]
            count = await harness.patch_agent._count_chain_patch_attempts(
                db, workspace_id=ws_id, chain_ids=chain
            )
            assert count == 1
            feedback = await harness.patch_agent._load_prior_attempt_feedback(
                db, workspace_id=ws_id, repair_id=child_id, chain_ids=chain
            )
        assert "prior failure marker detail" in feedback
        assert "old_prior_marker" in feedback
        assert "Prior attempt feedback:" in feedback
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_source_archive_endpoint_authorization(migrated_db: Any, tmp_path: Path) -> None:
    """R4: only the lease-holder worker can fetch the staged source archive."""
    from fastapi import Request

    from py_contracts.crypto import generate_worker_csr
    from red2pr_control.core.errors import ForbiddenError, UnauthorizedError

    clock = ManualClock()
    harness = _build_u17_harness(
        migrated_db.app_url, clock=clock, store_dir=tmp_path / "artifacts-pand33-archauth"
    )
    client, _csrf, _owner, ws_id, repo_id = await _bootstrap_workspace_and_repo(
        harness, clock=clock, ws_slug="pand33-archauth"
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

        async def _enroll_worker(host_id: str) -> tuple[str, Any]:
            wid = new_uuid7(now=clock())
            csr_pem, _key = generate_worker_csr(host_id=host_id, trust_domain="worker-zone-a")
            leaf_pem, identity, _ca = await broker.ca.sign_worker_csr(
                csr_pem=csr_pem,
                worker_id=wid,
                trust_domain="worker-zone-a",
                now=clock(),
            )
            async with instance_rls_session(harness.app_factory, mode="instance_only") as inst_db:
                inst_db.add(
                    WorkerModel(
                        id=wid,
                        host_id=host_id,
                        trust_domain="worker-zone-a",
                        isolation_mode="vm_isolated",
                        runtime_name="firecracker",
                        profile_ids_json=["python-pytest-linux"],
                        capabilities_json={"network_none": True, "rootless": True},
                        cpu_limit=2,
                        memory_limit_bytes=2_147_483_648,
                        disk_limit_bytes=10_737_418_240,
                        pids_limit=256,
                        status="online",
                        heartbeat_at=clock(),
                        mtls_cert_serial=identity.serial_hex,
                        mtls_cert_fingerprint_sha256=identity.fingerprint_sha256,
                        mtls_cert_pem=leaf_pem,
                        mtls_cert_expires_at=identity.not_valid_after,
                        active_signer_key_id=None,
                        last_workspace_id=ws_id,
                        host_escape_risk_acknowledged=True,
                        created_at=clock(),
                        updated_at=clock(),
                    )
                )
                await inst_db.flush()
            return wid, leaf_pem

        holder_id, holder_pem = await _enroll_worker("pand33-holder-host")
        _other_id, other_pem = await _enroll_worker("pand33-other-host")

        job = await queue_svc.enqueue_job(
            workspace_id=ws_id,
            repository_id=repo_id,
            kind="sandbox.execute",
            resource_id=new_uuid7(now=clock()),
            correlation_id="corr-pand33-archauth",
            payload={"source_archive_digest": digest},
            now=clock(),
        )
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            db.add(
                SandboxLeaseModel(
                    id=new_uuid7(now=clock()),
                    workspace_id=ws_id,
                    repository_id=repo_id,
                    repair_id=job.resource_id,
                    job_id=job.id,
                    worker_id=holder_id,
                    lease_epoch=1,
                    capability_nonce="pand33-arch-nonce",
                    expected_worker_trust_domain="worker-zone-a",
                    profile_id="python-pytest-linux",
                    profile_revision=2,  # ADR-057 reviewed manifest revision
                    image_digest="b" * 64,
                    base_sha="e" * 40,
                    source_archive_digest=digest,
                    patch_digest=None,
                    network_policy_digest="d" * 64,
                    supervisor_policy_digest="e" * 64,
                    sandbox_job_json={"job_id": job.id},
                    upload_slots_json=[],
                    uploaded_artifacts_json=[],
                    output_bytes_uploaded=0,
                    status="leased",
                    issued_at=clock(),
                    heartbeat_at=clock(),
                    lease_expires_at=clock() + timedelta(minutes=5),
                    ended_at=None,
                    result_digest=None,
                    result_json=None,
                    cleanup_verified=False,
                    version=1,
                    created_at=clock(),
                    updated_at=clock(),
                )
            )
            await db.flush()

        def _request_with_cert(pem: str | None) -> Request:
            extensions: dict[str, Any] = {}
            if pem is not None:
                extensions["tls"] = {"tls_version": "TLSv1.3", "client_cert_der": pem}
            return Request(
                scope={
                    "type": "http",
                    "method": "GET",
                    "path": f"/internal/v1/jobs/{job.id}/source-archive",
                    "headers": [],
                    "extensions": extensions,
                }
            )

        fetched = await broker.fetch_source_archive_for_worker(
            _request_with_cert(holder_pem), job_id=job.id, now=clock()
        )
        assert fetched == payload

        with pytest.raises(ForbiddenError):
            await broker.fetch_source_archive_for_worker(
                _request_with_cert(other_pem), job_id=job.id, now=clock()
            )
        with pytest.raises(UnauthorizedError):
            await broker.fetch_source_archive_for_worker(
                _request_with_cert(None), job_id=job.id, now=clock()
            )
    finally:
        await harness.app_engine.dispose()
