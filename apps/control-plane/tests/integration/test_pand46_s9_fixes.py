"""PAND-46 (S9-Fix1) PostgreSQL 16 integration regressions.

Covers: workspace API tokens on operation receipts (instance + cross-workspace),
`scope="user"` notification destination ownership (rotate/replace/list),
OIDC-managed admins not anchoring the local-admin invariant on member
demote/delete, and the `_step_verifying` closure-shadowing deadlock for
failed Sandbox B regression jobs.
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Protocol, cast
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from py_contracts.primitives import new_uuid7
from red2pr_control.core.errors import ConflictError, NotFoundError
from red2pr_control.db.base import (
    MembershipModel,
    NotificationDeliveryModel,
    NotificationDestinationModel,
    NotificationEventModel,
    OidcMembershipGrantModel,
    OidcProviderModel,
    OperationReceiptModel,
    PatchAttemptModel,
    ReproductionRunModel,
    TaskJobModel,
    UserModel,
)
from red2pr_control.db.rls import instance_rls_session, workspace_rls_session
from red2pr_control.iam.api_tokens import ApiTokenAuthentication, ApiTokenSession
from red2pr_control.iam.passwords import hash_password
from red2pr_control.iam.sessions import AuthenticatedContext
from red2pr_control.orchestrator.queue import OperationReceiptService
from red2pr_control.triage_evidence.artifact_store import persist_encrypted_artifact

_SUPPORT_PATH = Path(__file__).with_name("test_agents_and_state_machine.py")
_SPEC = importlib.util.spec_from_file_location("red2pr_pand46_test_support", _SUPPORT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_SUPPORT = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _SUPPORT
_SPEC.loader.exec_module(_SUPPORT)

_PAND33_PATH = Path(__file__).with_name("test_pand33_s3b_repair_loop.py")
_PAND33_SPEC = importlib.util.spec_from_file_location("red2pr_pand46_pand33_support", _PAND33_PATH)
assert _PAND33_SPEC is not None and _PAND33_SPEC.loader is not None
_PAND33 = importlib.util.module_from_spec(_PAND33_SPEC)
sys.modules[_PAND33_SPEC.name] = _PAND33
_PAND33_SPEC.loader.exec_module(_PAND33)

ManualClock = _SUPPORT.ManualClock


class PgTestUrls(Protocol):
    admin_url: str
    app_url: str


@pytest.fixture(scope="module")
def pg_urls() -> Iterator[PgTestUrls]:
    yield from _SUPPORT.pg_urls.__wrapped__()


@pytest.fixture
async def migrated_db(pg_urls: PgTestUrls) -> AsyncIterator[PgTestUrls]:
    async for result in _SUPPORT.migrated_db.__wrapped__(pg_urls):
        yield result


def _harness(migrated_db: PgTestUrls, clock: Any, store_dir: Path) -> Any:
    return _SUPPORT._build_u17_harness(migrated_db.app_url, clock=clock, store_dir=store_dir)


async def _seed_member(
    harness: Any,
    *,
    workspace_id: str,
    owner_id: str,
    clock: Any,
    role: str,
    label: str,
) -> tuple[str, str]:
    """Create an active user + membership; return (user_id, membership_id)."""
    user_id = new_uuid7(now=clock())
    membership_id = new_uuid7(now=clock())
    async with instance_rls_session(harness.app_factory, mode="instance_admin") as db:
        db.add(
            UserModel(
                id=user_id,
                username=f"pand46-{label}-{user_id[-8:]}",
                email=None,
                display_name=f"PAND-46 {label}",
                password_hash=hash_password("test-only-password-not-used"),
                is_instance_owner=False,
                status="active",
                mfa_enabled=False,
                grant_epoch=1,
                version=1,
                created_at=clock(),
                updated_at=clock(),
            )
        )
    async with workspace_rls_session(harness.app_factory, workspace_id=workspace_id) as db:
        db.add(
            MembershipModel(
                id=membership_id,
                workspace_id=workspace_id,
                user_id=user_id,
                role=role,
                invited_by_user_id=owner_id,
                version=1,
                created_at=clock(),
                updated_at=clock(),
            )
        )
    return user_id, membership_id


async def _seed_receipt(
    harness: Any,
    *,
    clock: Any,
    receipt_id: str,
    scope: str,
    workspace_id: str | None,
    repository_id: str | None,
    principal_id: str,
    required_role: str,
) -> None:
    async with instance_rls_session(harness.app_factory, mode="instance_admin") as db:
        db.add(
            OperationReceiptModel(
                id=receipt_id,
                scope=scope,
                workspace_id=workspace_id,
                repository_id=repository_id,
                principal_id=principal_id,
                required_role=required_role,
                operation_kind="publication",
                resource_id=new_uuid7(now=clock()),
                state="succeeded",
                correlation_id="corr-pand46-receipt",
                status_url=f"/api/v1/operations/{receipt_id}",
                result_id=new_uuid7(now=clock()),
                logical_effect_key=f"pand46:{receipt_id}",
                created_at=clock(),
                updated_at=clock(),
            )
        )


def _token_context(user: Any, *, token_workspace_id: str, user_id: str) -> AuthenticatedContext:
    token_id = new_uuid7()
    token = ApiTokenAuthentication(
        id=token_id,
        workspace_id=token_workspace_id,
        owner_user_id=user_id,
        scopes=frozenset(),
        repository_ids=frozenset(),
        grant_epoch=1,
        expires_at=user.created_at,
    )
    return AuthenticatedContext(
        user=user,
        session=cast("Any", ApiTokenSession(id=token_id, user_id=user_id, grant_epoch=1)),
        csrf_token="",
        csrf_cookie_refreshed=False,
        api_token=token,
    )


@pytest.mark.asyncio
async def test_api_token_operation_receipt_scope_guards(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _harness(migrated_db, clock, tmp_path / "pand46-ops")
    try:
        _client, _csrf, owner_id, ws_id, repo_id = await _SUPPORT._bootstrap_workspace_and_repo(
            harness, clock=clock, ws_slug="pand46-ops"
        )
        await _client.aclose()
        instance_receipt_id = new_uuid7(now=clock())
        workspace_receipt_id = new_uuid7(now=clock())
        await _seed_receipt(
            harness,
            clock=clock,
            receipt_id=instance_receipt_id,
            scope="instance",
            workspace_id=None,
            repository_id=None,
            principal_id=owner_id,
            required_role="instance_owner",
        )
        await _seed_receipt(
            harness,
            clock=clock,
            receipt_id=workspace_receipt_id,
            scope="workspace",
            workspace_id=ws_id,
            repository_id=repo_id,
            principal_id=owner_id,
            required_role="maintainer",
        )
        async with instance_rls_session(harness.app_factory, mode="instance_admin") as db:
            owner_row = await db.scalar(select(UserModel).where(UserModel.id == owner_id))
            assert owner_row is not None
            db.expunge(owner_row)
        svc = OperationReceiptService(session_factory=harness.app_factory)

        token_ctx = _token_context(owner_row, token_workspace_id=ws_id, user_id=owner_id)
        with pytest.raises(NotFoundError) as instance_exc:
            await svc.get_operation_receipt(
                token_ctx,
                operation_id=instance_receipt_id,
                client_ip="127.0.0.1",
                correlation_id="corr-pand46",
                now=clock(),
            )
        assert instance_exc.value.code == "operation_not_found"

        foreign_ctx = _token_context(
            owner_row, token_workspace_id=new_uuid7(now=clock()), user_id=owner_id
        )
        with pytest.raises(NotFoundError) as foreign_exc:
            await svc.get_operation_receipt(
                foreign_ctx,
                operation_id=workspace_receipt_id,
                client_ip="127.0.0.1",
                correlation_id="corr-pand46",
                now=clock(),
            )
        assert foreign_exc.value.code == "operation_not_found"

        # Same-workspace token and plain session both retain their legitimate access.
        dto = await svc.get_operation_receipt(
            token_ctx,
            operation_id=workspace_receipt_id,
            client_ip="127.0.0.1",
            correlation_id="corr-pand46",
            now=clock(),
        )
        assert dto.operation_id == workspace_receipt_id
        session_ctx = AuthenticatedContext(
            user=owner_row,
            session=cast("Any", SimpleNamespace(id=owner_id, user_id=owner_id)),
            csrf_token="",
            csrf_cookie_refreshed=False,
        )
        dto2 = await svc.get_operation_receipt(
            session_ctx,
            operation_id=instance_receipt_id,
            client_ip="127.0.0.1",
            correlation_id="corr-pand46",
            now=clock(),
        )
        assert dto2.operation_id == instance_receipt_id
    finally:
        await harness.app_engine.dispose()


def _destination(
    *,
    clock: Any,
    workspace_id: str,
    destination_id: str,
    user_id: str,
    channel: str,
) -> NotificationDestinationModel:
    return NotificationDestinationModel(
        id=destination_id,
        workspace_id=workspace_id,
        user_id=user_id,
        channel=channel,
        scope="user",
        address=(
            "https://hooks.example.invalid/pand46" if channel == "webhook" else "u@example.invalid"
        ),
        secret_ref=None,
        consent_id=None,
        status="not_configured",
        verified_at=None,
        version=1,
        created_at=clock(),
        updated_at=clock(),
    )


@pytest.mark.asyncio
async def test_notification_user_scope_ownership_guards(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _harness(migrated_db, clock, tmp_path / "pand46-notif")
    harness.api_app.state.notification_secret_broker = harness.secret_broker
    try:
        client, csrf, owner_id, ws_id, _repo = await _SUPPORT._bootstrap_workspace_and_repo(
            harness, clock=clock, ws_slug="pand46-notif"
        )
        other_user_id, _other_mem = await _seed_member(
            harness,
            workspace_id=ws_id,
            owner_id=owner_id,
            clock=clock,
            role="admin",
            label="notif-other",
        )
        other_webhook_id = new_uuid7(now=clock())
        other_email_id = new_uuid7(now=clock())
        owner_webhook_id = new_uuid7(now=clock())
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            db.add(
                _destination(
                    clock=clock,
                    workspace_id=ws_id,
                    destination_id=other_webhook_id,
                    user_id=other_user_id,
                    channel="webhook",
                )
            )
            db.add(
                _destination(
                    clock=clock,
                    workspace_id=ws_id,
                    destination_id=other_email_id,
                    user_id=other_user_id,
                    channel="email",
                )
            )
            db.add(
                _destination(
                    clock=clock,
                    workspace_id=ws_id,
                    destination_id=owner_webhook_id,
                    user_id=owner_id,
                    channel="webhook",
                )
            )
            for dest_id in (other_webhook_id, owner_webhook_id):
                event_id = new_uuid7(now=clock())
                db.add(
                    NotificationEventModel(
                        id=event_id,
                        workspace_id=ws_id,
                        event_type="repair.publish.started",
                        correlation_id="corr-pand46-notif",
                        payload_json={},
                        occurred_at=clock(),
                        created_at=clock(),
                    )
                )
                await db.flush()
                db.add(
                    NotificationDeliveryModel(
                        id=new_uuid7(now=clock()),
                        workspace_id=ws_id,
                        event_id=event_id,
                        destination_id=dest_id,
                        state="delivered",
                        attempt=1,
                        template_revision=1,
                        created_at=clock(),
                        updated_at=clock(),
                    )
                )
        headers = _SUPPORT._csrf_headers(csrf)

        rotate_other = await client.post(
            f"/api/v1/workspaces/pand46-notif/notification-destinations/{other_webhook_id}/webhook-key/rotate",
            headers=headers,
        )
        assert rotate_other.status_code == 404, rotate_other.text
        assert rotate_other.json()["code"] == "webhook_destination_not_found"

        rotate_own = await client.post(
            f"/api/v1/workspaces/pand46-notif/notification-destinations/{owner_webhook_id}/webhook-key/rotate",
            headers=headers,
        )
        assert rotate_own.status_code == 201, rotate_own.text

        replace_other = await client.put(
            f"/api/v1/workspaces/pand46-notif/notification-destinations/{other_email_id}/credentials",
            headers=headers,
            json={"secret_value": "canary-secret-value"},
        )
        assert replace_other.status_code == 404, replace_other.text
        assert replace_other.json()["code"] == "notification_destination_not_found"

        listing = await client.get("/api/v1/workspaces/pand46-notif/notification-deliveries")
        assert listing.status_code == 200, listing.text
        listed_dests = {item["destination_id"] for item in listing.json()["items"]}
        assert other_webhook_id not in listed_dests
        assert owner_webhook_id in listed_dests
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_oidc_admin_does_not_anchor_local_admin_removal(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _harness(migrated_db, clock, tmp_path / "pand46-oidc")
    try:
        client, csrf, owner_id, ws_id, _repo = await _SUPPORT._bootstrap_workspace_and_repo(
            harness, clock=clock, ws_slug="pand46-oidc"
        )
        now = clock()
        async with instance_rls_session(harness.app_factory, mode="instance_admin") as db:
            db.add(
                OidcProviderModel(
                    id="pand46-idp",
                    issuer="https://idp.example.invalid",
                    client_id="pand46-client",
                    client_secret_ref="oidc-client-pand46",
                    authorization_endpoint="https://idp.example.invalid/authorize",
                    token_endpoint="https://idp.example.invalid/token",
                    jwks_uri="https://idp.example.invalid/jwks",
                    scopes_json=["openid", "email", "profile"],
                    status="enabled",
                    probed_at=now,
                    created_at=now,
                    updated_at=now,
                )
            )
        # Owner membership becomes OIDC-managed; the seeded member is the last *local* admin.
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            owner_membership = await db.scalar(
                select(MembershipModel).where(
                    MembershipModel.workspace_id == ws_id,
                    MembershipModel.user_id == owner_id,
                )
            )
            assert owner_membership is not None
            db.add(
                OidcMembershipGrantModel(
                    id=new_uuid7(now=now),
                    workspace_id=ws_id,
                    provider_id="pand46-idp",
                    user_id=owner_id,
                    membership_id=owner_membership.id,
                    group_name="idp-admins",
                    granted_role="admin",
                    membership_version=owner_membership.version,
                )
            )
        _local_user_id, local_membership_id = await _seed_member(
            harness,
            workspace_id=ws_id,
            owner_id=owner_id,
            clock=clock,
            role="admin",
            label="local-admin",
        )
        headers = _SUPPORT._csrf_headers(csrf)

        demote = await client.patch(
            f"/api/v1/workspaces/pand46-oidc/members/{local_membership_id}",
            headers=headers,
            json={"role": "viewer"},
        )
        assert demote.status_code == 409, demote.text
        assert demote.json()["code"] == "last_admin"

        delete = await client.delete(
            f"/api/v1/workspaces/pand46-oidc/members/{local_membership_id}",
            headers=headers,
        )
        assert delete.status_code == 409, delete.text
        assert delete.json()["code"] == "last_admin"

        # A second local admin restores demotion eligibility.
        await _seed_member(
            harness,
            workspace_id=ws_id,
            owner_id=owner_id,
            clock=clock,
            role="admin",
            label="local-admin-2",
        )
        demote_ok = await client.patch(
            f"/api/v1/workspaces/pand46-oidc/members/{local_membership_id}",
            headers=headers,
            json={"role": "viewer"},
        )
        assert demote_ok.status_code == 200, demote_ok.text
    finally:
        await harness.app_engine.dispose()


def _task_job(
    *,
    clock: Any,
    workspace_id: str,
    repository_id: str,
    repair_id: str,
    job_id: str,
    state: str,
    error_detail: str | None,
) -> TaskJobModel:
    return TaskJobModel(
        id=job_id,
        workspace_id=workspace_id,
        repository_id=repository_id,
        repair_id=repair_id,
        kind="sandbox.execute",
        is_repair_job=True,
        resource_id=repair_id,
        state=state,
        priority=100,
        dedup_key=None,
        logical_effect_key=f"pand46:{job_id}",
        budget_key=None,
        correlation_id="corr-pand46-job",
        payload_json={"repair_id": repair_id},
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
        last_error_detail=error_detail,
        version=1,
        created_at=clock(),
        updated_at=clock(),
    )


def _repro_row(
    *,
    clock: Any,
    workspace_id: str,
    repository_id: str,
    repair_id: str,
    run_id: str,
    ci_job_id: str,
    job_id: str,
    repro_id: str,
    phase: str,
    status: str,
    sealed: bool,
    command_ids: list[str],
    patch_digest: str | None,
    baseline_repro_id: str | None,
    manifest: Any,
    profile_revision_id: str,
    fingerprint_matched: bool = False,
    allow_patching: bool = False,
) -> ReproductionRunModel:
    return ReproductionRunModel(
        id=repro_id,
        workspace_id=workspace_id,
        repository_id=repository_id,
        repair_id=repair_id,
        ci_run_id=run_id,
        ci_job_id=ci_job_id,
        phase=phase,
        baseline_reproduction_id=baseline_repro_id,
        sandbox_job_id=job_id,
        sandbox_lease_id=None,
        profile_revision_id=profile_revision_id,
        profile_id=manifest.profile_id,
        profile_revision=manifest.revision,
        profile_digest=manifest.manifest_digest(),
        image_digest=manifest.image_digest,
        base_sha="e" * 40,
        source_archive_digest="a" * 64,
        dependency_lock_digest=None,
        cache_key="pand46-cache",
        patch_digest=patch_digest,
        command_ids_json=command_ids,
        command_digest=None,
        environment_digest=None,
        expected_fingerprint_hash="f" * 64,
        observed_fingerprint_hash=None,
        fingerprint_matched=fingerprint_matched,
        executed_tests_count=4,
        passed_tests_count=3,
        failed_tests_count=1,
        skipped_tests_count=0,
        exit_code=1,
        termination="exited",
        status=status,
        fidelity_grade="F1_TARGETED",
        fidelity_differences_json=[],
        handoff_outcome="patch_still_failing",
        allow_patching=allow_patching,
        allow_publication=False,
        failure_reason_code=None,
        failure_detail=None,
        result_digest=None,
        artifact_refs_json=[],
        immutable_sealed=sealed,
        started_at=clock(),
        finished_at=clock(),
        version=1,
        created_at=clock(),
        updated_at=clock(),
    )


@pytest.mark.asyncio
async def test_failed_regression_job_does_not_deadlock_verifying(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    """A dead-lettered Sandbox B regression job must not spin in `verifying`.

    Regression: `_sandbox_b_lease_state` queried the outer targeted-job id
    instead of its `sandbox_job_id` parameter, so a failed regression job
    reported `fail=None` and `_step_verifying` waited forever. With the fix
    the step falls through to verification (here: honestly raising
    `verification_missing_sandbox_results` because this seeded scenario has
    no completed leases) instead of returning the silent wait `False`.
    """
    clock = ManualClock()
    harness = _harness(migrated_db, clock, tmp_path / "pand46-verifying")
    try:
        client, _csrf, owner_id, ws_id, repo_id = await _SUPPORT._bootstrap_workspace_and_repo(
            harness, clock=clock, ws_slug="pand46-verifying"
        )
        await client.aclose()
        await _PAND33._seed_policy_and_budget(harness, clock, ws_id, repo_id, owner_id)
        run_id, ci_job_id, _art_id, _fp = await _PAND33._seed_ci_run_job_and_log_artifact(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            head_sha="e" * 40,
            job_name="pytest (ubuntu-latest)",
            ci_failure_log="FAILED tests/test_calc.py::test_add - AssertionError",
            now=clock(),
        )
        repair_id = await _PAND33._seed_repair(
            harness, clock, ws_id, repo_id, run_id, target_state="triaging"
        )
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            for target_state, proof in (
                ("reproducing", None),
                ("repro_confirmed", "baseline_confirmed"),
                ("patching", "baseline_confirmed"),
                ("verifying", "baseline_confirmed"),
            ):
                await harness.state_machine.transition_in_tx(
                    db,
                    workspace_id=ws_id,
                    repair_id=repair_id,
                    target_state=target_state,
                    target_proof_grade=proof,
                    reason_code="pand46_seed_walk",
                    actor="system:test_seed",
                    correlation_id="corr-pand46-walk",
                    emit_phase_event=False,
                )

        synced = await harness.profile_registry.sync_profiles_to_db(harness.app_factory)
        profile_revision_id = synced["python-pytest-linux"]
        manifest = harness.profile_registry.get_manifest("python-pytest-linux")
        regression_cmds = [
            cmd.command_id for cmd in manifest.commands if "regression" in cmd.command_id
        ]
        combined_cmds = list(dict.fromkeys(["pytest-repro", *regression_cmds]))
        diff_text = (
            "diff --git a/src/calc.py b/src/calc.py\n--- a/src/calc.py\n"
            "+++ b/src/calc.py\n@@ -1 +1 @@\n-old\n+new\n"
        )
        patch_digest = hashlib.sha256(diff_text.encode()).hexdigest()
        baseline_job_id = new_uuid7(now=clock())
        targeted_job_id = new_uuid7(now=clock())
        regression_job_id = new_uuid7(now=clock())
        baseline_id = new_uuid7(now=clock())
        targeted_id = new_uuid7(now=clock())
        regression_id = new_uuid7(now=clock())

        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            diff_art = await persist_encrypted_artifact(
                db,
                store=harness.artifact_store,
                workspace_id=ws_id,
                repository_id=repo_id,
                run_id=run_id,
                name="pand46.patch",
                kind="patch_diff",
                mime="text/x-diff",
                plaintext=diff_text.encode(),
                expected_digest=patch_digest,
                now=clock(),
            )
            db.add(
                PatchAttemptModel(
                    id=new_uuid7(now=clock()),
                    workspace_id=ws_id,
                    repository_id=repo_id,
                    repair_id=repair_id,
                    attempt_number=1,
                    base_sha="e" * 40,
                    patch_digest=patch_digest,
                    diff_artifact_id=diff_art.id,
                    changed_paths_json=["src/calc.py"],
                    diff_lines_added=1,
                    diff_lines_removed=1,
                    claimed_root_cause="pand46 seed",
                    target_test_selection_id=None,
                    integrity_outcome="accepted",
                    sandbox_reproduction_id=None,
                    provenance_json=[],
                    version=1,
                    created_at=clock(),
                    updated_at=clock(),
                )
            )
            db.add(
                _task_job(
                    clock=clock,
                    workspace_id=ws_id,
                    repository_id=repo_id,
                    repair_id=repair_id,
                    job_id=baseline_job_id,
                    state="succeeded",
                    error_detail=None,
                )
            )
            db.add(
                _task_job(
                    clock=clock,
                    workspace_id=ws_id,
                    repository_id=repo_id,
                    repair_id=repair_id,
                    job_id=targeted_job_id,
                    state="succeeded",
                    error_detail=None,
                )
            )
            db.add(
                _task_job(
                    clock=clock,
                    workspace_id=ws_id,
                    repository_id=repo_id,
                    repair_id=repair_id,
                    job_id=regression_job_id,
                    state="failed",
                    error_detail="regression sandbox boom",
                )
            )
            await db.flush()
            db.add(
                _repro_row(
                    clock=clock,
                    workspace_id=ws_id,
                    repository_id=repo_id,
                    repair_id=repair_id,
                    run_id=run_id,
                    ci_job_id=ci_job_id,
                    job_id=baseline_job_id,
                    repro_id=baseline_id,
                    phase="baseline_a",
                    status="repro_confirmed",
                    sealed=True,
                    command_ids=["pytest-repro"],
                    patch_digest=None,
                    baseline_repro_id=None,
                    manifest=manifest,
                    profile_revision_id=profile_revision_id,
                    fingerprint_matched=True,
                    allow_patching=True,
                )
            )
            await db.flush()
            db.add(
                _repro_row(
                    clock=clock,
                    workspace_id=ws_id,
                    repository_id=repo_id,
                    repair_id=repair_id,
                    run_id=run_id,
                    ci_job_id=ci_job_id,
                    job_id=targeted_job_id,
                    repro_id=targeted_id,
                    phase="patched_b",
                    status="patched_passed",
                    sealed=True,
                    command_ids=["pytest-repro"],
                    patch_digest=patch_digest,
                    baseline_repro_id=baseline_id,
                    manifest=manifest,
                    profile_revision_id=profile_revision_id,
                )
            )
            db.add(
                _repro_row(
                    clock=clock,
                    workspace_id=ws_id,
                    repository_id=repo_id,
                    repair_id=repair_id,
                    run_id=run_id,
                    ci_job_id=ci_job_id,
                    job_id=regression_job_id,
                    repro_id=regression_id,
                    phase="patched_b",
                    status="running",
                    sealed=False,
                    command_ids=combined_cmds,
                    patch_digest=patch_digest,
                    baseline_repro_id=baseline_id,
                    manifest=manifest,
                    profile_revision_id=profile_revision_id,
                )
            )

        coordinator: Any = _PAND33._make_coordinator(harness, clock)
        coordinator._reproducer = SimpleNamespace(
            finalize_patched_sandbox_b=AsyncMock(
                return_value=SimpleNamespace(
                    status="patched_passed",
                    baseline_reproduction_id=baseline_id,
                    sandbox_job_id=targeted_job_id,
                )
            )
        )
        with pytest.raises(ConflictError) as excinfo:
            await coordinator._step_verifying(
                workspace_id=ws_id,
                repository_id=repo_id,
                repair_id=repair_id,
                ci_run_id=run_id,
                base_sha="e" * 40,
                policy_revision=1,
                active_repro_id=baseline_id,
                correlation_id="corr-pand46-verifying",
                ref_now=clock(),
            )
        assert excinfo.value.code == "verification_missing_sandbox_results"
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_api_token_cancel_route_hides_cross_scope_receipts(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    """Cancel with a workspace token must 404 on instance and foreign-workspace
    receipts (no 409 existence disclosure), per the Code Reviewer note."""
    import httpx

    clock = ManualClock()
    harness = _harness(migrated_db, clock, tmp_path / "pand46-cancel")
    try:
        client, csrf, owner_id, _ws_id, repo_id = await _SUPPORT._bootstrap_workspace_and_repo(
            harness, clock=clock, ws_slug="pand46-cancel"
        )
        headers = _SUPPORT._csrf_headers(csrf)
        # Create the foreign workspace first: workspace creation bumps the
        # owner's grant epoch, which would revoke a previously minted token.
        other_ws = await client.post(
            "/api/v1/workspaces",
            headers=headers,
            json={"name": "Pand46 Other", "slug": "pand46-cancel-other"},
        )
        assert other_ws.status_code == 201, other_ws.text
        other_ws_id = str(other_ws.json()["id"])

        mint = await client.post(
            "/api/v1/workspaces/pand46-cancel/api-tokens",
            headers=headers,
            json={
                "name": "pand46-cancel-probe",
                "scopes": ["repairs:read"],
                "repository_ids": [],
                "expires_at": (clock() + timedelta(days=30)).isoformat(),
            },
        )
        assert mint.status_code == 201, mint.text
        raw_token = str(mint.json()["token"])

        instance_receipt_id = new_uuid7(now=clock())
        foreign_receipt_id = new_uuid7(now=clock())
        await _seed_receipt(
            harness,
            clock=clock,
            receipt_id=instance_receipt_id,
            scope="instance",
            workspace_id=None,
            repository_id=None,
            principal_id=owner_id,
            required_role="instance_owner",
        )
        async with instance_rls_session(harness.app_factory, mode="instance_admin") as db:
            db.add(
                OperationReceiptModel(
                    id=foreign_receipt_id,
                    scope="workspace",
                    workspace_id=other_ws_id,
                    repository_id=None,
                    principal_id=owner_id,
                    required_role="maintainer",
                    operation_kind="task_job.cancel",
                    resource_id=new_uuid7(now=clock()),
                    state="running",
                    correlation_id="corr-pand46-cancel",
                    status_url=f"/api/v1/operations/{foreign_receipt_id}",
                    logical_effect_key=f"pand46:{foreign_receipt_id}",
                    created_at=clock(),
                    updated_at=clock(),
                )
            )
        _ = repo_id
        async with httpx.AsyncClient(
            transport=harness.transport,
            base_url=_SUPPORT.PUBLIC_BASE_URL,
            headers={"Authorization": f"Bearer {raw_token}"},
        ) as api_client:
            cancel_instance = await api_client.post(
                f"/api/v1/operations/{instance_receipt_id}/cancel",
                json={"reason": "pand46 cancel probe reason"},
            )
            assert cancel_instance.status_code == 404, cancel_instance.text
            assert cancel_instance.json()["code"] == "operation_not_found"
            cancel_foreign = await api_client.post(
                f"/api/v1/operations/{foreign_receipt_id}/cancel",
                json={"reason": "pand46 cancel probe reason"},
            )
            assert cancel_foreign.status_code == 404, cancel_foreign.text
            assert cancel_foreign.json()["code"] == "operation_not_found"
            get_instance = await api_client.get(f"/api/v1/operations/{instance_receipt_id}")
            assert get_instance.status_code == 404, get_instance.text
    finally:
        await harness.app_engine.dispose()
