"""PAND-30 (S2B) PostgreSQL 16 retention evidence.

Migration 0027 ``legal_hold`` reversibility (including the held-row
downgrade guard), RetentionPurgeWorker expiry sweeps for report exports,
webhook inbox, sessions, OIDC transactions and support bundles, and
legal-hold enforcement across artifact purge and physical blob deletion.
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from py_contracts.crypto import MasterKeyRing
from py_contracts.primitives import new_uuid7
from red2pr_control.core.errors import NotFoundError
from red2pr_control.db.base import (
    ArtifactBlobModel,
    ArtifactDeletionJobModel,
    ArtifactModel,
    OidcAuthTransactionModel,
    OidcProviderModel,
    ProviderConnectionModel,
    ReportExportModel,
    RepositoryModel,
    SessionModel,
    SupportBundleModel,
    UserModel,
    WebhookInboxModel,
    WorkspaceModel,
)
from red2pr_control.db.engine import (
    create_admin_engine,
    create_app_engine,
    create_session_factory,
    run_alembic_downgrade,
    run_alembic_upgrade,
)
from red2pr_control.db.rls import instance_rls_session, workspace_rls_session
from red2pr_control.operations.retention import RetentionPurgeWorker
from red2pr_control.triage_evidence.artifact_store import (
    LocalEncryptedArtifactStore,
    purge_expired_artifacts_in_tx,
)

_SUPPORT_PATH = Path(__file__).with_name("test_agents_and_state_machine.py")
_SPEC = importlib.util.spec_from_file_location("red2pr_pand30_test_support", _SUPPORT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_SUPPORT = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _SUPPORT
_SPEC.loader.exec_module(_SUPPORT)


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


_LEGAL_HOLD_TABLES = (
    "artifact_blobs",
    "artifacts",
    "report_exports",
    "support_bundles",
    "webhook_inbox",
    "sessions",
    "oidc_auth_transactions",
)


def _now() -> datetime:
    return datetime.now(tz=UTC)


async def _seed_principal(
    factory: async_sessionmaker[AsyncSession], now: datetime
) -> tuple[str, str, str, str]:
    """Create owner user, workspace, provider connection and repository."""
    owner_id = new_uuid7(now=now)
    workspace_id = new_uuid7(now=now)
    connection_id = new_uuid7(now=now)
    repository_id = new_uuid7(now=now)
    async with instance_rls_session(factory, mode="instance_admin") as db:
        db.add(
            UserModel(
                id=owner_id,
                username=f"pand30-owner-{owner_id[-8:]}",
                email=None,
                display_name="PAND-30 owner",
                password_hash="argon2id$stub",
                is_instance_owner=True,
                status="active",
                mfa_enabled=False,
                grant_epoch=1,
                version=1,
                created_at=now,
                updated_at=now,
            )
        )
        await db.flush()
        db.add(
            WorkspaceModel(
                id=workspace_id,
                name="PAND-30 retention workspace",
                slug=f"pand30-{workspace_id[:8]}",
                status="active",
                paused=False,
                version=1,
                created_at=now,
                updated_at=now,
            )
        )
    async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
        db.add(
            ProviderConnectionModel(
                id=connection_id,
                workspace_id=workspace_id,
                provider="github",
                display_name="GH",
                base_url="https://api.github.com",
                status="ready",
                auth_mode="github_app",
                capabilities_json={},
                granted_permissions_json={},
                version=1,
                created_at=now,
                updated_at=now,
            )
        )
        await db.flush()
        db.add(
            RepositoryModel(
                id=repository_id,
                workspace_id=workspace_id,
                provider_connection_id=connection_id,
                external_repo_id=f"ext-{repository_id[:8]}",
                name=f"acme/{repository_id[:8]}",
                default_branch="main",
                visibility="private",
                mode="monitor",
                paused=False,
                active=True,
                archived=False,
                is_fork=False,
                policy_revision=1,
                tags_json=[],
                workflow_hazard_status="clean",
                workflow_hazards_json=[],
                auto_repair_blocked=False,
                version=1,
                created_at=now,
                updated_at=now,
            )
        )
    return owner_id, workspace_id, connection_id, repository_id


@pytest.mark.asyncio
async def test_migration_0027_legal_hold_reversible_and_guards_held_rows(
    migrated_db: PgTestUrls,
) -> None:
    admin_engine = create_admin_engine(migrated_db.admin_url)
    factory = create_session_factory(admin_engine)
    now = _now()
    user_id = new_uuid7(now=now)
    session_id = new_uuid7(now=now)
    try:
        async with factory() as db, db.begin():
            revision = await db.scalar(text("SELECT version_num FROM public.alembic_version"))
            assert revision == "0027_retention_legal_hold"
            row = (
                await db.execute(
                    text(
                        "SELECT parent_revision, phase, compatible_min_app_version, reversible "
                        "FROM public.schema_migrations WHERE revision = '0027_retention_legal_hold'"
                    )
                )
            ).one()
            assert row == ("0026_api_rate_limit_actions", "expand", "0.1.0", True)
            for table in _LEGAL_HOLD_TABLES:
                column = (
                    await db.execute(
                        text(
                            "SELECT is_nullable, column_default FROM information_schema.columns "
                            "WHERE table_schema = 'public' AND table_name = :table "
                            "AND column_name = 'legal_hold'"
                        ),
                        {"table": table},
                    )
                ).one_or_none()
                assert column is not None, table
                assert column[0] == "NO", table
                assert "false" in str(column[1]).lower(), table
            db.add(
                UserModel(
                    id=user_id,
                    username=f"pand30-migration-{user_id[-8:]}",
                    email=None,
                    display_name="PAND-30 migration",
                    password_hash="argon2id$stub",
                    is_instance_owner=False,
                    status="active",
                    mfa_enabled=False,
                    grant_epoch=1,
                    version=1,
                    created_at=now,
                    updated_at=now,
                )
            )
            await db.flush()
            db.add(
                SessionModel(
                    id=session_id,
                    user_id=user_id,
                    token_hash=hashlib.sha256(b"pand30-session").hexdigest(),
                    csrf_secret_hash=hashlib.sha256(b"pand30-csrf").hexdigest(),
                    auth_strength="password",
                    step_up_at=None,
                    grant_epoch=1,
                    recovery_epoch=1,
                    last_seen_at=now,
                    idle_expires_at=now + timedelta(hours=1),
                    expires_at=now + timedelta(hours=2),
                    client_ip=None,
                    user_agent=None,
                    revoked_at=None,
                    revoke_reason=None,
                    version=1,
                    created_at=now,
                    updated_at=now,
                )
            )
            await db.flush()
            updated = await db.execute(
                text("UPDATE public.sessions SET legal_hold = true WHERE id = :id"),
                {"id": session_id},
            )
            assert updated.rowcount == 1
        # Downgrade must fail closed while any row is under legal hold.
        with pytest.raises(RuntimeError, match="legal hold"):
            run_alembic_downgrade(migrated_db.admin_url, "0026_api_rate_limit_actions")
        async with factory() as db, db.begin():
            await db.execute(
                text("UPDATE public.sessions SET legal_hold = false WHERE id = :id"),
                {"id": session_id},
            )
        run_alembic_downgrade(migrated_db.admin_url, "0026_api_rate_limit_actions")
        async with factory() as db, db.begin():
            revision = await db.scalar(text("SELECT version_num FROM public.alembic_version"))
            assert revision == "0026_api_rate_limit_actions"
            dropped = (
                await db.execute(
                    text(
                        "SELECT count(*) FROM information_schema.columns "
                        "WHERE table_schema = 'public' AND table_name = 'sessions' "
                        "AND column_name = 'legal_hold'"
                    )
                )
            ).scalar_one()
            assert dropped == 0
        run_alembic_upgrade(migrated_db.admin_url, "head")
        async with factory() as db, db.begin():
            revision = await db.scalar(text("SELECT version_num FROM public.alembic_version"))
            assert revision == "0027_retention_legal_hold"
            held = await db.scalar(
                text("SELECT legal_hold FROM public.sessions WHERE id = :id"), {"id": session_id}
            )
            assert held is False
    finally:
        await admin_engine.dispose()


def _digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


@pytest.mark.asyncio
async def test_retention_sweeps_delete_expired_unheld_rows_only(
    migrated_db: PgTestUrls,
) -> None:
    app_engine = create_app_engine(migrated_db.app_url, pool_size=2, max_overflow=0)
    factory = create_session_factory(app_engine)
    now = _now()
    past = now - timedelta(days=1)
    future = now + timedelta(days=1)
    owner_id = workspace_id = repository_id = ""
    provider_id = "pand30-oidc-provider"
    try:
        owner_id, workspace_id, connection_id, repository_id = await _seed_principal(factory, now)
        async with instance_rls_session(factory, mode="instance_admin") as db:
            db.add(
                OidcProviderModel(
                    id=provider_id,
                    issuer="https://idp.example.invalid/pand30",
                    client_id="pand30-client",
                    client_secret_ref="pand30-secret-ref",
                    authorization_endpoint="https://idp.example.invalid/authorize",
                    token_endpoint="https://idp.example.invalid/token",
                    jwks_uri="https://idp.example.invalid/jwks",
                    created_at=now,
                    updated_at=now,
                )
            )
        async with instance_rls_session(factory, mode="instance_admin") as db:
            for label, expires_at, hold in (
                ("expired", past, False),
                ("held", past, True),
                ("fresh", future, False),
            ):
                db.add(
                    SessionModel(
                        id=new_uuid7(now=now),
                        user_id=owner_id,
                        token_hash=_digest(f"pand30-session-{label}"),
                        csrf_secret_hash=_digest(f"pand30-csrf-{label}"),
                        auth_strength="password",
                        step_up_at=None,
                        grant_epoch=1,
                        recovery_epoch=1,
                        last_seen_at=now,
                        idle_expires_at=expires_at,
                        expires_at=expires_at,
                        client_ip=None,
                        user_agent=None,
                        revoked_at=None,
                        revoke_reason=None,
                        version=1,
                        legal_hold=hold,
                        created_at=now,
                        updated_at=now,
                    )
                )
                db.add(
                    OidcAuthTransactionModel(
                        id=new_uuid7(now=now),
                        provider_id=provider_id,
                        state_hash=_digest(f"pand30-oidc-{label}"),
                        nonce=f"pand30-nonce-{label}",
                        verifier_ciphertext="pand30-verifier-ciphertext",
                        browser_binding_hash=_digest(f"pand30-binding-{label}"),
                        expires_at=expires_at,
                        consumed_at=None,
                        legal_hold=hold,
                        created_at=now,
                    )
                )
                db.add(
                    SupportBundleModel(
                        id=new_uuid7(now=now),
                        actor_user_id=owner_id,
                        correlation_id=f"pand30-bundle-{label}",
                        manifest_digest=_digest(f"pand30-manifest-{label}"),
                        file_ids_json=[],
                        bundle_key=_digest(f"pand30-bundle-key-{label}"),
                        file_count=1,
                        size_bytes=0,
                        created_at=now,
                        expires_at=expires_at,
                        legal_hold=hold,
                        version=1,
                    )
                )
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            for label, expires_at, hold in (
                ("expired", past, False),
                ("held", past, True),
                ("fresh", future, False),
            ):
                db.add(
                    ReportExportModel(
                        id=new_uuid7(now=now),
                        workspace_id=workspace_id,
                        created_by_user_id=owner_id,
                        created_by_role="admin",
                        kind="audit",
                        format="csv",
                        range_start=now - timedelta(days=2),
                        range_end=now,
                        repository_ids_json=[],
                        scope_digest=_digest(f"pand30-scope-{label}"),
                        storage_ref=f"local://v1/{workspace_id}/exports/{label}.enc",
                        digest=_digest(f"pand30-export-{label}"),
                        size_bytes=1,
                        idempotency_key=f"pand30-export-{label}",
                        request_digest=_digest(f"pand30-request-{label}"),
                        expires_at=expires_at,
                        legal_hold=hold,
                        created_at=expires_at - timedelta(days=1),
                    )
                )
            for label, retention_until, status, hold in (
                ("expired", past, "normalized", False),
                ("held", past, "normalized", True),
                ("inflight", past, "received", False),
                ("fresh", future, "normalized", False),
            ):
                db.add(
                    WebhookInboxModel(
                        id=new_uuid7(now=now),
                        workspace_id=workspace_id,
                        connection_id=connection_id,
                        repository_id=repository_id,
                        provider="github",
                        source="webhook",
                        event_type="push",
                        provider_delivery_id=f"pand30-delivery-{label}",
                        payload_digest=_digest(f"pand30-payload-{label}"),
                        signature_valid=True,
                        provider_run_id=None,
                        attempt_key=None,
                        head_sha=None,
                        status=status,
                        disposition_reason=None,
                        sanitized_headers_json={},
                        normalized_summary_json={},
                        trigger_id=None,
                        correlation_id=f"pand30-webhook-{label}",
                        received_at=now - timedelta(days=91),
                        processed_at=None,
                        retention_until=retention_until,
                        legal_hold=hold,
                        version=1,
                        created_at=now,
                        updated_at=now,
                    )
                )

        worker = RetentionPurgeWorker(session_factory=factory, store=None)
        workspace_counts = await worker.purge_expired_workspace_rows(
            workspace_id=workspace_id, now=now
        )
        assert workspace_counts == {"report_exports": 1, "webhook_inbox": 1}
        instance_counts = await worker.purge_expired_instance_rows(now=now)
        assert instance_counts == {
            "sessions": 1,
            "oidc_auth_transactions": 1,
            "support_bundles": 1,
        }

        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            export_keys = set(
                await db.scalars(
                    select(ReportExportModel.idempotency_key).where(
                        ReportExportModel.workspace_id == workspace_id
                    )
                )
            )
            assert export_keys == {"pand30-export-held", "pand30-export-fresh"}
            delivery_labels = {
                row.removeprefix("pand30-delivery-")
                for row in await db.scalars(
                    select(WebhookInboxModel.provider_delivery_id).where(
                        WebhookInboxModel.workspace_id == workspace_id
                    )
                )
            }
            assert delivery_labels == {"held", "inflight", "fresh"}
        async with instance_rls_session(factory, mode="instance_admin") as db:
            session_hashes = set(
                await db.scalars(
                    select(SessionModel.token_hash).where(SessionModel.user_id == owner_id)
                )
            )
            assert session_hashes == {
                _digest("pand30-session-held"),
                _digest("pand30-session-fresh"),
            }
            oidc_states = set(
                await db.scalars(
                    select(OidcAuthTransactionModel.state_hash).where(
                        OidcAuthTransactionModel.provider_id == provider_id
                    )
                )
            )
            assert oidc_states == {
                _digest("pand30-oidc-held"),
                _digest("pand30-oidc-fresh"),
            }
            bundle_digests = set(
                await db.scalars(
                    select(SupportBundleModel.manifest_digest).where(
                        SupportBundleModel.actor_user_id == owner_id
                    )
                )
            )
            assert bundle_digests == {
                _digest("pand30-manifest-held"),
                _digest("pand30-manifest-fresh"),
            }
    finally:
        # Clear held seed rows so the next test's downgrade-to-base fixture
        # passes the 0027 legal-hold downgrade guard.
        if owner_id:
            async with instance_rls_session(factory, mode="instance_admin") as db:
                await db.execute(
                    text("DELETE FROM public.sessions WHERE user_id = :owner"),
                    {"owner": owner_id},
                )
                await db.execute(
                    text("DELETE FROM public.oidc_auth_transactions WHERE provider_id = :pid"),
                    {"pid": provider_id},
                )
                await db.execute(
                    text("DELETE FROM public.support_bundles WHERE actor_user_id = :owner"),
                    {"owner": owner_id},
                )
        if workspace_id:
            async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
                await db.execute(
                    text("DELETE FROM public.report_exports WHERE workspace_id = :ws"),
                    {"ws": workspace_id},
                )
                await db.execute(
                    text("DELETE FROM public.webhook_inbox WHERE workspace_id = :ws"),
                    {"ws": workspace_id},
                )
        await app_engine.dispose()


@pytest.mark.asyncio
async def test_legal_hold_blocks_artifact_purge_and_physical_delete(
    migrated_db: PgTestUrls,
    tmp_path: Path,
) -> None:
    app_engine = create_app_engine(migrated_db.app_url, pool_size=2, max_overflow=0)
    factory = create_session_factory(app_engine)
    now = _now()
    plaintext = b"pand30 legal hold evidence bytes"
    digest = hashlib.sha256(plaintext).hexdigest()
    store = LocalEncryptedArtifactStore(
        root_dir=tmp_path / "pand30-store",
        key_ring=MasterKeyRing(active_version=1, keys={1: b"k" * 32}),
    )
    try:
        _owner_id, workspace_id, _conn_id, repository_id = await _seed_principal(factory, now)
        stage = await store.stage_upload(
            workspace_id=workspace_id, plaintext=plaintext, expected_digest=digest, now=now
        )
        await store.verify_staged(stage)
        storage_ref = await store.finalize_staged(stage)
        blob_id = new_uuid7(now=now)
        artifact_id = new_uuid7(now=now)
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            db.add(
                ArtifactBlobModel(
                    id=blob_id,
                    workspace_id=workspace_id,
                    digest=digest,
                    size_bytes=len(plaintext),
                    storage_backend="local_encrypted",
                    storage_ref=storage_ref,
                    staged_ref=None,
                    blob_state="finalized",
                    kek_version=1,
                    aad_digest=_digest("pand30-aad"),
                    quarantine_reason=None,
                    verified_at=now,
                    finalized_at=now,
                    legal_hold=True,
                    version=1,
                    created_at=now,
                    updated_at=now,
                )
            )
            await db.flush()
            db.add(
                ArtifactModel(
                    id=artifact_id,
                    workspace_id=workspace_id,
                    repository_id=repository_id,
                    run_id=None,
                    job_id=None,
                    blob_id=blob_id,
                    manifest_id=None,
                    external_artifact_id=None,
                    name="pand30-evidence.bin",
                    kind="ci_artifact_archive",
                    mime="application/octet-stream",
                    size_bytes=len(plaintext),
                    digest=digest,
                    storage_ref=storage_ref,
                    retention_until=now - timedelta(days=1),
                    access_class="workspace_internal",
                    lifecycle_state="finalized",
                    extracted_file_count=None,
                    purge_reason=None,
                    legal_hold=True,
                    version=1,
                    created_at=now,
                    updated_at=now,
                )
            )

        worker = RetentionPurgeWorker(session_factory=factory, store=store)
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            purged_while_held = await purge_expired_artifacts_in_tx(
                db, store=store, workspace_id=workspace_id, now=now
            )
            assert purged_while_held == 0
            job = await db.scalar(
                select(ArtifactDeletionJobModel).where(
                    ArtifactDeletionJobModel.workspace_id == workspace_id
                )
            )
            assert job is None
            artifact_row = await db.get(ArtifactModel, artifact_id)
            assert artifact_row is not None
            assert artifact_row.lifecycle_state == "finalized"

        # Release holds: purge enqueues the durable job, but re-holding the
        # blob before physical deletion must still protect the object.
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            await db.execute(
                text("UPDATE public.artifacts SET legal_hold = false WHERE id = :id"),
                {"id": artifact_id},
            )
            await db.execute(
                text("UPDATE public.artifact_blobs SET legal_hold = false WHERE id = :id"),
                {"id": blob_id},
            )
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            assert (
                await purge_expired_artifacts_in_tx(
                    db, store=store, workspace_id=workspace_id, now=now
                )
                == 1
            )
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            await db.execute(
                text("UPDATE public.artifact_blobs SET legal_hold = true WHERE id = :id"),
                {"id": blob_id},
            )
        assert await worker.process_one(workspace_id=workspace_id, now=now)
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            held_job = await db.scalar(
                select(ArtifactDeletionJobModel).where(
                    ArtifactDeletionJobModel.workspace_id == workspace_id
                )
            )
            assert held_job is not None
            assert held_job.state == "pending"
            assert held_job.error_code == "legal_hold"
            blob_row = await db.get(ArtifactBlobModel, blob_id)
            assert blob_row is not None
            assert blob_row.blob_state == "finalized"
        assert (
            await store.read_verified(
                workspace_id=workspace_id, storage_ref=storage_ref, expected_digest=digest
            )
            == plaintext
        )

        # Clearing the hold lets the retried job delete the physical object.
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            await db.execute(
                text("UPDATE public.artifact_blobs SET legal_hold = false WHERE id = :id"),
                {"id": blob_id},
            )
        later = now + timedelta(minutes=20)
        assert await worker.process_one(workspace_id=workspace_id, now=later)
        with pytest.raises(NotFoundError):
            await store.read_verified(
                workspace_id=workspace_id, storage_ref=storage_ref, expected_digest=digest
            )
    finally:
        await app_engine.dispose()
