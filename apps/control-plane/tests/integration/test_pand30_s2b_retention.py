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
from typing import Any, Protocol, cast

import pytest
from sqlalchemy import select, text
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from py_contracts.crypto import MasterKeyRing
from py_contracts.primitives import new_uuid7
from red2pr_control.core.errors import NotFoundError
from red2pr_control.db.base import (
    ArtifactBlobModel,
    ArtifactDeletionJobModel,
    ArtifactModel,
    AuditLogModel,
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
            assert revision == "0030_record_run_trigger_function"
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
            updated = cast(
                CursorResult[Any],
                await db.execute(
                    text("UPDATE public.sessions SET legal_hold = true WHERE id = :id"),
                    {"id": session_id},
                ),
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
            assert revision == "0030_record_run_trigger_function"
            held = await db.scalar(
                text("SELECT legal_hold FROM public.sessions WHERE id = :id"), {"id": session_id}
            )
            assert held is False

        # Per-table guard proof (review optional): one held row in each
        # remaining table must independently block the 0027 downgrade.
        guard_owner, guard_ws, guard_conn, guard_repo = await _seed_principal(factory, now)
        guard_provider = "pand30-guard-oidc-provider"
        async with instance_rls_session(factory, mode="instance_admin") as db:
            db.add(
                OidcProviderModel(
                    id=guard_provider,
                    issuer="https://idp.example.invalid/pand30-guard",
                    client_id="pand30-guard-client",
                    client_secret_ref="pand30-guard-secret-ref",
                    authorization_endpoint="https://idp.example.invalid/authorize",
                    token_endpoint="https://idp.example.invalid/token",
                    jwks_uri="https://idp.example.invalid/jwks",
                    created_at=now,
                    updated_at=now,
                )
            )
        guard_blob_id = new_uuid7(now=now)
        past = now - timedelta(days=1)
        held_inserts: list[tuple[str, Any]] = []
        async with workspace_rls_session(factory, workspace_id=guard_ws) as db:
            blob = ArtifactBlobModel(
                id=guard_blob_id,
                workspace_id=guard_ws,
                digest=_digest("pand30-guard-blob"),
                size_bytes=1,
                storage_backend="local_encrypted",
                storage_ref=f"local://v1/{guard_ws}/blobs/guard.enc",
                staged_ref=None,
                blob_state="finalized",
                kek_version=1,
                aad_digest=_digest("pand30-guard-aad"),
                quarantine_reason=None,
                verified_at=now,
                finalized_at=now,
                legal_hold=True,
                version=1,
                created_at=now,
                updated_at=now,
            )
            db.add(blob)
            await db.flush()
            held_inserts.append(("artifact_blobs", blob))
            artifact = ArtifactModel(
                id=new_uuid7(now=now),
                workspace_id=guard_ws,
                repository_id=guard_repo,
                run_id=None,
                job_id=None,
                blob_id=guard_blob_id,
                manifest_id=None,
                external_artifact_id=None,
                name="guard.bin",
                kind="ci_artifact_archive",
                mime="application/octet-stream",
                size_bytes=1,
                digest=_digest("pand30-guard-artifact"),
                storage_ref=f"local://v1/{guard_ws}/blobs/guard.enc",
                retention_until=past,
                access_class="workspace_internal",
                lifecycle_state="finalized",
                extracted_file_count=None,
                purge_reason=None,
                legal_hold=True,
                version=1,
                created_at=now,
                updated_at=now,
            )
            db.add(artifact)
            held_inserts.append(("artifacts", artifact))
            export = ReportExportModel(
                id=new_uuid7(now=now),
                workspace_id=guard_ws,
                created_by_user_id=guard_owner,
                created_by_role="admin",
                kind="audit",
                format="csv",
                range_start=past - timedelta(days=1),
                range_end=past,
                repository_ids_json=[],
                scope_digest=_digest("pand30-guard-scope"),
                storage_ref=f"local://v1/{guard_ws}/exports/guard.enc",
                digest=_digest("pand30-guard-export"),
                size_bytes=1,
                idempotency_key="pand30-guard-export",
                request_digest=_digest("pand30-guard-request"),
                expires_at=past + timedelta(days=2),
                legal_hold=True,
                created_at=past,
            )
            db.add(export)
            held_inserts.append(("report_exports", export))
            inbox = WebhookInboxModel(
                id=new_uuid7(now=now),
                workspace_id=guard_ws,
                connection_id=guard_conn,
                repository_id=guard_repo,
                provider="github",
                source="webhook",
                event_type="push",
                provider_delivery_id="pand30-guard-delivery",
                payload_digest=_digest("pand30-guard-payload"),
                signature_valid=True,
                provider_run_id=None,
                attempt_key=None,
                head_sha=None,
                status="normalized",
                disposition_reason=None,
                sanitized_headers_json={},
                normalized_summary_json={},
                trigger_id=None,
                correlation_id="pand30-guard-webhook",
                received_at=now,
                processed_at=now,
                retention_until=past + timedelta(days=90),
                legal_hold=True,
                version=1,
                created_at=now,
                updated_at=now,
            )
            db.add(inbox)
            held_inserts.append(("webhook_inbox", inbox))
        async with instance_rls_session(factory, mode="instance_admin") as db:
            bundle = SupportBundleModel(
                id=new_uuid7(now=now),
                actor_user_id=guard_owner,
                correlation_id="pand30-guard-bundle",
                manifest_digest=_digest("pand30-guard-manifest"),
                file_ids_json=[],
                bundle_key=_digest("pand30-guard-bundle-key"),
                file_count=1,
                size_bytes=1,
                created_at=now,
                expires_at=now + timedelta(hours=1),
                legal_hold=True,
                version=1,
            )
            db.add(bundle)
            held_inserts.append(("support_bundles", bundle))
            txn = OidcAuthTransactionModel(
                id=new_uuid7(now=now),
                provider_id=guard_provider,
                state_hash=_digest("pand30-guard-oidc-state"),
                nonce="pand30-guard-nonce",
                verifier_ciphertext="pand30-guard-verifier",
                browser_binding_hash=_digest("pand30-guard-binding"),
                expires_at=now + timedelta(minutes=10),
                consumed_at=None,
                legal_hold=True,
                created_at=now,
            )
            db.add(txn)
            held_inserts.append(("oidc_auth_transactions", txn))
        assert {name for name, _row in held_inserts} == {
            "artifact_blobs",
            "artifacts",
            "report_exports",
            "support_bundles",
            "webhook_inbox",
            "oidc_auth_transactions",
        }
        # All six held at once blocks; then each row alone must block too.
        with pytest.raises(RuntimeError, match="legal hold"):
            run_alembic_downgrade(migrated_db.admin_url, "0026_api_rate_limit_actions")
        for _name, row in held_inserts:
            async with factory() as db, db.begin():
                _row_table = type(row).__tablename__
                await db.execute(
                    text(f"UPDATE public.{_row_table} SET legal_hold = true WHERE id = :id"),  # noqa: S608
                    {"id": row.id},
                )
                await db.execute(
                    text("UPDATE public.sessions SET legal_hold = false WHERE id = :id"),
                    {"id": session_id},
                )
                for _other_name, other_row in held_inserts:
                    if other_row is row:
                        continue
                    model_cls = type(other_row)
                    table = model_cls.__tablename__
                    await db.execute(
                        text(f"UPDATE public.{table} SET legal_hold = false WHERE id = :id"),  # noqa: S608
                        {"id": other_row.id},
                    )
            with pytest.raises(RuntimeError, match="legal hold"):
                run_alembic_downgrade(migrated_db.admin_url, "0026_api_rate_limit_actions")
            async with factory() as db, db.begin():
                model_cls = type(row)
                table_name = model_cls.__tablename__
                await db.execute(
                    text(f"UPDATE public.{table_name} SET legal_hold = false WHERE id = :id"),  # noqa: S608
                    {"id": row.id},
                )
        run_alembic_downgrade(migrated_db.admin_url, "0026_api_rate_limit_actions")
        run_alembic_upgrade(migrated_db.admin_url, "head")
    finally:
        await admin_engine.dispose()


def _digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


@pytest.mark.asyncio
async def test_retention_sweeps_delete_expired_unheld_rows_only(
    migrated_db: PgTestUrls,
    tmp_path: Path,
) -> None:
    """
    @covers T-NFR-07
    """
    app_engine = create_app_engine(migrated_db.app_url, pool_size=2, max_overflow=0)
    factory = create_session_factory(app_engine)
    store = LocalEncryptedArtifactStore(
        root_dir=tmp_path / "pand30-sweeps-store",
        key_ring=MasterKeyRing(active_version=1, keys={1: b"k" * 32}),
    )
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
                ("reconciling", past, "reconcile_pending", False),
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

        worker = RetentionPurgeWorker(session_factory=factory, store=store)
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
            assert delivery_labels == {"held", "inflight", "reconciling", "fresh"}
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


async def _seed_finalized_blob(
    factory: async_sessionmaker[AsyncSession],
    store: LocalEncryptedArtifactStore,
    *,
    workspace_id: str,
    repository_id: str,
    now: datetime,
    plaintext: bytes,
    blob_hold: bool,
    artifact_hold: bool,
) -> tuple[str, str, str, str]:
    """Stage a real finalized blob plus its artifact row; return ids/refs."""
    digest = hashlib.sha256(plaintext).hexdigest()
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
                aad_digest=_digest(f"pand30-aad-{blob_id}"),
                quarantine_reason=None,
                verified_at=now,
                finalized_at=now,
                legal_hold=blob_hold,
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
                name="pand30-review-evidence.bin",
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
                legal_hold=artifact_hold,
                version=1,
                created_at=now,
                updated_at=now,
            )
        )
    return blob_id, artifact_id, storage_ref, digest


@pytest.mark.asyncio
async def test_split_hold_artifact_unheld_blob_held_does_not_leak(
    migrated_db: PgTestUrls,
    tmp_path: Path,
) -> None:
    """Code Reviewer Required 1: artifact unheld + blob held must not transition."""
    app_engine = create_app_engine(migrated_db.app_url, pool_size=2, max_overflow=0)
    factory = create_session_factory(app_engine)
    now = _now()
    store = LocalEncryptedArtifactStore(
        root_dir=tmp_path / "pand30-split-store",
        key_ring=MasterKeyRing(active_version=1, keys={1: b"k" * 32}),
    )
    try:
        _owner, workspace_id, _conn, repository_id = await _seed_principal(factory, now)
        plaintext = b"pand30 split hold bytes"
        blob_id, artifact_id, storage_ref, digest = await _seed_finalized_blob(
            factory,
            store,
            workspace_id=workspace_id,
            repository_id=repository_id,
            now=now,
            plaintext=plaintext,
            blob_hold=True,
            artifact_hold=False,
        )
        worker = RetentionPurgeWorker(session_factory=factory, store=store)
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            purged = await purge_expired_artifacts_in_tx(
                db, store=store, workspace_id=workspace_id, now=now
            )
            assert purged == 0
            artifact_row = await db.get(ArtifactModel, artifact_id)
            assert artifact_row is not None
            assert artifact_row.lifecycle_state == "finalized"
            job = await db.scalar(
                select(ArtifactDeletionJobModel).where(
                    ArtifactDeletionJobModel.workspace_id == workspace_id
                )
            )
            assert job is None
            # Second cycle must not emit a second hold-blocked audit entry:
            # the per-day bound is enforced by an EXISTS check, not by the
            # correlation id alone (re-review Required item).
            assert (
                await purge_expired_artifacts_in_tx(
                    db, store=store, workspace_id=workspace_id, now=now
                )
                == 0
            )
            hold_entries = list(
                (
                    await db.scalars(
                        select(AuditLogModel.id).where(
                            AuditLogModel.workspace_id == workspace_id,
                            AuditLogModel.action == "artifact.retention.legal_hold_blocked",
                        )
                    )
                ).all()
            )
            assert len(hold_entries) == 1
        assert (
            await store.read_verified(
                workspace_id=workspace_id, storage_ref=storage_ref, expected_digest=digest
            )
            == plaintext
        )
        # Clearing only the blob hold must now purge + physically delete.
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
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
        assert await worker.process_one(workspace_id=workspace_id, now=now)
        with pytest.raises(NotFoundError):
            await store.read_verified(
                workspace_id=workspace_id, storage_ref=storage_ref, expected_digest=digest
            )
    finally:
        await app_engine.dispose()


@pytest.mark.asyncio
async def test_artifact_hold_placed_after_enqueue_blocks_claim(
    migrated_db: PgTestUrls,
    tmp_path: Path,
) -> None:
    """Security F1 related gap: artifact-level hold at claim time blocks deletion."""
    app_engine = create_app_engine(migrated_db.app_url, pool_size=2, max_overflow=0)
    factory = create_session_factory(app_engine)
    now = _now()
    store = LocalEncryptedArtifactStore(
        root_dir=tmp_path / "pand30-artifact-hold-store",
        key_ring=MasterKeyRing(active_version=1, keys={1: b"k" * 32}),
    )
    try:
        _owner, workspace_id, _conn, repository_id = await _seed_principal(factory, now)
        plaintext = b"pand30 artifact hold bytes"
        blob_id, artifact_id, storage_ref, digest = await _seed_finalized_blob(
            factory,
            store,
            workspace_id=workspace_id,
            repository_id=repository_id,
            now=now,
            plaintext=plaintext,
            blob_hold=False,
            artifact_hold=False,
        )
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            assert (
                await purge_expired_artifacts_in_tx(
                    db, store=store, workspace_id=workspace_id, now=now
                )
                == 1
            )
            await db.execute(
                text("UPDATE public.artifacts SET legal_hold = true WHERE id = :id"),
                {"id": artifact_id},
            )
        worker = RetentionPurgeWorker(session_factory=factory, store=store)
        assert await worker.process_one(workspace_id=workspace_id, now=now)
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            job = await db.scalar(
                select(ArtifactDeletionJobModel).where(
                    ArtifactDeletionJobModel.workspace_id == workspace_id
                )
            )
            assert job is not None
            assert job.state == "pending"
            assert job.error_code == "legal_hold"
            blob_row = await db.get(ArtifactBlobModel, blob_id)
            assert blob_row is not None
            assert blob_row.blob_state == "finalized"
        assert (
            await store.read_verified(
                workspace_id=workspace_id, storage_ref=storage_ref, expected_digest=digest
            )
            == plaintext
        )
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            await db.execute(
                text("UPDATE public.artifacts SET legal_hold = false WHERE id = :id"),
                {"id": artifact_id},
            )
        assert await worker.process_one(workspace_id=workspace_id, now=now + timedelta(minutes=20))
        with pytest.raises(NotFoundError):
            await store.read_verified(
                workspace_id=workspace_id, storage_ref=storage_ref, expected_digest=digest
            )
    finally:
        await app_engine.dispose()


class _HoldProbingStore:
    """Fails a concurrent hold attempt inside delete_blob, proving the lock."""

    def __init__(
        self,
        wrapped: LocalEncryptedArtifactStore,
        factory: async_sessionmaker[AsyncSession],
        *,
        workspace_id: str,
        blob_id: str,
    ) -> None:
        self._wrapped = wrapped
        self._factory = factory
        self._workspace_id = workspace_id
        self._blob_id = blob_id
        self.hold_blocked = False

    async def delete_blob(self, *, workspace_id: str, storage_ref: str) -> bool:
        async with workspace_rls_session(self._factory, workspace_id=self._workspace_id) as db:
            await db.execute(text("SET LOCAL lock_timeout = '200ms'"))
            try:
                await db.execute(
                    text("UPDATE public.artifact_blobs SET legal_hold = true WHERE id = :id"),
                    {"id": self._blob_id},
                )
            except Exception:
                self.hold_blocked = True
                await db.rollback()
        return await self._wrapped.delete_blob(workspace_id=workspace_id, storage_ref=storage_ref)

    def __getattr__(self, name: str) -> object:
        return getattr(self._wrapped, name)


@pytest.mark.asyncio
async def test_hold_during_delete_blocks_on_blob_lock(
    migrated_db: PgTestUrls,
    tmp_path: Path,
) -> None:
    """Security F1: a hold committed during delete_blob must not race the delete.

    The probing delete attempts to place a hold from a second session while
    the worker holds the blob row lock across the physical delete; the hold
    UPDATE must time out on the lock instead of committing mid-delete.
    """
    app_engine = create_app_engine(migrated_db.app_url, pool_size=5, max_overflow=0)
    factory = create_session_factory(app_engine)
    now = _now()
    store = LocalEncryptedArtifactStore(
        root_dir=tmp_path / "pand30-hold-race-store",
        key_ring=MasterKeyRing(active_version=1, keys={1: b"k" * 32}),
    )
    try:
        _owner, workspace_id, _conn, repository_id = await _seed_principal(factory, now)
        plaintext = b"pand30 hold race bytes"
        blob_id, _artifact_id, storage_ref, digest = await _seed_finalized_blob(
            factory,
            store,
            workspace_id=workspace_id,
            repository_id=repository_id,
            now=now,
            plaintext=plaintext,
            blob_hold=False,
            artifact_hold=False,
        )
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            assert (
                await purge_expired_artifacts_in_tx(
                    db, store=store, workspace_id=workspace_id, now=now
                )
                == 1
            )
        probe = _HoldProbingStore(store, factory, workspace_id=workspace_id, blob_id=blob_id)
        worker = RetentionPurgeWorker(session_factory=factory, store=probe)  # type: ignore[arg-type]
        assert await worker.process_one(workspace_id=workspace_id, now=now)
        assert probe.hold_blocked is True
        with pytest.raises(NotFoundError):
            await store.read_verified(
                workspace_id=workspace_id, storage_ref=storage_ref, expected_digest=digest
            )
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            blob_row = await db.get(ArtifactBlobModel, blob_id)
            assert blob_row is not None
            assert blob_row.blob_state == "purged"
            assert blob_row.legal_hold is False
    finally:
        await app_engine.dispose()


async def _stage_real_object(
    store: LocalEncryptedArtifactStore,
    *,
    workspace_id: str,
    plaintext: bytes,
    now: datetime,
) -> tuple[str, str]:
    digest = hashlib.sha256(plaintext).hexdigest()
    stage = await store.stage_upload(
        workspace_id=workspace_id, plaintext=plaintext, expected_digest=digest, now=now
    )
    await store.verify_staged(stage)
    return await store.finalize_staged(stage), digest


@pytest.mark.asyncio
async def test_export_and_bundle_sweeps_delete_real_bytes(
    migrated_db: PgTestUrls,
    tmp_path: Path,
) -> None:
    """Security F2: sweeps delete stored bytes with the row; held bytes survive.

    Without a configured store the export/bundle rows (and bytes) are kept.
    """
    app_engine = create_app_engine(migrated_db.app_url, pool_size=2, max_overflow=0)
    factory = create_session_factory(app_engine)
    now = _now()
    past = now - timedelta(days=1)
    store = LocalEncryptedArtifactStore(
        root_dir=tmp_path / "pand30-bytes-store",
        key_ring=MasterKeyRing(active_version=1, keys={1: b"k" * 32}),
    )
    owner_id = workspace_id = ""
    try:
        owner_id, workspace_id, _conn, _repo = await _seed_principal(factory, now)
        export_ref, _export_digest = await _stage_real_object(
            store, workspace_id=workspace_id, plaintext=b"pand30 export bytes", now=now
        )
        held_export_ref, _held_export_digest = await _stage_real_object(
            store, workspace_id=workspace_id, plaintext=b"pand30 held export", now=now
        )
        bundle_ref, bundle_digest = await _stage_real_object(
            store,
            workspace_id="instance-system",
            plaintext=b"pand30 bundle bytes",
            now=now,
        )
        held_bundle_ref, held_bundle_digest = await _stage_real_object(
            store,
            workspace_id="instance-system",
            plaintext=b"pand30 held bundle",
            now=now,
        )
        expired_export_id = new_uuid7(now=now)
        held_export_id = new_uuid7(now=now)
        expired_bundle_id = new_uuid7(now=now)
        held_bundle_id = new_uuid7(now=now)
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            for row_id, ref, hold, label in (
                (expired_export_id, export_ref, False, "bytes-expired"),
                (held_export_id, held_export_ref, True, "bytes-held"),
            ):
                db.add(
                    ReportExportModel(
                        id=row_id,
                        workspace_id=workspace_id,
                        created_by_user_id=owner_id,
                        created_by_role="admin",
                        kind="audit",
                        format="csv",
                        range_start=past - timedelta(days=1),
                        range_end=past,
                        repository_ids_json=[],
                        scope_digest=_digest(f"pand30-scope-{label}"),
                        storage_ref=ref,
                        digest=_digest(f"pand30-export-digest-{label}"),
                        size_bytes=1,
                        idempotency_key=f"pand30-{label}",
                        request_digest=_digest(f"pand30-request-{label}"),
                        expires_at=past,
                        legal_hold=hold,
                        created_at=past - timedelta(days=1),
                    )
                )
        async with instance_rls_session(factory, mode="instance_admin") as db:
            for row_id, key, hold, label in (
                (expired_bundle_id, bundle_digest, False, "bytes-expired"),
                (held_bundle_id, held_bundle_digest, True, "bytes-held"),
            ):
                db.add(
                    SupportBundleModel(
                        id=row_id,
                        actor_user_id=owner_id,
                        correlation_id=f"pand30-{label}",
                        manifest_digest=_digest(f"pand30-manifest-{label}"),
                        file_ids_json=[],
                        bundle_key=key,
                        file_count=1,
                        size_bytes=1,
                        created_at=past - timedelta(days=1),
                        expires_at=past,
                        legal_hold=hold,
                        version=1,
                    )
                )

        # Store-less worker must not orphan bytes: rows stay untouched.
        storeless = RetentionPurgeWorker(session_factory=factory, store=None)
        assert (await storeless.purge_expired_workspace_rows(workspace_id=workspace_id, now=now))[
            "report_exports"
        ] == 0
        assert (await storeless.purge_expired_instance_rows(now=now))["support_bundles"] == 0
        assert (
            await store.read_verified(
                workspace_id=workspace_id,
                storage_ref=export_ref,
                expected_digest=hashlib.sha256(b"pand30 export bytes").hexdigest(),
            )
            == b"pand30 export bytes"
        )

        worker = RetentionPurgeWorker(session_factory=factory, store=store)
        assert (await worker.purge_expired_workspace_rows(workspace_id=workspace_id, now=now))[
            "report_exports"
        ] == 1
        assert (await worker.purge_expired_instance_rows(now=now))["support_bundles"] == 1
        with pytest.raises(NotFoundError):
            await store.read_verified(
                workspace_id=workspace_id,
                storage_ref=export_ref,
                expected_digest=hashlib.sha256(b"pand30 export bytes").hexdigest(),
            )
        with pytest.raises(NotFoundError):
            await store.read_verified(
                workspace_id="instance-system",
                storage_ref=bundle_ref,
                expected_digest=bundle_digest,
            )
        assert (
            await store.read_verified(
                workspace_id=workspace_id,
                storage_ref=held_export_ref,
                expected_digest=hashlib.sha256(b"pand30 held export").hexdigest(),
            )
            == b"pand30 held export"
        )
        assert (
            await store.read_verified(
                workspace_id="instance-system",
                storage_ref=held_bundle_ref,
                expected_digest=held_bundle_digest,
            )
            == b"pand30 held bundle"
        )
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            assert await db.get(ReportExportModel, expired_export_id) is None
            assert await db.get(ReportExportModel, held_export_id) is not None
        async with instance_rls_session(factory, mode="instance_admin") as db:
            assert await db.get(SupportBundleModel, expired_bundle_id) is None
            assert await db.get(SupportBundleModel, held_bundle_id) is not None
    finally:
        # Remove held seed rows so the next test's downgrade-to-base fixture
        # passes the 0027 legal-hold downgrade guard.
        if owner_id:
            async with instance_rls_session(factory, mode="instance_admin") as db:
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
        await app_engine.dispose()
