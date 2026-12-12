"""Deferred audit chaining tests (ADR-059, NFR-03, SEC-037).

Verifies the batched staging/drain design that keeps the global hash-chain
advisory lock off latency-critical ingest paths:
- staged entries are durable in ``audit_pending`` inside the caller's
  transaction and invisible to ``audit_log`` until drained;
- draining under ``audit_verifier`` scope chains them contiguously with
  synchronous appends and preserves full ``verify_audit_chain`` proofs;
- tampering with a staged row is detected by content digest at drain time;
- draining under non-verifier scope is a no-op (staging visibility rules).
"""

from __future__ import annotations

import os
import sys
import tempfile
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse, urlunparse

import pgserver
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import func, select, text

if sys.platform == "win32":
    import asyncio

    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

from py_contracts.crypto import KeyRing, export_ed25519_public_key_record
from py_contracts.primitives import new_uuid7
from red2pr_control.analytics_audit.audit_chain import (
    AuditIntegrityError,
    ExternalCheckpointStore,
    append_audit_entry,
    drain_audit_pending,
    drain_audit_pending_all,
    drain_audit_pending_standalone,
    stage_audit_entry,
    verify_audit_chain,
)
from red2pr_control.db.base import AuditLogModel, AuditPendingModel, WorkspaceModel
from red2pr_control.db.engine import (
    create_admin_engine,
    create_app_engine,
    create_session_factory,
    ensure_compatible_event_loop,
    run_alembic_downgrade,
    run_alembic_upgrade,
)
from red2pr_control.db.rls import instance_rls_session, workspace_rls_session

APP_ROLE_NAME = "red2pr_app"
APP_ROLE_PASSWORD = "red2pr_app_local_test_pw_01"


@dataclass(frozen=True)
class PgTestUrls:
    admin_url: str
    app_url: str


def _build_role_url(base_uri: str, *, username: str, password: str) -> str:
    parsed = urlparse(base_uri)
    host = parsed.hostname or "127.0.0.1"
    port_part = f":{parsed.port}" if parsed.port else ""
    netloc = f"{username}:{password}@{host}{port_part}"
    return urlunparse(
        (
            "postgresql+psycopg",
            netloc,
            parsed.path or "/postgres",
            parsed.params,
            parsed.query,
            parsed.fragment,
        )
    )


@pytest.fixture(scope="module")
def pg_urls() -> Iterator[PgTestUrls]:
    ensure_compatible_event_loop()
    external_admin = os.environ.get("RED2PR_TEST_ADMIN_DATABASE_URL")
    if external_admin:
        app_url = os.environ.get("RED2PR_TEST_APP_DATABASE_URL") or _build_role_url(
            external_admin,
            username=APP_ROLE_NAME,
            password=APP_ROLE_PASSWORD,
        )
        yield PgTestUrls(admin_url=external_admin, app_url=app_url)
        return
    with (
        tempfile.TemporaryDirectory(prefix="red2pr_deferred_audit_pg16_") as tmp_dir,
        pgserver.get_server(tmp_dir, cleanup_mode="delete") as server,
    ):
        raw_uri = server.get_uri()
        parsed = urlparse(raw_uri)
        admin_url = urlunparse(
            (
                "postgresql+psycopg",
                parsed.netloc,
                parsed.path,
                parsed.params,
                parsed.query,
                parsed.fragment,
            )
        )
        app_url = _build_role_url(raw_uri, username=APP_ROLE_NAME, password=APP_ROLE_PASSWORD)
        yield PgTestUrls(admin_url=admin_url, app_url=app_url)


@pytest.fixture
async def migrated_db(pg_urls: PgTestUrls) -> AsyncIterator[PgTestUrls]:
    run_alembic_downgrade(pg_urls.admin_url, "base", app_role_name=APP_ROLE_NAME)
    run_alembic_upgrade(
        pg_urls.admin_url,
        "head",
        app_role_name=APP_ROLE_NAME,
        app_role_password=APP_ROLE_PASSWORD,
    )
    yield pg_urls


def _keyring(now: datetime) -> KeyRing:
    signer_priv = Ed25519PrivateKey.generate()
    pub_rec = export_ed25519_public_key_record(
        private_key=signer_priv,
        key_id="deferred-audit-key-1",
        not_before=now - timedelta(hours=1),
    )
    return KeyRing([pub_rec])


async def _seed_workspace(app_factory: object, ws_id: str) -> None:
    async with instance_rls_session(app_factory, mode="instance_admin") as sess:  # type: ignore[arg-type]
        sess.add(WorkspaceModel(id=ws_id, name="Deferred WS", slug="deferred-ws", status="active"))


async def test_stage_then_drain_chains_contiguously_and_verifies(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    """Staged entries chain under audit_verifier; SEC-037 verification passes."""
    now = datetime.now(tz=UTC)
    ws_id = new_uuid7(now=now)
    app_engine = create_app_engine(migrated_db.app_url, pool_size=4, max_overflow=2)
    app_factory = create_session_factory(app_engine)
    ext_store = ExternalCheckpointStore(tmp_path / "ckpts")
    try:
        await _seed_workspace(app_factory, ws_id)

        # Stage two workspace entries + one instance (null workspace) entry.
        async with workspace_rls_session(app_factory, workspace_id=ws_id) as sess:
            staged_id = await stage_audit_entry(
                sess,
                workspace_id=ws_id,
                actor_type="service",
                actor_id="webhook:github",
                action="integration.webhook.ingested",
                target="webhook_inbox:probe-1",
                decision="allow",
                reason_code="run_failure_detected",
                correlation_id="corr-deferred-1",
                occurred_at=now,
            )
        async with workspace_rls_session(app_factory, workspace_id=ws_id) as sess:
            await stage_audit_entry(
                sess,
                workspace_id=ws_id,
                actor_type="system",
                actor_id="ingestor:webhook",
                action="integration.run_trigger.recorded",
                target="ci_run_trigger:probe-1",
                decision="allow",
                reason_code="run_failure_detected",
                correlation_id="corr-deferred-1",
                occurred_at=now + timedelta(milliseconds=1),
            )
        async with instance_rls_session(app_factory, mode="instance_admin") as sess:
            await stage_audit_entry(
                sess,
                workspace_id=None,
                actor_type="system",
                actor_id="runtime",
                action="runtime.cycle",
                target="system:runtime",
                decision="allow",
                reason_code="ok",
                correlation_id="corr-deferred-2",
                occurred_at=now + timedelta(milliseconds=2),
            )

        # Before drain: nothing chained yet, three rows staged.
        async with instance_rls_session(app_factory, mode="audit_verifier") as sess:
            assert await sess.scalar(select(func.count()).select_from(AuditLogModel)) == 0
            assert await sess.scalar(select(func.count()).select_from(AuditPendingModel)) == 3

        # Drain under workspace scope fails closed (verifier scope required).
        with pytest.raises(AuditIntegrityError) as scope_err:
            async with workspace_rls_session(app_factory, workspace_id=ws_id) as sess:
                await drain_audit_pending(sess)
        assert scope_err.value.code == "audit_pending_drain_scope"

        async with instance_rls_session(app_factory, mode="audit_verifier") as sess:
            assert await drain_audit_pending_all(sess) == 3
            assert await sess.scalar(select(func.count()).select_from(AuditPendingModel)) == 0
            chained_ids = list((await sess.scalars(select(AuditLogModel.id))).all())
            assert staged_id in chained_ids
            assert (
                await verify_audit_chain(sess, external_store=ext_store, keyring=_keyring(now)) == 3
            )
    finally:
        await app_engine.dispose()


async def test_stage_drain_interleaves_with_synchronous_appends(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    """Sync appends and drained batches form one contiguous chain."""
    now = datetime.now(tz=UTC)
    ws_id = new_uuid7(now=now)
    app_engine = create_app_engine(migrated_db.app_url, pool_size=4, max_overflow=2)
    app_factory = create_session_factory(app_engine)
    ext_store = ExternalCheckpointStore(tmp_path / "ckpts")
    try:
        await _seed_workspace(app_factory, ws_id)
        async with workspace_rls_session(app_factory, workspace_id=ws_id) as sess:
            await append_audit_entry(
                sess,
                workspace_id=ws_id,
                actor_type="user",
                actor_id="usr_1",
                action="policy.update",
                target="repo:1",
                decision="allow",
                reason_code="step_up_verified",
                correlation_id="corr-mixed-1",
                occurred_at=now,
            )
        async with workspace_rls_session(app_factory, workspace_id=ws_id) as sess:
            await stage_audit_entry(
                sess,
                workspace_id=ws_id,
                actor_type="service",
                actor_id="webhook:github",
                action="integration.webhook.ingested",
                target="webhook_inbox:probe-2",
                decision="allow",
                reason_code="ok",
                correlation_id="corr-mixed-2",
                occurred_at=now + timedelta(milliseconds=1),
            )
            await stage_audit_entry(
                sess,
                workspace_id=ws_id,
                actor_type="service",
                actor_id="webhook:github",
                action="integration.webhook.ingested",
                target="webhook_inbox:probe-3",
                decision="allow",
                reason_code="ok",
                correlation_id="corr-mixed-3",
                occurred_at=now + timedelta(milliseconds=2),
            )
        async with instance_rls_session(app_factory, mode="audit_verifier") as sess:
            assert await drain_audit_pending_all(sess) == 2
            assert (
                await verify_audit_chain(sess, external_store=ext_store, keyring=_keyring(now)) == 3
            )
        async with workspace_rls_session(app_factory, workspace_id=ws_id) as sess:
            await append_audit_entry(
                sess,
                workspace_id=ws_id,
                actor_type="user",
                actor_id="usr_1",
                action="policy.update",
                target="repo:2",
                decision="allow",
                reason_code="step_up_verified",
                correlation_id="corr-mixed-4",
                occurred_at=now + timedelta(milliseconds=3),
            )
        async with instance_rls_session(app_factory, mode="audit_verifier") as sess:
            assert (
                await verify_audit_chain(sess, external_store=ext_store, keyring=_keyring(now)) == 4
            )
    finally:
        await app_engine.dispose()


async def test_tampered_staged_row_fails_digest_at_drain(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    """SEC-037: forged staged content is refused before chaining."""
    now = datetime.now(tz=UTC)
    ws_id = new_uuid7(now=now)
    app_engine = create_app_engine(migrated_db.app_url, pool_size=4, max_overflow=2)
    app_factory = create_session_factory(app_engine)
    admin_engine = create_admin_engine(migrated_db.admin_url)
    try:
        await _seed_workspace(app_factory, ws_id)
        async with workspace_rls_session(app_factory, workspace_id=ws_id) as sess:
            await stage_audit_entry(
                sess,
                workspace_id=ws_id,
                actor_type="service",
                actor_id="webhook:github",
                action="integration.webhook.ingested",
                target="webhook_inbox:probe-tamper",
                decision="allow",
                reason_code="ok",
                correlation_id="corr-tamper",
                occurred_at=now,
            )
        admin_factory = create_session_factory(admin_engine)
        async with admin_factory() as admin_sess, admin_sess.begin():
            await admin_sess.execute(text("SET LOCAL session_replication_role = 'replica'"))
            await admin_sess.execute(
                text(
                    "UPDATE audit_pending SET reason_code = 'forged' "
                    "WHERE correlation_id = 'corr-tamper'"
                )
            )
        with pytest.raises(AuditIntegrityError) as exc_info:
            async with instance_rls_session(app_factory, mode="audit_verifier") as sess:
                await drain_audit_pending(sess)
        assert exc_info.value.code == "audit_pending_digest_mismatch"
        # Nothing was chained from the tampered batch.
        async with instance_rls_session(app_factory, mode="audit_verifier") as sess:
            assert await sess.scalar(select(func.count()).select_from(AuditLogModel)) == 0
        # Clean up the poisoned staging row so downgrade-to-base stays valid.
        async with admin_factory() as admin_sess, admin_sess.begin():
            await admin_sess.execute(
                text("DELETE FROM audit_pending WHERE correlation_id = 'corr-tamper'")
            )
    finally:
        await app_engine.dispose()
        await admin_engine.dispose()


async def test_standalone_drain_and_scope_fail_closed_verify(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    """ADR-059 M1/L2: standalone drain chains; workspace-scope verify refuses."""
    now = datetime.now(tz=UTC)
    ws_id = new_uuid7(now=now)
    app_engine = create_app_engine(migrated_db.app_url, pool_size=4, max_overflow=2)
    app_factory = create_session_factory(app_engine)
    ext_store = ExternalCheckpointStore(tmp_path / "ckpts")
    try:
        await _seed_workspace(app_factory, ws_id)
        async with workspace_rls_session(app_factory, workspace_id=ws_id) as sess:
            await stage_audit_entry(
                sess,
                workspace_id=ws_id,
                actor_type="service",
                actor_id="webhook:github",
                action="integration.webhook.ingested",
                target="webhook_inbox:probe-standalone",
                decision="allow",
                reason_code="ok",
                correlation_id="corr-standalone-1",
                occurred_at=now,
            )
        # Verification under workspace scope fails closed over the staged tail.
        with pytest.raises(AuditIntegrityError) as scope_err:
            async with workspace_rls_session(app_factory, workspace_id=ws_id) as sess:
                await verify_audit_chain(sess, external_store=ext_store, keyring=_keyring(now))
        assert scope_err.value.code == "audit_pending_drain_scope"
        # Standalone split-transaction drain chains without a held lock afterwards.
        assert await drain_audit_pending_standalone(app_factory) == 1
        async with instance_rls_session(app_factory, mode="audit_verifier") as sess:
            assert (
                await verify_audit_chain(sess, external_store=ext_store, keyring=_keyring(now)) == 1
            )
    finally:
        await app_engine.dispose()
