"""Stage-4 DR rehearsal suite for Red2PR v1.0.0 (PAND-25, U33).

Proves, against a real disposable PostgreSQL 16 (`pgserver` /
`RED2PR_TEST_ADMIN_DATABASE_URL`) and real TCP Redis/Dramatiq transport:

- Backup -> mutate -> dry-run -> restore rehearsal with
  `LocalEncryptedArtifactStore`: records and blobs restored, a post-backup
  retention purge stays purged, `recovery_epoch` increments, pre- and
  post-backup `effect_replay_guards` / tombstones are preserved, workers
  are fenced (cert revoked + offline), queued/leased jobs are
  dead-lettered for reconciliation, and `verify_audit_chain` stays intact.
- Maintenance write-fence: mutating HTTP returns `503 instance_maintenance`
  after restore, leaving maintenance without
  `reconciliation_confirmed=True` returns `409`, and confirmed exit works.
- `recover_interrupted_restore` for the prepared-abort and
  current-moved-promote topologies (plus invalid-topology fail-closed),
  driven by fabricated markers against real database topologies — not by
  interrupting a live `execute_restore` mid-flight.
- Crash-recovery semantics (sweeper-driven with synthetic timestamps; no
  process restart is performed): Redis `FLUSHALL` loses 0 acknowledged jobs,
  the sweeper detects the orphan within the <=90s bound, re-leases under
  `lease_epoch+1`, stale-worker writes are fenced, and each logical
  effect completes exactly once (0 lost, 0 duplicate effects).
- The same backup/restore rehearsal against a local SigV4 S3 store
  (in-memory wire server verifying production `verify_s3_v4_request`).
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import tempfile
import threading
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx
import pgserver
import pytest
import redis
from fakeredis import TcpFakeServer
from fastapi import FastAPI, Request, Response
from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from py_contracts.crypto import KeyRing, MasterKeyRing, export_ed25519_public_key_record
from py_contracts.primitives import new_uuid7
from red2pr_control.analytics_audit.audit_chain import ExternalCheckpointStore, verify_audit_chain
from red2pr_control.api.app import create_app
from red2pr_control.core.errors import ConflictError
from red2pr_control.core.redaction import Redactor
from red2pr_control.db.base import (
    ArtifactBlobModel,
    ArtifactModel,
    EffectReplayGuardModel,
    EffectTombstoneModel,
    InstanceModel,
    ProviderConnectionModel,
    RepositoryModel,
    TaskJobModel,
    WorkerModel,
    WorkspaceModel,
)
from red2pr_control.db.engine import (
    create_admin_engine,
    create_app_engine,
    create_session_factory,
    ensure_compatible_event_loop,
    run_alembic_upgrade,
)
from red2pr_control.db.rls import instance_rls_session, workspace_rls_session
from red2pr_control.iam.sessions import IamService
from red2pr_control.operations.backup_restore import (
    _write_restore_marker,
    build_restore_dry_run,
    create_consistent_backup,
    execute_restore,
    recover_interrupted_restore,
)
from red2pr_control.orchestrator.dramatiq_broker import Red2PrQueueTransport
from red2pr_control.orchestrator.queue import DurableTaskQueueService
from red2pr_control.orchestrator.sweeper import QueueLeaseSweeper
from red2pr_control.secrets.broker import SecretBroker, SecretBrokerTotpVault
from red2pr_control.triage_evidence.artifact_store import (
    LocalEncryptedArtifactStore,
    persist_encrypted_artifact,
)

APP_ROLE_NAME = "red2pr_app"
APP_ROLE_PASSWORD = "red2pr_app_local_test_pw_25"
PUBLIC_BASE_URL = "http://127.0.0.1:4280"
ORIGIN_HEADERS = {"Origin": PUBLIC_BASE_URL}
OWNER_EMAIL = "owner.dr@red2pr.local"
OWNER_PASSWORD = "OwnerDrSup3rStr0ng!Pass#25"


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


def _csrf_headers(token: str) -> dict[str, str]:
    return {"X-CSRF-Token": token, **ORIGIN_HEADERS}


@pytest.fixture(scope="module")
def pg_urls() -> Iterator[PgTestUrls]:
    """Provide a real disposable PostgreSQL server (`pgserver` or env URL)."""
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
        tempfile.TemporaryDirectory(prefix="red2pr_v1dr_pg_") as tmp_dir,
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
        app_url = _build_role_url(
            raw_uri,
            username=APP_ROLE_NAME,
            password=APP_ROLE_PASSWORD,
        )
        yield PgTestUrls(admin_url=admin_url, app_url=app_url)


@pytest.fixture
def redis_url() -> Iterator[str]:
    """Provide a clean Redis 7 TCP server (`RED2PR_TEST_REDIS_URL` or fakeredis)."""
    external_redis = os.environ.get("RED2PR_TEST_REDIS_URL")
    if external_redis:
        clean_cli = redis.Redis.from_url(external_redis)
        try:
            clean_cli.flushall()
            yield external_redis
        finally:
            clean_cli.flushall()
            clean_cli.connection_pool.disconnect()
            clean_cli.close()
        return
    server = TcpFakeServer(("127.0.0.1", 0), server_type="redis", server_version=(7, 0))
    server.daemon_threads = True
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    host = str(server.server_address[0])
    port = int(server.server_address[1])
    try:
        yield f"redis://{host}:{port}/0"
    finally:
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=2.0)


@asynccontextmanager
async def _fresh_database(pg_urls: PgTestUrls, name: str) -> AsyncIterator[PgTestUrls]:
    """Create + migrate a dedicated database, dropping it afterwards."""
    base_engine = create_admin_engine(pg_urls.admin_url)
    try:
        async with base_engine.connect() as connection:
            await connection.execution_options(isolation_level="AUTOCOMMIT")
            await connection.execute(
                text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=:name"),
                {"name": name},
            )
            await connection.execute(text(f"DROP DATABASE IF EXISTS {name}"))
            await connection.execute(text(f"CREATE DATABASE {name}"))
    finally:
        await base_engine.dispose()
    admin_url = make_url(pg_urls.admin_url).set(database=name)
    app_url = make_url(pg_urls.app_url).set(database=name)
    urls = PgTestUrls(
        admin_url=admin_url.render_as_string(hide_password=False),
        app_url=app_url.render_as_string(hide_password=False),
    )
    run_alembic_upgrade(
        urls.admin_url,
        "head",
        app_role_name=APP_ROLE_NAME,
        app_role_password=APP_ROLE_PASSWORD,
    )
    try:
        yield urls
    finally:
        drop_engine = create_admin_engine(pg_urls.admin_url)
        try:
            async with drop_engine.connect() as connection:
                await connection.execution_options(isolation_level="AUTOCOMMIT")
                await connection.execute(
                    text(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=:name"
                    ),
                    {"name": name},
                )
                await connection.execute(text(f"DROP DATABASE IF EXISTS {name}"))
        finally:
            await drop_engine.dispose()


def _configure_backup_env(
    monkeypatch: pytest.MonkeyPatch,
    *,
    urls: PgTestUrls,
    root: Path,
    now: datetime,
) -> tuple[MasterKeyRing, Path]:
    """Point backup/restore env at the fresh DB; return (key ring, backup dir)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    pg_dump = Path(pgserver.__file__).parent / "pginstall" / "bin" / "pg_dump"
    private_key = Ed25519PrivateKey.generate()
    signing_path = root / "sign.pem"
    signing_path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_record = export_ed25519_public_key_record(
        private_key=private_key,
        key_id="dr-test",
        not_before=now - timedelta(minutes=1),
        trust_domain="red2pr-backup",
    )
    trust_path = root / "trust.json"
    trust_path.write_text(json.dumps({"keys": [public_record.model_dump(mode="json")]}))
    master_path = root / "master.key"
    master_path.write_bytes(b"m" * 32)
    backup_dir = root / "backups"
    for name, value in {
        "RED2PR_PG_DUMP": str(pg_dump),
        "RED2PR_PG_RESTORE": str(pg_dump.with_name("pg_restore")),
        "RED2PR_ADMIN_DATABASE_URL": urls.admin_url,
        "RED2PR_BACKUP_DIRECTORY": str(backup_dir),
        "RED2PR_BUILD_DIGEST": "a" * 64,
        "RED2PR_CONFIG_DIGEST": "b" * 64,
        "RED2PR_BACKUP_SIGNING_KEY_FILE": str(signing_path),
        "RED2PR_BACKUP_SIGNER_KEY_ID": "dr-test",
        "RED2PR_BACKUP_TRUSTED_KEYS_FILE": str(trust_path),
        "RED2PR_MASTER_KEY_FILE": str(master_path),
    }.items():
        monkeypatch.setenv(name, value)
    return MasterKeyRing(active_version=1, keys={1: b"m" * 32}), backup_dir


def _build_iam(
    factory: async_sessionmaker[AsyncSession],
) -> tuple[IamService, SecretBroker]:
    broker = SecretBroker(
        key_ring=MasterKeyRing(active_version=1, keys={1: b"\x38" * 32}),
        redactor=Redactor(),
    )
    iam = IamService(
        session_factory=factory,
        totp_vault=SecretBrokerTotpVault(broker),
        iam_seed_key=b"\x48" * 32,
        public_base_url=PUBLIC_BASE_URL,
        deployment_mode="local",
    )
    return iam, broker


async def _claim_owner(
    transport: httpx.ASGITransport,
    iam: IamService,
) -> tuple[httpx.AsyncClient, str, str, str]:
    """Claim the instance owner via HTTP; return (client, csrf, user_id, ws_id)."""
    raw_boot, _ = await iam.issue_bootstrap_token()
    client = httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE_URL)
    csrf_resp = await client.get("/api/v1/auth/csrf")
    assert csrf_resp.status_code == 200, csrf_resp.text
    claim_resp = await client.post(
        "/api/v1/setup/claim",
        headers=_csrf_headers(str(csrf_resp.json()["csrf_token"])),
        json={
            "bootstrap_token": raw_boot,
            "display_name": "DR Owner",
            "email": OWNER_EMAIL,
            "password": OWNER_PASSWORD,
        },
    )
    assert claim_resp.status_code == 201, claim_resp.text
    body = claim_resp.json()
    csrf_token = str(body["csrf_token"])
    ws_resp = await client.post(
        "/api/v1/workspaces",
        headers=_csrf_headers(csrf_token),
        json={"name": "DR Workspace", "slug": "dr-workspace"},
    )
    assert ws_resp.status_code == 201, ws_resp.text
    return client, csrf_token, str(body["user"]["id"]), str(ws_resp.json()["id"])


async def _seed_repo_worker_and_effects(
    factory: async_sessionmaker[AsyncSession],
    *,
    workspace_id: str,
    owner_id: str,
    now: datetime,
) -> tuple[str, str]:
    """Seed repo + online worker + pre-backup replay guard/tombstone."""
    connection_id = new_uuid7(now=now)
    repository_id = new_uuid7(now=now)
    worker_id = new_uuid7(now=now)
    async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
        db.add(
            ProviderConnectionModel(
                id=connection_id,
                workspace_id=workspace_id,
                provider="github",
                display_name="DR test provider",
                base_url="https://api.github.com",
                status="ready",
                auth_mode="github_app",
                capabilities_json={},
                granted_permissions_json={},
                created_by_user_id=owner_id,
            )
        )
        await db.flush()
        db.add(
            RepositoryModel(
                id=repository_id,
                workspace_id=workspace_id,
                provider_connection_id=connection_id,
                external_repo_id="dr-repo-ext-1",
                name="dr-owner/dr-repo",
                visibility="private",
                mode="monitor",
                workflow_hazard_status="clean",
                workflow_hazards_json=[],
            )
        )
        await db.flush()
        db.add(
            EffectTombstoneModel(
                id=new_uuid7(now=now),
                workspace_id=workspace_id,
                logical_effect_key="dr:pre-backup-effect",
                operation="publication",
                origin_operation_id=new_uuid7(now=now),
                idempotency_key=new_uuid7(now=now),
                request_hash=hashlib.sha256(b"dr-pre-backup").hexdigest(),
                resource_id=new_uuid7(now=now),
                retained_until=now + timedelta(days=90),
                created_at=now,
            )
        )
        db.add(
            EffectReplayGuardModel(
                id=new_uuid7(now=now),
                workspace_id=workspace_id,
                operation="publication",
                logical_effect_key_digest=hashlib.sha256(b"dr:pre-backup-effect").hexdigest(),
                created_at=now,
            )
        )
    async with instance_rls_session(factory, mode="instance_admin") as db:
        db.add(
            WorkerModel(
                id=worker_id,
                host_id="dr-test-worker",
                trust_domain="dr-test",
                runtime_name="oci",
                protocol_versions_json=["worker.v1"],
                capabilities_json={},
                mtls_cert_serial="dr-test-serial",
                mtls_cert_fingerprint_sha256="c" * 64,
                mtls_cert_pem="test-certificate",
                mtls_cert_expires_at=now + timedelta(days=30),
                heartbeat_at=now,
                created_at=now,
                updated_at=now,
            )
        )
    return repository_id, worker_id


@pytest.mark.asyncio
async def test_backup_mutate_dry_run_restore_epoch_fence_and_audit(
    pg_urls: PgTestUrls,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Full DR rehearsal: backup -> mutate/lose blobs -> dry-run -> restore.

    Verifies records/blobs restored, post-backup purge stays purged,
    replay guards preserved both ways, recovery_epoch increments, worker
    fencing, maintenance 503 + reconciliation gate, and audit integrity.
    @covers T-OPS-02-P
    @covers T-NFR-08
    """
    now = datetime.now(tz=UTC)
    async with _fresh_database(pg_urls, "r2pr_v1_dr_main") as urls:
        _keys, _backup_dir = _configure_backup_env(monkeypatch, urls=urls, root=tmp_path, now=now)
        app_engine = create_app_engine(urls.app_url)
        factory = create_session_factory(app_engine)
        iam, _broker = _build_iam(factory)
        queue_svc = DurableTaskQueueService(
            session_factory=factory, signing_key=iam.csrf_signing_key
        )
        api_app = create_app(iam_service=iam, task_queue_service=queue_svc)
        transport = httpx.ASGITransport(app=api_app)
        client, _csrf, owner_id, workspace_id = await _claim_owner(transport, iam)
        store = LocalEncryptedArtifactStore(root_dir=tmp_path / "objects", key_ring=_keys)
        try:
            repository_id, worker_id = await _seed_repo_worker_and_effects(
                factory, workspace_id=workspace_id, owner_id=owner_id, now=now
            )
            plaintext_a = b"dr retained artifact payload A" * 16
            plaintext_b = b"dr purged artifact payload B" * 16
            async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
                artifact_a = await persist_encrypted_artifact(
                    db,
                    store=store,
                    workspace_id=workspace_id,
                    repository_id=repository_id,
                    name="retained-a.txt",
                    kind="test_fixture",
                    mime="text/plain",
                    plaintext=plaintext_a,
                    now=now,
                )
                artifact_b = await persist_encrypted_artifact(
                    db,
                    store=store,
                    workspace_id=workspace_id,
                    repository_id=repository_id,
                    name="purged-b.txt",
                    kind="test_fixture",
                    mime="text/plain",
                    plaintext=plaintext_b,
                    now=now,
                )
            leased_job = await queue_svc.enqueue_job(
                workspace_id=workspace_id,
                kind="repair.reproduce",
                resource_id=new_uuid7(now=now),
                correlation_id="dr-leased-job",
                now=now,
            )
            leased = await queue_svc.acquire_next_lease(worker_id=worker_id, now=now)
            assert leased is not None and leased.job.id == leased_job.id
            leased_epoch = leased.job.lease_epoch

            backup_record, _bundle = await create_consistent_backup(
                session_factory=factory,
                artifact_store=store,
                created_by_user_id=owner_id,
                correlation_id="dr-backup-1",
                now=now,
            )

            # --- Mutations after backup (the disaster) ---
            async with instance_rls_session(factory, mode="instance_admin") as db:
                workspace_row = await db.get(WorkspaceModel, workspace_id)
                assert workspace_row is not None
                workspace_row.name = "MUTATED AFTER BACKUP"
            # Physical blob A lost without any tombstone (silent loss).
            assert await store.delete_blob(
                workspace_id=workspace_id, storage_ref=artifact_a.storage_ref
            )
            # Blob B retention-purged after backup: tombstone must win.
            async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
                row_b = await db.get(ArtifactModel, artifact_b.id)
                blob_b = await db.get(ArtifactBlobModel, artifact_b.blob_id)
                assert row_b is not None and blob_b is not None
                row_b.lifecycle_state = "purged"
                row_b.purge_reason = "retention_expired"
                row_b.updated_at = now + timedelta(minutes=1)
                blob_b.blob_state = "purged"
                blob_b.updated_at = now + timedelta(minutes=1)
                db.add(
                    EffectReplayGuardModel(
                        id=new_uuid7(now=now),
                        workspace_id=workspace_id,
                        operation="publication",
                        logical_effect_key_digest=hashlib.sha256(
                            b"dr:post-backup-effect"
                        ).hexdigest(),
                        created_at=now,
                    )
                )
                db.add(
                    EffectTombstoneModel(
                        id=new_uuid7(now=now),
                        workspace_id=workspace_id,
                        logical_effect_key="dr:post-backup-effect",
                        operation="publication",
                        origin_operation_id=new_uuid7(now=now),
                        idempotency_key=new_uuid7(now=now),
                        request_hash=hashlib.sha256(b"dr-post-backup").hexdigest(),
                        resource_id=new_uuid7(now=now),
                        retained_until=now + timedelta(days=90),
                        created_at=now,
                    )
                )
            assert await store.delete_blob(
                workspace_id=workspace_id, storage_ref=artifact_b.storage_ref
            )

            plan = await build_restore_dry_run(
                session_factory=factory,
                artifact_store=store,
                backup_id=backup_record.id,
                key_version_available=lambda version: version == 1,
            )
            assert plan.compatible, plan.blockers
            assert plan.rotates_recovery_epoch and plan.reapplies_retention_tombstones

            async with instance_rls_session(factory, mode="instance_admin") as db:
                instance_row = await db.scalar(select(InstanceModel))
                assert instance_row is not None
                epoch_before = instance_row.recovery_epoch
                instance_row.maintenance_enabled = True
                instance_row.maintenance_reason = "DR rehearsal restore window"

            _restore_id, epoch_after = await execute_restore(
                session_factory=factory,
                artifact_store=store,
                backup_id=backup_record.id,
                manifest_digest=plan.manifest_digest,
                plan_digest=plan.plan_digest,
                key_version_available=lambda version: version == 1,
                now=now,
            )
            assert epoch_after == epoch_before + 1
        finally:
            await client.aclose()

        # --- Post-restore verification on a fresh engine (old pool disposed) ---
        app_engine2 = create_app_engine(urls.app_url)
        factory2 = create_session_factory(app_engine2)
        admin_engine2 = create_admin_engine(urls.admin_url)
        admin_factory2 = create_session_factory(admin_engine2)
        try:
            async with instance_rls_session(factory2, mode="instance_admin") as db:
                workspace_row = await db.get(WorkspaceModel, workspace_id)
                assert workspace_row is not None
                assert workspace_row.name == "DR Workspace"  # mutation rolled back
                assert workspace_row.deleted_at is None
                instance_row = await db.scalar(select(InstanceModel))
                assert instance_row is not None
                assert instance_row.recovery_epoch == epoch_after
                assert instance_row.maintenance_enabled is True
                assert (instance_row.maintenance_reason or "").startswith("Restore completed;")
                worker_row = await db.get(WorkerModel, worker_id)
                assert worker_row is not None
                assert worker_row.mtls_cert_revoked_at is not None  # old-epoch worker fenced
                assert worker_row.status == "offline"
            async with workspace_rls_session(factory2, workspace_id=workspace_id) as db:
                restored_a = await db.get(ArtifactModel, artifact_a.id)
                assert restored_a is not None and restored_a.lifecycle_state != "purged"
                restored_b = await db.get(ArtifactModel, artifact_b.id)
                restored_blob_b = await db.get(ArtifactBlobModel, artifact_b.blob_id)
                assert restored_b is not None and restored_b.lifecycle_state == "purged"
                assert restored_blob_b is not None and restored_blob_b.blob_state == "purged"
                job_row = await db.get(TaskJobModel, leased_job.id)
                assert job_row is not None
                assert job_row.state == "dead_letter"
                assert job_row.reconcile_required is True
                assert job_row.lease_epoch == leased_epoch + 1
                guard_digests = set(
                    await db.scalars(
                        select(EffectReplayGuardModel.logical_effect_key_digest).where(
                            EffectReplayGuardModel.workspace_id == workspace_id
                        )
                    )
                )
                assert hashlib.sha256(b"dr:pre-backup-effect").hexdigest() in guard_digests
                assert hashlib.sha256(b"dr:post-backup-effect").hexdigest() in guard_digests
                tombstone_keys = set(
                    await db.scalars(
                        select(EffectTombstoneModel.logical_effect_key).where(
                            EffectTombstoneModel.workspace_id == workspace_id
                        )
                    )
                )
                assert "dr:pre-backup-effect" in tombstone_keys
                assert "dr:post-backup-effect" in tombstone_keys
            restored_bytes = await store.read_verified(
                workspace_id=workspace_id,
                storage_ref=artifact_a.storage_ref,
                expected_digest=artifact_a.digest,
            )
            assert restored_bytes == plaintext_a
            async with admin_factory2() as adm_db:
                verified = await verify_audit_chain(
                    adm_db,
                    external_store=ExternalCheckpointStore(tmp_path / "ckpt"),
                    keyring=KeyRing(),
                )
                assert verified >= 3

            # --- HTTP maintenance fence + reconciliation gate ---
            iam2, _broker2 = _build_iam(factory2)
            queue_svc2 = DurableTaskQueueService(
                session_factory=factory2, signing_key=iam2.csrf_signing_key
            )
            app2 = create_app(iam_service=iam2, task_queue_service=queue_svc2)
            transport2 = httpx.ASGITransport(app=app2)
            async with httpx.AsyncClient(transport=transport2, base_url=PUBLIC_BASE_URL) as client2:
                csrf_resp = await client2.get("/api/v1/auth/csrf")
                assert csrf_resp.status_code == 200, csrf_resp.text
                login = await client2.post(
                    "/api/v1/auth/login",
                    headers=_csrf_headers(str(csrf_resp.json()["csrf_token"])),
                    json={"identifier": OWNER_EMAIL, "password": OWNER_PASSWORD},
                )
                assert login.status_code == 200, login.text
                csrf2 = str(login.json()["csrf_token"])
                step_up = await client2.post(
                    "/api/v1/auth/step-up",
                    headers=_csrf_headers(csrf2),
                    json={"password": OWNER_PASSWORD},
                )
                assert step_up.status_code == 200, step_up.text
                csrf2 = str(step_up.json()["csrf_token"])
                fenced = await client2.post(
                    "/api/v1/workspaces",
                    headers=_csrf_headers(csrf2),
                    json={"name": "Fenced Write", "slug": "dr-fenced-write"},
                )
                assert fenced.status_code == 503, fenced.text
                assert fenced.json()["code"] == "instance_maintenance"
                unconfirmed = await client2.post(
                    "/api/v1/system/maintenance",
                    headers=_csrf_headers(csrf2),
                    json={
                        "enabled": False,
                        "reason": "Rehearsal complete, resume operations",
                        "reconciliation_confirmed": False,
                    },
                )
                assert unconfirmed.status_code == 409, unconfirmed.text
                assert unconfirmed.json()["code"] == "restore_reconciliation_required"
                confirmed = await client2.post(
                    "/api/v1/system/maintenance",
                    headers=_csrf_headers(csrf2),
                    json={
                        "enabled": False,
                        "reason": "Rehearsal complete, resume operations",
                        "reconciliation_confirmed": True,
                    },
                )
                assert confirmed.status_code == 200, confirmed.text
                assert confirmed.json()["maintenance_enabled"] is False
                after = await client2.post(
                    "/api/v1/workspaces",
                    headers=_csrf_headers(csrf2),
                    json={"name": "After Restore", "slug": "dr-after-restore"},
                )
                assert after.status_code == 201, after.text
        finally:
            await app_engine2.dispose()
            await admin_engine2.dispose()


def _maintenance_url(admin_url: str) -> str:
    """Admin URL rewritten to the `postgres` maintenance database (DDL-safe)."""
    return make_url(admin_url).set(database="postgres").render_as_string(hide_password=False)


async def _admin_execute(admin_url: str, sql: str, params: dict[str, Any] | None = None) -> None:
    engine = create_admin_engine(_maintenance_url(admin_url))
    try:
        async with engine.connect() as conn:
            await conn.execution_options(isolation_level="AUTOCOMMIT")
            await conn.execute(text(sql), params or {})
    finally:
        await engine.dispose()


async def _database_exists(admin_url: str, name: str) -> bool:
    engine = create_admin_engine(_maintenance_url(admin_url))
    try:
        async with engine.connect() as conn:
            found = (
                await conn.execute(
                    text("SELECT 1 FROM pg_database WHERE datname=:name"), {"name": name}
                )
            ).first()
            return found is not None
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_recover_interrupted_restore_topologies(pg_urls: PgTestUrls, tmp_path: Path) -> None:
    """Interrupted-restore recovery: prepared aborts, current-moved promotes."""
    target = "r2pr_v1_dr_rec"
    staging = "r2pr_r_aaaaaaaaaaaa"
    quarantine = "r2pr_q_aaaaaaaaaaaa"
    backup_root = tmp_path / "backups"
    backup_root.mkdir(parents=True, exist_ok=True)

    def marker(phase: str) -> dict[str, str | int]:
        return {
            "restore_id": new_uuid7(),
            "target": target,
            "staging": staging,
            "quarantine": quarantine,
            "phase": phase,
            "recovery_epoch": 3,
            "backup_id": new_uuid7(),
            "manifest_digest": "a" * 64,
            "plan_digest": "b" * 64,
        }

    async with _fresh_database(pg_urls, target) as urls:
        try:
            # (a) prepared: target still authoritative, staging discarded.
            await _admin_execute(urls.admin_url, f"CREATE DATABASE {staging}")
            _write_restore_marker(backup_root, marker("prepared"))
            result = await recover_interrupted_restore(urls.admin_url, backup_root)
            assert result == "complete"
            assert not await _database_exists(urls.admin_url, staging)
            assert await _database_exists(urls.admin_url, target)
            # Idempotent: aborted marker is terminal.
            assert await recover_interrupted_restore(urls.admin_url, backup_root) == "aborted"

            # (b) invalid topology (all three present) fails closed.
            await _admin_execute(urls.admin_url, f"CREATE DATABASE {staging}")
            await _admin_execute(urls.admin_url, f"CREATE DATABASE {quarantine}")
            _write_restore_marker(backup_root, marker("prepared"))
            with pytest.raises(RuntimeError, match="restore_recovery_topology_invalid"):
                await recover_interrupted_restore(urls.admin_url, backup_root)
            await _admin_execute(urls.admin_url, f"DROP DATABASE {staging}")
            await _admin_execute(urls.admin_url, f"DROP DATABASE {quarantine}")

            # (c) current_moved: promote staging into the target slot.
            await _admin_execute(urls.admin_url, f"CREATE DATABASE {staging}")
            await _admin_execute(urls.admin_url, f"ALTER DATABASE {target} RENAME TO {quarantine}")
            _write_restore_marker(backup_root, marker("current_moved"))
            result = await recover_interrupted_restore(urls.admin_url, backup_root)
            assert result == "complete"
            assert await _database_exists(urls.admin_url, target)
            assert not await _database_exists(urls.admin_url, staging)
            assert await _database_exists(urls.admin_url, quarantine)
            assert await recover_interrupted_restore(urls.admin_url, backup_root) == "complete"
        finally:
            for extra in (staging, quarantine):
                if await _database_exists(urls.admin_url, extra):
                    await _admin_execute(
                        urls.admin_url,
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                        "WHERE datname=:name",
                        {"name": extra},
                    )
                    await _admin_execute(urls.admin_url, f"DROP DATABASE IF EXISTS {extra}")


@pytest.mark.asyncio
async def test_crash_restart_redis_wipe_and_lease_fencing(
    pg_urls: PgTestUrls, redis_url: str
) -> None:
    """FLUSHALL loses 0 jobs; orphan sweep <=90s; stale epoch fenced; 1 effect each."""
    t0 = datetime.now(tz=UTC)
    async with _fresh_database(pg_urls, "r2pr_v1_dr_crash") as urls:
        app_engine = create_app_engine(urls.app_url)
        factory = create_session_factory(app_engine)
        admin_engine = create_admin_engine(urls.admin_url)
        admin_factory = create_session_factory(admin_engine)
        transport = Red2PrQueueTransport(redis_url=redis_url)
        queue_svc = DurableTaskQueueService(
            session_factory=factory,
            signing_key=b"\x48" * 32,
            transport=transport,
            redactor=Redactor(),
        )
        sweeper = QueueLeaseSweeper(session_factory=factory, transport=transport)
        try:
            owner_id = new_uuid7(now=t0)
            workspace_id = new_uuid7(now=t0)
            async with admin_factory() as session, session.begin():
                from red2pr_control.db.base import UserModel

                session.add(
                    UserModel(
                        id=owner_id,
                        username="crash-owner",
                        display_name="Crash Owner",
                        password_hash="fixture",
                    )
                )
                session.add(
                    WorkspaceModel(
                        id=workspace_id,
                        name="Crash Workspace",
                        slug="crash-workspace",
                        owner_user_id=owner_id,
                        status="active",
                        paused=False,
                        retention_policy={},
                    )
                )
            job_ids: list[str] = []
            for idx in range(4):
                job = await queue_svc.enqueue_job(
                    workspace_id=workspace_id,
                    kind="dr.crashprobe",
                    is_repair_job=False,
                    resource_id=new_uuid7(now=t0),
                    correlation_id=f"dr-crash-{idx}",
                    logical_effect_key=f"dr-crash-effect-{idx}",
                    now=t0,
                )
                job_ids.append(job.id)

            worker_1 = new_uuid7(now=t0)
            worker_2 = new_uuid7(now=t0 + timedelta(seconds=1))
            leased_a = await queue_svc.acquire_next_lease(worker_id=worker_1, now=t0)
            assert leased_a is not None
            orphan_id = leased_a.job.id
            assert leased_a.job.lease_epoch == 1
            await queue_svc.heartbeat_lease(
                job_id=orphan_id, worker_id=worker_1, lease_epoch=1, now=t0 + timedelta(seconds=15)
            )
            await queue_svc.heartbeat_lease(
                job_id=orphan_id, worker_id=worker_1, lease_epoch=1, now=t0 + timedelta(seconds=30)
            )

            # Catastrophic Redis wipe mid-flight: PostgreSQL remains truth.
            wipe_client = redis.Redis.from_url(redis_url)
            try:
                wipe_client.flushall()
            finally:
                wipe_client.close()

            sweep_at = t0 + timedelta(seconds=95)  # 65s after last heartbeat (<=90s bound)
            report = await sweeper.sweep_expired_leases(now=sweep_at)
            assert orphan_id in report.requeued_job_ids
            rebuild = await sweeper.rebuild_transport_from_db(now=sweep_at)
            assert rebuild.eligible_jobs >= 4
            assert rebuild.published_wakeups >= 4

            # Worker 2 drains the queue; the orphan must come back at epoch 2.
            completed: set[str] = set()
            orphan_epoch: int | None = None
            cursor = sweep_at
            for _ in range(8):
                nxt = await queue_svc.acquire_next_lease(worker_id=worker_2, now=cursor)
                if nxt is None:
                    break
                if nxt.job.id == orphan_id:
                    orphan_epoch = nxt.job.lease_epoch
                    # Stale worker-1 writes are fenced while worker 2 holds it.
                    with pytest.raises(ConflictError) as stale_hb:
                        await queue_svc.heartbeat_lease(
                            job_id=orphan_id,
                            worker_id=worker_1,
                            lease_epoch=1,
                            now=cursor + timedelta(seconds=1),
                        )
                    assert stale_hb.value.code == "stale_job_lease"
                    with pytest.raises(ConflictError) as stale_complete:
                        await queue_svc.complete_lease(
                            job_id=orphan_id,
                            worker_id=worker_1,
                            lease_epoch=1,
                            now=cursor + timedelta(seconds=2),
                        )
                    assert stale_complete.value.code == "stale_job_lease"
                done = await queue_svc.complete_lease(
                    job_id=nxt.job.id,
                    worker_id=worker_2,
                    lease_epoch=nxt.job.lease_epoch,
                    now=cursor + timedelta(seconds=3),
                )
                assert done.state == "succeeded"
                completed.add(nxt.job.id)
                cursor += timedelta(seconds=5)
            assert orphan_epoch == 2
            assert completed == set(job_ids)  # 0 acknowledged jobs lost

            # Duplicate completion cannot create a second logical effect.
            with pytest.raises(ConflictError):
                await queue_svc.complete_lease(
                    job_id=orphan_id,
                    worker_id=worker_2,
                    lease_epoch=2,
                    now=cursor + timedelta(seconds=10),
                )
            async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
                tombstone_keys = list(
                    await db.scalars(
                        select(EffectTombstoneModel.logical_effect_key).where(
                            EffectTombstoneModel.workspace_id == workspace_id,
                            EffectTombstoneModel.logical_effect_key.in_(
                                [f"dr-crash-effect-{i}" for i in range(4)]
                            ),
                        )
                    )
                )
                assert sorted(tombstone_keys) == [f"dr-crash-effect-{i}" for i in range(4)]
                states = set(
                    await db.scalars(select(TaskJobModel.state).where(TaskJobModel.id.in_(job_ids)))
                )
                assert states == {"succeeded"}
        finally:
            transport.close()
            await app_engine.dispose()
            await admin_engine.dispose()


class _StaticDnsResolver:
    """Hermetic DNS: lab S3 host resolves to its registered private CIDR."""

    async def resolve(self, host: str, port: int) -> tuple[str, ...]:
        _ = port
        if host == "minio.lab.internal":
            return ("10.24.0.10",)
        return (host,)


@dataclass
class _S3WireState:
    credentials: Any
    buckets: dict[str, dict[str, tuple[bytes, datetime]]] = field(default_factory=dict)


def _build_s3_wire_app(state: _S3WireState) -> Any:
    """Minimal S3 REST server verifying production SigV4 signatures."""

    from red2pr_control.triage_evidence.s3_sigv4 import verify_s3_v4_request

    s3_app = FastAPI()

    async def _authenticate(request: Request) -> tuple[bool, bytes, str]:
        raw_body = await request.body()
        ok, reason = verify_s3_v4_request(
            method=request.method,
            raw_path=request.url.path,
            raw_query=request.url.query,
            headers=dict(request.headers.items()),
            body=raw_body,
            credentials=state.credentials,
        )
        return ok, raw_body, reason

    def _sig_error(reason: str) -> Response:
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f"<Error><Code>SignatureDoesNotMatch</Code><Message>{html.escape(reason)}</Message></Error>"
        )
        return Response(content=xml, status_code=403, media_type="application/xml")

    @s3_app.api_route("/{bucket}", methods=["HEAD", "PUT", "GET"])
    async def handle_bucket(bucket: str, request: Request) -> Response:
        ok, _, reason = await _authenticate(request)
        if not ok:
            return _sig_error(reason)
        if request.method == "HEAD":
            return Response(status_code=200 if bucket in state.buckets else 404)
        if request.method == "PUT":
            state.buckets.setdefault(bucket, {})
            return Response(status_code=200)
        if bucket not in state.buckets:
            return Response(status_code=404)
        prefix = request.query_params.get("prefix", "")
        items = "".join(
            f"<Contents><Key>{html.escape(key)}</Key></Contents>"
            for key in sorted(state.buckets[bucket])
            if not prefix or key.startswith(prefix)
        )
        xml_out = (
            '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            f"<Name>{html.escape(bucket)}</Name>{items}</ListBucketResult>"
        )
        return Response(content=xml_out, status_code=200, media_type="application/xml")

    @s3_app.api_route("/{bucket}/{object_key:path}", methods=["HEAD", "PUT", "GET", "DELETE"])
    async def handle_object(bucket: str, object_key: str, request: Request) -> Response:
        ok, raw_body, reason = await _authenticate(request)
        if not ok:
            return _sig_error(reason)
        if bucket not in state.buckets:
            return Response(status_code=404)
        b_map = state.buckets[bucket]
        if request.method == "PUT":
            b_map[object_key] = (raw_body, datetime.now(tz=UTC))
            return Response(status_code=200, headers={"ETag": '"dr-etag"'})
        if request.method == "HEAD":
            if object_key not in b_map:
                return Response(status_code=404)
            return Response(
                status_code=200, headers={"Content-Length": str(len(b_map[object_key][0]))}
            )
        if request.method == "GET":
            if object_key not in b_map:
                return Response(status_code=404)
            return Response(
                content=b_map[object_key][0], status_code=200, media_type="application/octet-stream"
            )
        b_map.pop(object_key, None)
        return Response(status_code=204)

    return s3_app


@pytest.mark.asyncio
async def test_backup_restore_with_local_sigv4_s3_store(
    pg_urls: PgTestUrls,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Same rehearsal core against a local SigV4-verifying S3 artifact store."""
    import ipaddress

    from red2pr_control.core.egress import (
        EgressPolicyEngine,
        InMemoryEndpointAllowlistProvider,
        RegisteredEndpointRule,
    )
    from red2pr_control.core.errors import DependencyUnavailableError
    from red2pr_control.triage_evidence.artifact_store import S3CompatibleArtifactStore
    from red2pr_control.triage_evidence.s3_sigv4 import S3Credentials

    now = datetime.now(tz=UTC)
    async with _fresh_database(pg_urls, "r2pr_v1_dr_s3") as urls:
        keys, _backup_dir = _configure_backup_env(monkeypatch, urls=urls, root=tmp_path, now=now)
        app_engine = create_app_engine(urls.app_url)
        factory = create_session_factory(app_engine)
        admin_engine = create_admin_engine(urls.admin_url)
        admin_factory = create_session_factory(admin_engine)
        creds = S3Credentials(
            access_key_id="dr-s3-access-key",
            secret_access_key="dr-s3-secret-key-for-dr-tests-99",
            region="us-east-1",
        )
        wire_state = _S3WireState(credentials=creds)
        s3_transport = httpx.ASGITransport(app=_build_s3_wire_app(wire_state))
        rule = RegisteredEndpointRule(
            endpoint_id="dr-s3-lab",
            adapter="s3_artifacts",
            scheme="http",
            host="minio.lab.internal",
            port=9000,
            cidrs=(ipaddress.IPv4Network("10.24.0.10/32"),),
        )
        egress = EgressPolicyEngine(
            allowlist_provider=InMemoryEndpointAllowlistProvider([rule]),
            dns_resolver=_StaticDnsResolver(),
        )
        store = S3CompatibleArtifactStore(
            endpoint_url="http://minio.lab.internal:9000",
            bucket="dr-artifacts",
            credentials=creds,
            key_ring=keys,
            egress_policy=egress,
            transport_override=s3_transport,
        )
        try:
            await store.ensure_bucket_exists(now=now)
            # Wrong-secret signer is rejected by the SigV4 wire server (403).
            bad_store = S3CompatibleArtifactStore(
                endpoint_url="http://minio.lab.internal:9000",
                bucket="dr-artifacts",
                credentials=S3Credentials(
                    access_key_id=creds.access_key_id,
                    secret_access_key="WRONG-SECRET-KEY",
                    region="us-east-1",
                ),
                key_ring=keys,
                egress_policy=egress,
                transport_override=s3_transport,
            )
            with pytest.raises(DependencyUnavailableError):
                await bad_store.stage_upload(
                    workspace_id=new_uuid7(now=now),
                    plaintext=b"forged",
                    expected_digest=hashlib.sha256(b"forged").hexdigest(),
                    now=now,
                )

            owner_id = new_uuid7(now=now)
            workspace_id = new_uuid7(now=now)
            async with admin_factory() as session, session.begin():
                from red2pr_control.db.base import UserModel

                session.add(
                    UserModel(
                        id=owner_id,
                        username="s3-owner",
                        display_name="S3 Owner",
                        password_hash="fixture",
                    )
                )
                session.add(
                    InstanceModel(
                        id=new_uuid7(now=now),
                        deployment_mode="local",
                        public_base_url=PUBLIC_BASE_URL,
                    )
                )
                session.add(
                    WorkspaceModel(
                        id=workspace_id,
                        name="S3 DR Workspace",
                        slug="dr-s3-workspace",
                        owner_user_id=owner_id,
                        status="active",
                        paused=False,
                        retention_policy={},
                    )
                )
            repository_id, _worker_id = await _seed_repo_worker_and_effects(
                factory, workspace_id=workspace_id, owner_id=owner_id, now=now
            )
            plaintext = b"s3 dr artifact payload" * 32
            async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
                artifact = await persist_encrypted_artifact(
                    db,
                    store=store,
                    workspace_id=workspace_id,
                    repository_id=repository_id,
                    name="s3-retained.txt",
                    kind="test_fixture",
                    mime="text/plain",
                    plaintext=plaintext,
                    now=now,
                )
            backup_record, _bundle = await create_consistent_backup(
                session_factory=factory,
                artifact_store=store,
                created_by_user_id=owner_id,
                correlation_id="dr-s3-backup",
                now=now,
            )
            assert backup_record.object_count == 1
            assert await store.delete_blob(
                workspace_id=workspace_id, storage_ref=artifact.storage_ref
            )
            plan = await build_restore_dry_run(
                session_factory=factory,
                artifact_store=store,
                backup_id=backup_record.id,
                key_version_available=lambda version: version == 1,
            )
            assert plan.compatible, plan.blockers
            async with instance_rls_session(factory, mode="instance_admin") as db:
                instance_row = await db.scalar(select(InstanceModel))
                assert instance_row is not None
                instance_row.maintenance_enabled = True
                instance_row.maintenance_reason = "S3 DR rehearsal restore"
            _restore_id, _epoch = await execute_restore(
                session_factory=factory,
                artifact_store=store,
                backup_id=backup_record.id,
                manifest_digest=plan.manifest_digest,
                plan_digest=plan.plan_digest,
                key_version_available=lambda version: version == 1,
                now=now,
            )
            restored = await store.read_verified(
                workspace_id=workspace_id,
                storage_ref=artifact.storage_ref,
                expected_digest=artifact.digest,
            )
            assert restored == plaintext
        finally:
            await app_engine.dispose()
            await admin_engine.dispose()
