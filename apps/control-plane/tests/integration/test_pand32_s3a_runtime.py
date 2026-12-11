"""PAND-32 (S3A) runtime composition evidence on real PostgreSQL 16 + Redis.

Covers `build_runtime_app()` wiring: `RED2PR_CONFIG` YAML + env overrides,
Redis/Dramatiq transport with DB rebuild and lease reap, periodic audit
checkpoints making `GET /audit` live, Telegram/S3 selection, instance-scoped
outbox dispatch, `backup.failed` emission, approval expiry, and the
non-BYPASSRLS startup gate.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import threading
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Protocol

import httpx
import pytest
import redis
from fakeredis import TcpFakeServer
from sqlalchemy import func, select, text, update
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

from py_contracts.events import EventEnvelope, OperationsEventPayload
from py_contracts.primitives import new_uuid7
from red2pr_control.analytics_audit.audit_chain import append_audit_entry
from red2pr_control.core.redaction import Redactor
from red2pr_control.db.base import (
    ApprovalRequestModel,
    MembershipModel,
    NotificationEventModel,
    OutboxEventModel,
    RepairSessionModel,
    TaskJobModel,
    UserInboxItemModel,
    UserModel,
)
from red2pr_control.db.engine import create_app_engine, create_session_factory
from red2pr_control.db.outbox import enqueue_outbox_event
from red2pr_control.db.rls import instance_rls_session, workspace_rls_session
from red2pr_control.iam.passwords import hash_password
from red2pr_control.inference.budgets import AtomicBudgetLedger
from red2pr_control.orchestrator.dramatiq_broker import (
    WAKEUP_PENDING_SET_KEY,
    NullQueueTransport,
    Red2PrQueueTransport,
)
from red2pr_control.orchestrator.state_machine import RepairSessionStateMachine
from red2pr_control.runtime import (
    FileCaBundleResolver,
    assert_non_bypassrls_if_enabled,
    build_runtime_app,
)
from red2pr_control.triage_evidence.artifact_store import S3CompatibleArtifactStore

_SUPPORT_PATH = Path(__file__).with_name("test_agents_and_state_machine.py")
_SPEC = importlib.util.spec_from_file_location("red2pr_pand32_test_support", _SUPPORT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_SUPPORT = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _SUPPORT
_SPEC.loader.exec_module(_SUPPORT)

PUBLIC_BASE_URL = _SUPPORT.PUBLIC_BASE_URL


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


@pytest.fixture
def redis_url() -> Iterator[str]:
    """Provide a clean Redis 7 TCP server (`RED2PR_TEST_REDIS_URL` or `TcpFakeServer`)."""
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


_MANAGED_ENV = (
    "RED2PR_REDIS_URL",
    "RED2PR_DATABASE_URL",
    "RED2PR_ADMIN_DATABASE_URL",
    "RED2PR_BACKUP_DIRECTORY",
    "RED2PR_ENFORCE_NON_BYPASSRLS",
    "RED2PR_CA_BUNDLES_DIR",
    "RED2PR_TELEGRAM_BOT_TOKEN_FILE",
    "RED2PR_TELEGRAM_WEBHOOK_SECRET_FILE",
    "RED2PR_TELEGRAM_BOT_ID",
    "RED2PR_TELEGRAM_BOT_USERNAME",
    "RED2PR_S3_ENDPOINT_URL",
    "RED2PR_S3_BUCKET",
    "RED2PR_S3_ACCESS_KEY_FILE",
    "RED2PR_S3_SECRET_KEY_FILE",
    "RED2PR_S3_REGION",
    "RED2PR_PUBLIC_BASE_URL",
)


def _now() -> datetime:
    return datetime.now(tz=UTC)


def _prepare_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    config_yaml: str | None = None,
    extra_env: dict[str, str] | None = None,
) -> Path:
    """Reset runtime env, install master-key + config files, return config path."""
    for name in _MANAGED_ENV:
        monkeypatch.delenv(name, raising=False)
    key_file = tmp_path / "master.key"
    key_file.write_bytes(b"\x42" * 32)
    monkeypatch.setenv("RED2PR_MASTER_KEY_FILE", str(key_file))
    monkeypatch.setenv("RED2PR_ENV", "test")
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        config_yaml
        or (
            "schema_version: 1\n"
            "instance:\n"
            "  deployment_mode: local\n"
            f"  public_base_url: {PUBLIC_BASE_URL}\n"
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("RED2PR_CONFIG", str(config_path))
    for name, value in (extra_env or {}).items():
        monkeypatch.setenv(name, value)
    return config_path


def _build_app(
    migrated_db: PgTestUrls,
    tmp_path: Path,
    *,
    check_wiring: bool = False,
    data_dir_name: str = "data",
) -> Any:
    return build_runtime_app(
        database_url=migrated_db.app_url,
        data_dir=tmp_path / data_dir_name,
        pricing_catalog_refresh_enabled=False,
        check_wiring=check_wiring,
    )


async def _dispose_app(app: Any) -> None:
    loops = getattr(app.state, "runtime_loops", None)
    if loops is not None:
        await loops.aclose()
    engine = getattr(app.state, "app_engine", None)
    if engine is not None:
        await engine.dispose()


async def _bootstrap(app: Any, *, ws_slug: str) -> tuple[httpx.AsyncClient, str, str, str, str]:
    harness = SimpleNamespace(
        iam=app.state.iam_service,
        transport=httpx.ASGITransport(app=app),
        app_factory=app.state.iam_service.session_factory,
        artifact_store=app.state.artifact_store,
        budget_ledger=AtomicBudgetLedger(session_factory=app.state.iam_service.session_factory),
        state_machine=RepairSessionStateMachine(
            session_factory=app.state.iam_service.session_factory
        ),
        redactor=Redactor(),
    )
    result: tuple[
        httpx.AsyncClient, str, str, str, str
    ] = await _SUPPORT._bootstrap_workspace_and_repo(harness, clock=_now, ws_slug=ws_slug)
    return result


@pytest.mark.asyncio
async def test_s3a_runtime_config_yaml_env_override_and_missing_file(
    migrated_db: PgTestUrls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_env(
        monkeypatch,
        tmp_path,
        config_yaml=(
            "schema_version: 1\n"
            "instance:\n"
            "  deployment_mode: local\n"
            "  public_base_url: http://127.0.0.1:4280\n"
        ),
        extra_env={"RED2PR_PUBLIC_BASE_URL": PUBLIC_BASE_URL},
    )
    app = _build_app(migrated_db, tmp_path)
    try:
        # YAML value is overridden by the environment, through parse_config_yaml.
        assert app.state.iam_service.public_base_url == PUBLIC_BASE_URL
    finally:
        await _dispose_app(app)

    monkeypatch.setenv("RED2PR_CONFIG", str(tmp_path / "does-not-exist.yaml"))
    with pytest.raises(RuntimeError, match="RED2PR_CONFIG"):
        _build_app(migrated_db, tmp_path, data_dir_name="data-missing")


@pytest.mark.asyncio
async def test_s3a_audit_checkpoint_loop_makes_audit_live(
    migrated_db: PgTestUrls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_env(monkeypatch, tmp_path)
    app = _build_app(migrated_db, tmp_path)
    try:
        client, _csrf, owner_id, ws_id, _repo_id = await _bootstrap(app, ws_slug="pand32-audit")
        ws_path = "/api/v1/workspaces/pand32-audit/audit"
        async with workspace_rls_session(
            app.state.iam_service.session_factory, workspace_id=ws_id
        ) as db:
            await append_audit_entry(
                db,
                workspace_id=ws_id,
                actor_type="user",
                actor_id=owner_id,
                action="pand32.audit_marker",
                target=f"workspace:{ws_id}",
                decision="allow",
                reason_code="pand32_checkpoint_probe",
                correlation_id="corr-pand32-audit",
                occurred_at=_now(),
            )

        # No checkpoint yet: verified audit search stays unavailable (not a wiring bug).
        blocked = await client.get(ws_path)
        assert blocked.status_code == 503, blocked.text

        loops = app.state.runtime_loops
        checkpoint = await loops.checkpoint_worker.run_once()
        assert checkpoint is not None
        assert app.state.audit_checkpoint_store.list_checkpoints()
        # The alarm worker received the same store/keyring pair.
        assert app.state.operational_alarm_worker.checkpoint_store is not None
        assert app.state.operational_alarm_worker.checkpoint_keyring is not None

        listed = await client.get(ws_path)
        assert listed.status_code == 200, listed.text
        actions = {item["action"] for item in listed.json()["items"]}
        assert "pand32.audit_marker" in actions, listed.text

        # Nothing new to checkpoint: the periodic worker is a no-op, not an error.
        assert await loops.checkpoint_worker.run_once() is None
    finally:
        await _dispose_app(app)


@pytest.mark.asyncio
async def test_s3a_redis_transport_wipe_rebuild_and_lease_reap(
    migrated_db: PgTestUrls,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    redis_url: str,
) -> None:
    _prepare_env(monkeypatch, tmp_path, extra_env={"RED2PR_REDIS_URL": redis_url})
    app = _build_app(migrated_db, tmp_path)
    raw_redis = redis.Redis.from_url(redis_url)
    try:
        transport = app.state.queue_transport
        assert isinstance(transport, Red2PrQueueTransport)
        assert transport.probe_health() == ("healthy", None)
        # The durable queue service shares the same transport instance.
        assert app.state.task_queue_service.transport is transport

        _client, _csrf, _owner_id, ws_id, _repo_id = await _bootstrap(app, ws_slug="pand32-redis")
        factory = app.state.iam_service.session_factory
        now = _now()
        job = await app.state.task_queue_service.enqueue_job(
            workspace_id=ws_id,
            kind="repair.diagnose",
            resource_id=new_uuid7(now=now),
            correlation_id="corr-pand32-redis",
            max_attempts=3,
            now=now,
        )
        pending_key = f"red2pr:{WAKEUP_PENDING_SET_KEY}"
        assert raw_redis.smembers(pending_key)  # wakeup hint was published

        # Redis wipe loses hints only; the DB rebuild republishes them.
        raw_redis.flushall()
        assert not raw_redis.smembers(pending_key)
        await app.state.runtime_loops.run_once(now=now + timedelta(seconds=1))
        members = {
            m.decode("utf-8") if isinstance(m, bytes) else str(m)
            for m in raw_redis.smembers(pending_key)
        }
        assert job.id in members

        # Lease reap: an expired lease is reclaimed by the background loop.
        leased = await app.state.task_queue_service.acquire_next_lease(
            worker_id=new_uuid7(now=now), now=now
        )
        assert leased is not None and leased.job.id == job.id
        async with workspace_rls_session(factory, workspace_id=ws_id) as db:
            await db.execute(
                update(TaskJobModel)
                .where(TaskJobModel.id == job.id)
                .values(lease_expires_at=now - timedelta(seconds=1))
            )
        await app.state.runtime_loops.run_once(now=now + timedelta(seconds=5))
        async with workspace_rls_session(factory, workspace_id=ws_id) as db:
            row = await db.scalar(select(TaskJobModel).where(TaskJobModel.id == job.id))
            assert row is not None
            assert row.state == "queued"
    finally:
        raw_redis.connection_pool.disconnect()
        raw_redis.close()
        await _dispose_app(app)


@pytest.mark.asyncio
async def test_s3a_check_wiring_uses_no_network_transport(
    migrated_db: PgTestUrls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_env(
        monkeypatch,
        tmp_path,
        extra_env={"RED2PR_REDIS_URL": "redis://127.0.0.1:1/0"},
    )
    app = _build_app(migrated_db, tmp_path, check_wiring=True)
    try:
        # Even with a Redis URL set, --check-wiring performs zero network IO:
        # the transport stays in its explicit unconfigured fallback.
        assert isinstance(app.state.queue_transport, NullQueueTransport)
        status, _detail = app.state.queue_transport.probe_health()
        assert status == "unconfigured"
        assert app.state.audit_checkpoint_store is not None
    finally:
        await _dispose_app(app)


@pytest.mark.asyncio
async def test_s3a_telegram_and_s3_wiring_from_config_and_env(
    migrated_db: PgTestUrls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token_file = tmp_path / "telegram-token"
    token_file.write_text("12345:" + "A" * 32, encoding="utf-8")
    access_file = tmp_path / "s3-access"
    secret_file = tmp_path / "s3-secret"
    access_file.write_text("pand32-access-key", encoding="utf-8")
    secret_file.write_text("pand32-secret-key", encoding="utf-8")
    _prepare_env(
        monkeypatch,
        tmp_path,
        config_yaml=(
            "schema_version: 1\n"
            "instance:\n"
            "  deployment_mode: local\n"
            "  public_base_url: https://red2pr.example.invalid\n"
            "  storage_backend: s3-compatible\n"
            "notifications:\n"
            "  telegram_enabled: true\n"
            "  telegram_delivery_mode: polling\n"
        ),
        extra_env={
            "RED2PR_TELEGRAM_BOT_TOKEN_FILE": str(token_file),
            "RED2PR_TELEGRAM_BOT_USERNAME": "red2pr_pand32_bot",
            "RED2PR_S3_ENDPOINT_URL": "https://s3.example.invalid",
            "RED2PR_S3_BUCKET": "pand32-artifacts",
            "RED2PR_S3_ACCESS_KEY_FILE": str(access_file),
            "RED2PR_S3_SECRET_KEY_FILE": str(secret_file),
        },
    )
    app = _build_app(migrated_db, tmp_path)
    try:
        service = app.state.telegram_bot_service
        assert service is not None
        assert service.settings.mode == "polling"
        assert service.settings.bot_id == "primary"
        adapters = app.state.notification_dispatcher._adapters
        assert adapters.get("telegram") is service.notification_adapter
        store = app.state.artifact_store
        assert isinstance(store, S3CompatibleArtifactStore)
        assert store.bucket == "pand32-artifacts"
    finally:
        await _dispose_app(app)

    # S3 selected in config but not provisioned in env: fail closed, no local fallback.
    for name in ("RED2PR_S3_ENDPOINT_URL", "RED2PR_S3_BUCKET"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(RuntimeError, match="S3"):
        _build_app(migrated_db, tmp_path, data_dir_name="data-s3-missing")


@pytest.mark.asyncio
async def test_s3a_instance_outbox_and_backup_failed_emission(
    migrated_db: PgTestUrls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_env(monkeypatch, tmp_path)
    app = _build_app(migrated_db, tmp_path)
    try:
        client, csrf, owner_id, ws_id, _repo_id = await _bootstrap(app, ws_slug="pand32-instance")
        factory = app.state.iam_service.session_factory
        now = _now()
        operation_id = new_uuid7(now=now)
        async with instance_rls_session(factory, mode="instance_admin") as db:
            await enqueue_outbox_event(
                db,
                EventEnvelope(
                    event_id=new_uuid7(now=now),
                    type="backup.failed",
                    occurred_at=now,
                    workspace_id=None,
                    aggregate_id=operation_id,
                    aggregate_version=1,
                    correlation_id="corr-pand32-backup-failed",
                    payload=OperationsEventPayload(operation_id=operation_id, status="failed"),
                ),
                now=now,
            )

        dispatcher = app.state.notification_dispatcher
        result = await dispatcher.dispatch_instance_once()
        assert result.events_processed == 1
        assert result.inbox_items_created == 1
        # Idempotent: a second pass does not duplicate the projection.
        again = await dispatcher.dispatch_instance_once()
        assert again.events_processed == 0
        assert again.inbox_items_created == 0

        async with workspace_rls_session(factory, workspace_id=ws_id) as db:
            inbox_count = await db.scalar(
                select(func.count())
                .select_from(UserInboxItemModel)
                .where(
                    UserInboxItemModel.workspace_id == ws_id,
                    UserInboxItemModel.user_id == owner_id,
                    UserInboxItemModel.event_type == "backup.failed",
                )
            )
            assert inbox_count == 1

        # A backup attempt without provisioned backup env emits backup.failed.
        failed = await client.post(
            "/api/v1/system/backups",
            headers=_SUPPORT._csrf_headers(csrf),
            json={},
        )
        assert failed.status_code == 503, failed.text
        async with instance_rls_session(factory, mode="instance_admin") as db:
            emitted = list(
                await db.scalars(
                    select(OutboxEventModel).where(
                        OutboxEventModel.event_type == "backup.failed",
                        OutboxEventModel.workspace_id.is_(None),
                    )
                )
            )
            assert len(emitted) == 2
            correlations = {row.correlation_id for row in emitted}
            assert "corr-pand32-backup-failed" in correlations
            assert len(correlations) == 2
    finally:
        await _dispose_app(app)


@pytest.mark.asyncio
async def test_s3a_approval_expiry_sweep_expires_both_rows(
    migrated_db: PgTestUrls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_env(monkeypatch, tmp_path)
    app = _build_app(migrated_db, tmp_path)
    try:
        harness = SimpleNamespace(
            iam=app.state.iam_service,
            transport=httpx.ASGITransport(app=app),
            app_factory=app.state.iam_service.session_factory,
            artifact_store=app.state.artifact_store,
            budget_ledger=AtomicBudgetLedger(session_factory=app.state.iam_service.session_factory),
            state_machine=RepairSessionStateMachine(
                session_factory=app.state.iam_service.session_factory
            ),
            redactor=Redactor(),
        )
        factory = app.state.iam_service.session_factory
        _client, _csrf, owner_id, ws_id, repo_id = await _bootstrap(app, ws_slug="pand32-approval")
        now = _now()
        run_id, _job_id, _artifact_id, _fp = await _SUPPORT._seed_ci_run_job_and_log_artifact(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            head_sha="a" * 40,
            job_name="pytest",
            ci_failure_log="FAILED tests/test_sample.py::test_sample - AssertionError",
            now=now,
        )
        repair_id, _budget_id = await _SUPPORT._create_repair_session_with_budget(
            harness,
            workspace_id=ws_id,
            repository_id=repo_id,
            ci_run_id=run_id,
            base_sha="a" * 40,
            semantic_key="pand32-expiry",
            now=now,
        )
        approval_id = new_uuid7(now=now)
        async with workspace_rls_session(factory, workspace_id=ws_id) as db:
            await db.execute(
                update(RepairSessionModel)
                .where(RepairSessionModel.id == repair_id)
                .values(state="awaiting_approval", proof_grade="locally_verified")
            )
            db.add(
                ApprovalRequestModel(
                    id=approval_id,
                    workspace_id=ws_id,
                    repository_id=repo_id,
                    repair_id=repair_id,
                    intent_type="publish_draft_pr",
                    patch_digest="c" * 64,
                    base_sha="a" * 40,
                    target_ref="refs/heads/main",
                    policy_revision=1,
                    requested_by=owner_id,
                    risk_level="review",
                    scope_description="PAND-32 expiry sweep fixture",
                    sensitive_change=False,
                    expires_at=now - timedelta(minutes=5),
                    status="pending",
                    correlation_id="corr-pand32-approval-expiry",
                    created_at=now - timedelta(hours=2),
                )
            )

        expired = await app.state.runtime_loops.expire_due_approvals(now=now)
        assert expired == 1
        async with workspace_rls_session(factory, workspace_id=ws_id) as db:
            approval = await db.scalar(
                select(ApprovalRequestModel).where(ApprovalRequestModel.id == approval_id)
            )
            repair = await db.scalar(
                select(RepairSessionModel).where(RepairSessionModel.id == repair_id)
            )
            assert approval is not None and approval.status == "expired"
            assert repair is not None and repair.state == "expired"
        # Second sweep is a no-op.
        assert await app.state.runtime_loops.expire_due_approvals(now=now) == 0
    finally:
        await _dispose_app(app)


@pytest.mark.asyncio
async def test_s3a_non_bypassrls_gate(
    migrated_db: PgTestUrls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_env(
        monkeypatch,
        tmp_path,
        extra_env={"RED2PR_ENFORCE_NON_BYPASSRLS": "1"},
    )
    app = _build_app(migrated_db, tmp_path)
    admin_engine = create_app_engine(migrated_db.admin_url)
    try:
        # App role (red2pr_app) passes the gate.
        role = await app.state.runtime_loops.run_startup_checks()
        assert role
        # Superuser admin connection is refused when the gate is enabled.
        admin_factory = create_session_factory(admin_engine)
        with pytest.raises(Exception, match=r"BYPASSRLS|non-superuser|rolsuper"):
            await assert_non_bypassrls_if_enabled(admin_factory)
        # Disabled by default: no assertion is performed (before engine disposal).
        monkeypatch.delenv("RED2PR_ENFORCE_NON_BYPASSRLS", raising=False)
        assert await assert_non_bypassrls_if_enabled(admin_factory) is None
    finally:
        await admin_engine.dispose()
        await _dispose_app(app)


@pytest.mark.asyncio
async def test_s3a_file_ca_bundle_resolver_confinement(tmp_path: Path) -> None:
    root = tmp_path / "ca-bundles"
    resolver = FileCaBundleResolver(root)
    (root / "good.pem").write_text("PEMGOOD", encoding="utf-8")
    outside = tmp_path / "outside.pem"
    outside.write_text("PEMOUT", encoding="utf-8")
    (root / "link.pem").symlink_to(outside)

    assert await resolver.resolve_ca_pem("good") == "PEMGOOD"
    assert await resolver.resolve_ca_pem("../outside") is None
    assert await resolver.resolve_ca_pem("a/b") is None
    assert await resolver.resolve_ca_pem("a..b") is None
    assert await resolver.resolve_ca_pem("") is None
    assert await resolver.resolve_ca_pem(".hidden") is None
    assert await resolver.resolve_ca_pem("link") is None
    assert await resolver.resolve_ca_pem("missing") is None


@pytest.mark.asyncio
async def test_s3a_instance_dispatch_rejects_unknown_type_and_member(
    migrated_db: PgTestUrls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_env(monkeypatch, tmp_path)
    app = _build_app(migrated_db, tmp_path)
    try:
        _client, _csrf, owner_id, ws_id, _repo_id = await _bootstrap(app, ws_slug="pand32-scope")
        factory = app.state.iam_service.session_factory
        now = _now()
        member_id = new_uuid7(now=now)
        async with instance_rls_session(factory, mode="instance_admin") as db:
            db.add(
                UserModel(
                    id=member_id,
                    username="pand32-plain-member",
                    email="pand32-plain-member@example.invalid",
                    display_name="PAND32 Plain Member",
                    password_hash=hash_password("pand32-member-test-credential"),
                    is_instance_owner=False,
                    status="active",
                    created_at=now,
                    updated_at=now,
                )
            )
            await db.flush()
            db.add(
                MembershipModel(
                    id=new_uuid7(now=now),
                    workspace_id=ws_id,
                    user_id=member_id,
                    role="viewer",
                    created_at=now,
                    updated_at=now,
                )
            )
            # Bogus emitter: workspace-scoped type with NULL workspace, inserted
            # directly to bypass envelope validation (future-bug simulation).
            db.add(
                OutboxEventModel(
                    id=new_uuid7(now=now),
                    workspace_id=None,
                    workspace_seq=None,
                    event_type="repair.diagnosed",
                    schema_version=1,
                    repository_id=None,
                    session_id=None,
                    aggregate_id=new_uuid7(now=now),
                    aggregate_version=1,
                    correlation_id="corr-pand32-unknown-type",
                    causation_id=None,
                    payload={},
                    status="pending",
                    attempts=0,
                    next_attempt_at=now,
                    published_at=None,
                    last_error_code=None,
                    occurred_at=now,
                    created_at=now,
                )
            )
            operation_id = new_uuid7(now=now)
            await enqueue_outbox_event(
                db,
                EventEnvelope(
                    event_id=new_uuid7(now=now),
                    type="backup.failed",
                    occurred_at=now,
                    workspace_id=None,
                    aggregate_id=operation_id,
                    aggregate_version=1,
                    correlation_id="corr-pand32-known-type",
                    payload=OperationsEventPayload(operation_id=operation_id, status="failed"),
                ),
                now=now,
            )

        result = await app.state.notification_dispatcher.dispatch_instance_once()
        assert result.events_processed == 1
        async with workspace_rls_session(factory, workspace_id=ws_id) as db:
            owner_inbox = await db.scalar(
                select(func.count())
                .select_from(UserInboxItemModel)
                .where(UserInboxItemModel.user_id == owner_id)
            )
            member_inbox = await db.scalar(
                select(func.count())
                .select_from(UserInboxItemModel)
                .where(UserInboxItemModel.user_id == member_id)
            )
            unknown_projections = await db.scalar(
                select(func.count())
                .select_from(NotificationEventModel)
                .where(NotificationEventModel.correlation_id == "corr-pand32-unknown-type")
            )
            assert owner_inbox == 1
            assert member_inbox == 0
            assert unknown_projections == 0
    finally:
        await _dispose_app(app)


@pytest.mark.asyncio
async def test_s3a_instance_dispatch_pages_past_five_hundred_and_late_workspace(
    migrated_db: PgTestUrls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_env(monkeypatch, tmp_path)
    app = _build_app(migrated_db, tmp_path)
    try:
        client, csrf, owner_id, ws_id, _repo_id = await _bootstrap(app, ws_slug="pand32-page")
        factory = app.state.iam_service.session_factory
        dispatcher = app.state.notification_dispatcher
        now = _now()
        # Seed more than one 500-row scan window; the newest row carries the marker.
        async with instance_rls_session(factory, mode="instance_admin") as db:
            for index in range(505):
                operation_id = new_uuid7(now=now)
                await enqueue_outbox_event(
                    db,
                    EventEnvelope(
                        event_id=operation_id,
                        type="backup.failed",
                        occurred_at=now,
                        workspace_id=None,
                        aggregate_id=operation_id,
                        aggregate_version=1,
                        correlation_id=(
                            "corr-pand32-newest" if index == 504 else f"corr-pand32-bulk-{index}"
                        ),
                        payload=OperationsEventPayload(operation_id=operation_id, status="failed"),
                    ),
                    now=now,
                )

        async def _marker_inbox_count(workspace_id: str) -> int:
            async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
                return int(
                    await db.scalar(
                        select(func.count())
                        .select_from(UserInboxItemModel)
                        .join(
                            NotificationEventModel,
                            NotificationEventModel.id == UserInboxItemModel.event_id,
                        )
                        .where(
                            UserInboxItemModel.workspace_id == workspace_id,
                            NotificationEventModel.correlation_id == "corr-pand32-newest",
                        )
                    )
                    or 0
                )

        dispatched = False
        for _call in range(30):
            await dispatcher.dispatch_instance_once(limit=50)
            if await _marker_inbox_count(ws_id) == 1:
                dispatched = True
                break
        assert dispatched, "newest instance event never dispatched past the 500-row window"

        # A workspace created afterwards still receives earlier instance events.
        ws2_resp = await client.post(
            "/api/v1/workspaces",
            headers=_SUPPORT._csrf_headers(csrf),
            json={"name": "Pand32 Page Two", "slug": "pand32-page2"},
        )
        assert ws2_resp.status_code == 201, ws2_resp.text
        ws2_id = str(ws2_resp.json()["id"])
        late_dispatched = False
        for _call in range(40):
            await dispatcher.dispatch_instance_once(limit=50)
            if await _marker_inbox_count(ws2_id) == 1:
                late_dispatched = True
                break
        assert late_dispatched, "late-created workspace never received the newest event"

        # Keep polling until every seeded event reached the first workspace
        # (the scan cursor wraps past fully-projected windows), then two
        # consecutive zero-processed polls prove the re-poll no-op.
        async def _owner_total() -> int:
            async with workspace_rls_session(factory, workspace_id=ws_id) as db:
                return int(
                    await db.scalar(
                        select(func.count())
                        .select_from(UserInboxItemModel)
                        .where(UserInboxItemModel.user_id == owner_id)
                    )
                    or 0
                )

        for _call in range(60):
            if await _owner_total() == 505:
                break
            await dispatcher.dispatch_instance_once(limit=50)
        assert await _owner_total() == 505
        assert await _marker_inbox_count(ws_id) == 1
        assert await _marker_inbox_count(ws2_id) == 1
        zero_polls = 0
        for _call in range(60):
            result = await dispatcher.dispatch_instance_once(limit=50)
            zero_polls = zero_polls + 1 if result.events_processed == 0 else 0
            if zero_polls >= 2:
                break
        assert zero_polls >= 2
    finally:
        await _dispose_app(app)


@pytest.mark.asyncio
async def test_s3a_lifespan_recovers_interrupted_restore_via_admin_file(
    migrated_db: PgTestUrls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PAND-39 review fix: lifespan recovery resolves the admin DSN from
    RED2PR_ADMIN_DATABASE_URL_FILE only (the Compose topology), so a
    prepared interrupted restore is reconciled at startup, not skipped."""
    _prepare_env(monkeypatch, tmp_path)
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    # The pgserver fixture DSN database is the maintenance `postgres` DB
    # (rejected by _safe_database_name), so create a dedicated target
    # database and point the admin file at it, as a real restore would.
    target_db = f"r2pr_t_{uuid.uuid4().hex[:12]}"
    admin_engine = create_async_engine(migrated_db.admin_url)
    try:
        async with admin_engine.connect() as connection:
            await connection.execution_options(isolation_level="AUTOCOMMIT")
            await connection.execute(text(f"CREATE DATABASE {target_db}"))
    finally:
        await admin_engine.dispose()
    marker_path = backup_dir / "restore-recovery.json"
    marker_path.write_text(
        json.dumps(
            {
                "restore_id": str(uuid.uuid4()),
                "target": target_db,
                "staging": "r2pr_r_0123456789ab",
                "quarantine": "r2pr_q_0123456789ab",
                "phase": "prepared",
                "recovery_epoch": 1,
                "backup_id": str(uuid.uuid4()),
                "manifest_digest": "a" * 64,
                "plan_digest": "b" * 64,
            }
        ),
        encoding="utf-8",
    )
    admin_file = tmp_path / "admin_database_url"
    admin_file.write_text(
        make_url(migrated_db.admin_url)
        .set(database=target_db)
        .render_as_string(hide_password=False)
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("RED2PR_ADMIN_DATABASE_URL_FILE", str(admin_file))
    monkeypatch.setenv("RED2PR_BACKUP_DIRECTORY", str(backup_dir))
    monkeypatch.delenv("RED2PR_ADMIN_DATABASE_URL", raising=False)
    app = _build_app(migrated_db, tmp_path)
    try:
        async with app.router.lifespan_context(app):
            pass
        recovered = json.loads(marker_path.read_text(encoding="utf-8"))
        assert recovered["phase"] == "aborted"
    finally:
        await _dispose_app(app)
