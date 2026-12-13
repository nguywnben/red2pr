"""C9d webhook recovery fence + pool self-deadlock regressions (PAND-67, ADR-061 correction).

Defect 1 (SEC-020/SEC-035): provider webhooks were exempt from the middleware
``shared_operation_lease`` and instead took ``pg_advisory_lock_shared`` on the
application database. Advisory locks are database-scoped and production sets
``POSTGRES_DB=red2pr`` while the exclusive recovery lease locks on the
``postgres`` database, so webhooks committed writes through an active restore.
The fence test below therefore runs the whole app on a non-``postgres``
database (production shape): a GitHub and a GitLab POST must block while the
exclusive lease is held, then complete (202, maintenance off) or fail with
503 ``instance_maintenance`` (maintenance on) once it releases. On the
pre-fix base both POSTs complete immediately, so the blocked assertions fail.

Defect 2 (availability): ``ingest_webhook`` read the maintenance cache from
inside its own ``app_engine`` transaction, checking out a second connection
from the same pool per request on TTL expiry. The small-pool burst test
(``pool_size=2``, ``max_overflow=0``, short ``pool_timeout``) crosses an
expired cache with concurrent POSTs and asserts 0 timeouts / 0 503s; on the
pre-fix base the first holders deadlock against their own second checkout
until ``pool_timeout`` and the burst fails with 503s.

All tests drive the real FastAPI app (middleware included) over ASGI against
real PostgreSQL 16 (``pgserver``).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib.util
import json
import re
import sys
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from urllib.parse import urlparse, urlunparse

import httpx
import pytest

HARNESS_PATH = Path(__file__).resolve().parent.parent / "s7c_harness.py"
_spec = importlib.util.spec_from_file_location("s7c_harness", HARNESS_PATH)
assert _spec is not None and _spec.loader is not None
harness = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = harness
_spec.loader.exec_module(harness)

REPO_ROOT = Path(__file__).resolve().parents[4]
GH_FIXTURE_PATH = (
    REPO_ROOT / "contracts" / "fixtures" / "github" / "webhook_workflow_run_failed.json"
)
GL_FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "gitlab" / "webhook_pipeline_failed.json"
C9D_DATABASE = "red2pr_c9d_fence"
GL_LEGACY_SECRET = "c9d-gitlab-legacy-secret-do-not-use-in-prod"
_BLOCK_PROBE_SECONDS = 2.0


@pytest.fixture(scope="module")
def pg_stack() -> object:
    stack = harness.PgStack.start()
    try:
        yield stack
    finally:
        stack.stop()


def _database_named_url(base_url: str, database: str) -> str:
    parsed = urlparse(base_url)
    return urlunparse(
        (parsed.scheme, parsed.netloc, f"/{database}", parsed.params, parsed.query, parsed.fragment)
    )


@pytest.fixture(scope="module")
def non_postgres_stack(pg_stack: Any) -> Any:
    """Same pgserver cluster, but the app database is NOT ``postgres``.

    This is the production shape (``POSTGRES_DB=red2pr``) that the pre-fix
    tests missed: pgserver defaults its database to ``postgres``, which made
    the app-database lock and the lock-engine (``postgres``) lock accidentally
    land in the same database.
    """
    import psycopg

    from red2pr_control.db.engine import run_alembic_upgrade

    assert re.fullmatch(r"[a-z][a-z0-9_]*", C9D_DATABASE)
    with psycopg.connect(pg_stack.admin_dsn) as conn:
        conn.autocommit = True
        conn.execute(f"CREATE DATABASE {C9D_DATABASE}")
    admin_url = _database_named_url(pg_stack.admin_url, C9D_DATABASE)
    run_alembic_upgrade(
        admin_url,
        "head",
        app_role_name=harness.APP_ROLE_NAME,
        app_role_password=harness.APP_ROLE_PASSWORD,
    )
    return SimpleNamespace(
        admin_url=admin_url,
        app_url=_database_named_url(pg_stack.app_url, C9D_DATABASE),
    )


async def _seed_gitlab_legacy_connection(live: Any) -> str:
    """Seed a GitLab legacy-token connection + matching repository (fixture project 4401)."""
    from py_contracts.crypto import MasterKeyRing
    from py_contracts.primitives import new_uuid7
    from red2pr_control.core.redaction import Redactor
    from red2pr_control.db.base import ProviderConnectionModel, RepositoryModel
    from red2pr_control.db.rls import workspace_rls_session
    from red2pr_control.secrets.broker import SecretBroker, SecretBrokerProviderVault

    now = datetime.now(tz=UTC)
    broker = SecretBroker(
        key_ring=MasterKeyRing(active_version=1, keys={1: b"\x43" * 32}), redactor=Redactor()
    )
    vault = SecretBrokerProviderVault(broker)
    async with workspace_rls_session(live.app_factory, workspace_id=live.workspace_id) as db:
        secret_ref, secret_version = await vault.store_provider_credential(
            db,
            workspace_id=live.workspace_id,
            plaintext=GL_LEGACY_SECRET.encode("utf-8"),
            purpose="webhook_auth",
            now=now,
        )
        conn_id = str(new_uuid7(now=now))
        db.add(
            ProviderConnectionModel(
                id=conn_id,
                workspace_id=live.workspace_id,
                provider="gitlab",
                display_name="C9D GitLab",
                base_url="https://gitlab.com",
                status="ready",
                auth_mode="gitlab_legacy_token",
                external_installation_id=None,
                account_login="c9d-gitlab-account",
                webhook_secret_ref=secret_ref,
                webhook_secret_version=secret_version,
                capabilities_json={},
                granted_permissions_json={},
                checked_at=now,
                created_by_user_id=live.owner_id,
                version=1,
                created_at=now,
                updated_at=now,
            )
        )
        await db.flush()
        db.add(
            RepositoryModel(
                id=str(new_uuid7(now=now)),
                workspace_id=live.workspace_id,
                provider_connection_id=conn_id,
                external_repo_id="4401",
                name="acme-group/billing-api",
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
        await db.flush()
    return conn_id


@pytest.fixture(scope="module")
async def fence_live(non_postgres_stack: Any) -> AsyncIterator[Any]:
    fake = harness.FakeRedis.start()
    try:
        async with harness.live_app(non_postgres_stack, fake.url) as live:
            gl_connection_id = await _seed_gitlab_legacy_connection(live)
            yield SimpleNamespace(live=live, gitlab_connection_id=gl_connection_id)
    finally:
        fake.stop()


def _github_payload(live: Any, idx: int, delivery_id: str) -> tuple[bytes, dict[str, str]]:
    fixture = json.loads(GH_FIXTURE_PATH.read_text(encoding="utf-8"))
    stamp = live.now.strftime("%Y-%m-%dT%H:%M:%SZ")
    fixture["workflow_run"]["id"] = 6700 + idx
    for field_name in ("created_at", "updated_at", "run_started_at"):
        if field_name in fixture["workflow_run"]:
            fixture["workflow_run"][field_name] = stamp
    raw = json.dumps(fixture).encode("utf-8")
    digest = hmac.new(harness.WEBHOOK_SECRET.encode(), raw, hashlib.sha256).hexdigest()
    return raw, {
        "Content-Type": "application/json",
        "X-GitHub-Event": "workflow_run",
        "X-GitHub-Delivery": delivery_id,
        "X-Hub-Signature-256": f"sha256={digest}",
    }


def _hooks_client(live: Any) -> httpx.AsyncClient:
    """Cookie-free ASGI client for webhook POSTs.

    ``live.client`` carries the setup session cookie, and webhook ingress
    rejects any browser Cookie (``cookie_auth_forbidden_on_webhook``), so
    provider POSTs always go through a fresh client with no cookies.
    Middleware still applies: it is part of the ASGI stack under transport.
    """
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=live.app), base_url=harness.PUBLIC_BASE_URL
    )


async def _set_maintenance(live: Any, enabled: bool) -> None:
    from sqlalchemy import update

    from red2pr_control.db.base import InstanceModel
    from red2pr_control.db.rls import instance_rls_session
    from red2pr_control.operations.runtime import invalidate_maintenance_cache

    async with instance_rls_session(live.admin_factory, mode="instance_admin") as db:
        await db.execute(
            update(InstanceModel).values(
                maintenance_enabled=enabled,
                maintenance_reason="c9d-test" if enabled else None,
            )
        )
    invalidate_maintenance_cache(live.app_factory)


async def _post_blocks_until_lease_releases(
    *,
    live: Any,
    holder_factory: Any,
    provider: str,
    make_request: Any,
) -> Any:
    """POST one webhook under the exclusive lease; it must not complete until release."""
    from red2pr_control.operations.runtime import exclusive_recovery_lease

    async with exclusive_recovery_lease(holder_factory):
        task = asyncio.ensure_future(make_request())
        await asyncio.sleep(_BLOCK_PROBE_SECONDS)
        assert not task.done(), (
            f"{provider} webhook completed while the exclusive recovery lease was held "
            f"(database-scoped fence bypass on a non-postgres app database)"
        )
    return await asyncio.wait_for(task, timeout=30)


@pytest.fixture(scope="module")
async def holder_factory(non_postgres_stack: Any) -> AsyncIterator[Any]:
    """Separate engine/factory (distinct process shape) on the non-postgres app DB."""
    from red2pr_control.db.engine import create_app_engine, create_session_factory
    from red2pr_control.operations.runtime import dispose_operation_lock_engine

    engine = create_app_engine(non_postgres_stack.app_url)
    factory = create_session_factory(engine)
    try:
        yield factory
    finally:
        await dispose_operation_lock_engine(factory)
        await engine.dispose()


async def test_c9d_github_webhook_fenced_on_non_postgres_db(
    fence_live: Any, holder_factory: Any
) -> None:
    """SEC-020/SEC-035: GitHub POST blocks under exclusive lease, then 503s in maintenance."""
    live = fence_live.live
    assert urlparse(live.app_factory.kw["bind"].url.database or "").path == C9D_DATABASE

    async def _post(hooks: httpx.AsyncClient, delivery_id: str, idx: int) -> Any:
        raw, headers = _github_payload(live, idx, delivery_id)
        return await hooks.post(
            f"/api/v1/hooks/github/{live.connection_id}", content=raw, headers=headers
        )

    try:
        await _set_maintenance(live, enabled=False)
        async with _hooks_client(live) as hooks:
            resp = await _post_blocks_until_lease_releases(
                live=live,
                holder_factory=holder_factory,
                provider="github",
                make_request=lambda: _post(hooks, "c9d-gh-fence-1", 1),
            )
            assert resp.status_code == 202, resp.text[:300]

            await _set_maintenance(live, enabled=True)
            resp = await _post_blocks_until_lease_releases(
                live=live,
                holder_factory=holder_factory,
                provider="github",
                make_request=lambda: _post(hooks, "c9d-gh-fence-2", 2),
            )
            assert resp.status_code == 503, resp.text[:300]
            assert resp.json()["code"] == "instance_maintenance", resp.text[:300]
    finally:
        await _set_maintenance(live, enabled=False)


async def test_c9d_gitlab_webhook_fenced_on_non_postgres_db(
    fence_live: Any, holder_factory: Any
) -> None:
    """SEC-020/SEC-035: GitLab POST blocks under exclusive lease, then 503s in maintenance."""
    live = fence_live.live
    gl_body = GL_FIXTURE_PATH.read_bytes()

    def _headers(event_uuid: str) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "X-Gitlab-Event": "Pipeline Hook",
            "X-Gitlab-Event-UUID": event_uuid,
            "X-Gitlab-Token": GL_LEGACY_SECRET,
        }

    async def _post(hooks: httpx.AsyncClient, event_uuid: str) -> Any:
        return await hooks.post(
            f"/api/v1/hooks/gitlab/{fence_live.gitlab_connection_id}",
            content=gl_body,
            headers=_headers(event_uuid),
        )

    try:
        await _set_maintenance(live, enabled=False)
        async with _hooks_client(live) as hooks:
            resp = await _post_blocks_until_lease_releases(
                live=live,
                holder_factory=holder_factory,
                provider="gitlab",
                make_request=lambda: _post(hooks, "c9d-gl-fence-1"),
            )
            assert resp.status_code == 202, resp.text[:300]

            await _set_maintenance(live, enabled=True)
            resp = await _post_blocks_until_lease_releases(
                live=live,
                holder_factory=holder_factory,
                provider="gitlab",
                make_request=lambda: _post(hooks, "c9d-gl-fence-2"),
            )
            assert resp.status_code == 503, resp.text[:300]
            assert resp.json()["code"] == "instance_maintenance", resp.text[:300]
    finally:
        await _set_maintenance(live, enabled=False)


async def test_c9d_small_pool_burst_across_expired_maintenance_cache(
    pg_stack: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defect 2: concurrent POSTs on a 2-connection app pool across a cold cache lose nothing.

    Pre-fix, each ingest held one pooled connection and checked out a second
    for the maintenance cache, so the burst's first holders self-deadlocked
    until ``pool_timeout`` and failed with 503 ``webhook_persistence_unavailable``.
    """
    import red2pr_control.db.engine as engine_module
    from red2pr_control.operations.runtime import invalidate_maintenance_cache

    real_create_app_engine = engine_module.create_app_engine

    def _small_app_engine(database_url: str, **kwargs: Any) -> Any:
        kwargs.update(pool_size=2, max_overflow=0, pool_timeout=3.0)
        return real_create_app_engine(database_url, **kwargs)

    monkeypatch.setattr(engine_module, "create_app_engine", _small_app_engine)
    fake = harness.FakeRedis.start()
    try:
        async with harness.live_app(pg_stack, fake.url) as live, _hooks_client(live) as hooks:

            async def _post(idx: int) -> Any:
                raw, headers = _github_payload(live, 100 + idx, f"c9d-burst-{idx}")
                return await hooks.post(
                    f"/api/v1/hooks/github/{live.connection_id}", content=raw, headers=headers
                )

            warm = await _post(0)
            assert warm.status_code == 202, warm.text[:300]
            # Expire the maintenance cache so every burst request must refresh it.
            invalidate_maintenance_cache(live.app_factory)
            responses = await asyncio.wait_for(
                asyncio.gather(*[_post(i) for i in range(1, 9)]), timeout=60
            )
            codes = [resp.status_code for resp in responses]
            assert codes == [202] * 8, (
                f"small-pool burst across expired maintenance cache: codes={codes} "
                f"bodies={[resp.text[:200] for resp in responses]}"
            )
    finally:
        fake.stop()


async def test_c9d_relay_receive_once_fenced_on_non_postgres_db(
    fence_live: Any, holder_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SEC-020/SEC-035 relay leg (SA M-1): the non-middleware ingest path fences.

    ``CustomerWebhookRelayRunner.receive_once`` is the sole production caller
    that never passes through ``_SystemMaintenanceMiddleware`` (its
    ``run_forever`` loop), so it takes ``shared_operation_lease()`` itself.
    This test proves the wrap exists: maintenance enabled raises
    ``instance_maintenance`` without delegating, an exclusive lease on the
    ``postgres`` lock database (non-``postgres`` app database here) blocks
    the pull until release, and the disabled path still delegates. The pull
    seam ``_receive_once_fenced`` is stubbed — the fence, not the relay
    protocol, is under test. Removing the wrap fails (a) and (b).
    """
    from py_contracts.crypto import MasterKeyRing
    from py_contracts.extensions import RelayPullResponse
    from py_contracts.primitives import new_uuid7
    from red2pr_control.core.egress import EgressPolicyEngine
    from red2pr_control.core.errors import DependencyUnavailableError
    from red2pr_control.core.redaction import Redactor
    from red2pr_control.extensions.webhook_relay import CustomerWebhookRelayRunner
    from red2pr_control.operations.runtime import exclusive_recovery_lease
    from red2pr_control.secrets.broker import SecretBroker

    live = fence_live.live
    calls: list[tuple[str, str, str]] = []

    async def _fake_fenced(
        self: Any, *, workspace_id: str, connection_id: str, correlation_id: str
    ) -> RelayPullResponse:
        del self
        calls.append((workspace_id, connection_id, correlation_id))
        return RelayPullResponse(subscription_id=new_uuid7(), status="idle")

    monkeypatch.setattr(CustomerWebhookRelayRunner, "_receive_once_fenced", _fake_fenced)
    runner = CustomerWebhookRelayRunner(
        session_factory=live.app_factory,
        secret_broker=SecretBroker(
            key_ring=MasterKeyRing(active_version=1, keys={1: b"\x43" * 32}),
            redactor=Redactor(),
        ),
        egress_policy=EgressPolicyEngine(),
        webhook_ingest_service=cast(Any, SimpleNamespace()),
    )

    async def _receive() -> RelayPullResponse:
        return await runner.receive_once(
            workspace_id=live.workspace_id,
            connection_id=live.connection_id,
            correlation_id="c9d-relay-1",
        )

    try:
        # (c) Maintenance disabled: delegates to the fenced pull exactly once.
        await _set_maintenance(live, enabled=False)
        delegated = await _receive()
        assert delegated.status == "idle"
        assert calls == [(live.workspace_id, live.connection_id, "c9d-relay-1")]

        # (a) Maintenance enabled: fail closed before any pull/ingest work.
        calls.clear()
        await _set_maintenance(live, enabled=True)
        with pytest.raises(DependencyUnavailableError) as excinfo:
            await _receive()
        assert excinfo.value.code == "instance_maintenance"
        assert calls == [], "receive_once delegated while maintenance was enabled"

        # (b) Exclusive recovery lease held: the pull blocks until release.
        await _set_maintenance(live, enabled=False)
        calls.clear()
        async with exclusive_recovery_lease(holder_factory):
            task = asyncio.ensure_future(_receive())
            await asyncio.sleep(_BLOCK_PROBE_SECONDS)
            assert not task.done(), (
                "relay receive_once completed while the exclusive recovery lease "
                "was held (non-middleware fence leg missing)"
            )
            assert calls == []
        released = await asyncio.wait_for(task, timeout=30)
        assert released.status == "idle"
        assert calls == [(live.workspace_id, live.connection_id, "c9d-relay-1")]
    finally:
        await _set_maintenance(live, enabled=False)
