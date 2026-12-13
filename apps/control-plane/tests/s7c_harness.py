"""Shared live-stack harness for the S7C chaos/perf/dr suites (PAND-43).

Boots a real disposable PostgreSQL 16 (``pgserver``) migrated to Alembic
head plus a real TCP Redis 7 wire server (``fakeredis.TcpFakeServer``,
the same double the durable-queue integration suite drives the
unmodified Dramatiq RedisBroker against) and the real FastAPI app with a
claimed owner + seeded workspace/connection/repository. No route
interception: HTTP probes go through ASGI or real loopback TCP.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import threading
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx
import pgserver
from fakeredis import TcpFakeServer

PUBLIC_BASE_URL = "http://127.0.0.1:4280"
ORIGIN_HEADERS = {"Origin": PUBLIC_BASE_URL}
OWNER_PASSWORD = "S7cOwnerSup3rStr0ng!Pass#43"
WEBHOOK_SECRET = "s7c-webhook-secret-do-not-use-in-prod"
APP_ROLE_NAME = "red2pr_app"
APP_ROLE_PASSWORD = "red2pr_app_local_test_pw_43"


def admin_url_from(raw_uri: str) -> str:
    parsed = urlparse(raw_uri)
    # pgserver uses a unix socket: host empty, socket dir in ?host=... — preserve both.
    netloc = f"postgres@{parsed.hostname or ''}"
    if parsed.port:
        netloc += f":{parsed.port}"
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


def app_url_from(raw_uri: str) -> str:
    parsed = urlparse(raw_uri)
    host = parsed.hostname or ""
    port_part = f":{parsed.port}" if parsed.port else ""
    netloc = f"{APP_ROLE_NAME}:{APP_ROLE_PASSWORD}@{host}{port_part}"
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


@dataclass
class PgStack:
    raw_uri: str
    admin_url: str
    admin_dsn: str
    app_url: str
    pg_bin_dir: Path
    _tmp: tempfile.TemporaryDirectory[str] = field(repr=False)
    _server: Any = field(repr=False)

    @classmethod
    def start(cls, *, max_connections: int | None = None) -> PgStack:
        from red2pr_control.db.engine import run_alembic_upgrade

        tmp = tempfile.TemporaryDirectory(prefix="red2pr_s7c_pg_")
        server = pgserver.get_server(tmp.name, cleanup_mode="delete")
        if max_connections is not None:
            # Multi-worker stacks (ADR-061) hold per-worker app+fence pools;
            # PostgreSQL's default 100 connections would throttle them.
            if max_connections < 100:
                raise ValueError("max_connections must be >= 100")
            server.psql(f"ALTER SYSTEM SET max_connections = '{max_connections}'")
            pg_bin = Path(pgserver.__file__).parent / "pginstall" / "bin"
            restart = subprocess.run(  # noqa: S603 - pg_ctl binary + test-controlled datadir
                [
                    str(pg_bin / "pg_ctl"),
                    "restart",
                    "-D",
                    str(server.pgdata),
                    "-m",
                    "fast",
                    "-l",
                    str(Path(tmp.name) / "pg-restart.log"),
                ],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if restart.returncode != 0:
                raise RuntimeError(
                    f"pg_ctl restart for max_connections failed: {restart.stderr[-300:]}"
                )
            for _ in range(60):
                try:
                    server.psql("SELECT 1")
                    break
                except Exception:
                    time.sleep(0.5)
            else:
                raise RuntimeError("PostgreSQL did not become ready after max_connections restart")
        raw_uri = server.get_uri()
        admin_url = admin_url_from(raw_uri)
        run_alembic_upgrade(
            admin_url, "head", app_role_name=APP_ROLE_NAME, app_role_password=APP_ROLE_PASSWORD
        )
        return cls(
            raw_uri=raw_uri,
            admin_url=admin_url,
            admin_dsn=admin_url.replace("postgresql+psycopg://", "postgresql://", 1),
            app_url=app_url_from(raw_uri),
            pg_bin_dir=Path(pgserver.__file__).parent / "pginstall" / "bin",
            _tmp=tmp,
            _server=server,
        )

    def stop(self) -> None:
        # Best-effort teardown (PAND-66): a pgserver cleanup error (e.g.
        # rmtree racing a dying postmaster) must not surface as a fixture
        # teardown ERROR that creates a spurious failure or masks the
        # real test result. Retry with an immediate pg_ctl stop, then
        # always remove the temp dir.
        try:
            self._server.cleanup()
        except Exception:
            pgdata = getattr(self._server, "pgdata", None)
            if pgdata is not None:
                with suppress(Exception):
                    subprocess.run(  # noqa: S603 - pg_ctl binary + test-controlled datadir
                        [
                            str(self.pg_bin_dir / "pg_ctl"),
                            "stop",
                            "-m",
                            "immediate",
                            "-D",
                            str(pgdata),
                        ],
                        capture_output=True,
                        timeout=30,
                        check=False,
                    )
        finally:
            self._tmp.cleanup()


@dataclass
class FakeRedis:
    server: TcpFakeServer | None
    thread: threading.Thread | None
    url: str
    port: int
    external: bool = False

    @classmethod
    def start(cls) -> FakeRedis:
        # CI provisions a real Redis 7 service: honor RED2PR_TEST_REDIS_URL
        # (same convention as the durable-queue suite) when set; otherwise
        # boot the fakeredis TcpFakeServer double on loopback.
        external_url = os.environ.get("RED2PR_TEST_REDIS_URL")
        if external_url:
            import redis as redis_lib

            client = redis_lib.Redis.from_url(external_url)
            client.flushall()
            return cls(server=None, thread=None, url=external_url, port=0, external=True)
        server = TcpFakeServer(("127.0.0.1", 0), server_type="redis", server_version=(7, 0))
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = int(server.server_address[1])
        return cls(server=server, thread=thread, url=f"redis://127.0.0.1:{port}/0", port=port)

    def stop(self) -> None:
        if self.external or self.server is None:
            return
        self.server.shutdown()
        self.server.server_close()
        if self.thread is not None:
            self.thread.join(timeout=2.0)

    def restart_same_port(self) -> None:
        """Simulate a Redis process restart: old data is gone, same endpoint."""
        if self.external:
            # Cannot restart a shared CI service; FLUSHALL is the data-loss
            # equivalent the rebuild path must survive.
            import redis as redis_lib

            redis_lib.Redis.from_url(self.url).flushall()
            return
        port = self.port
        self.stop()
        assert self.server is not None
        server = TcpFakeServer(("127.0.0.1", port), server_type="redis", server_version=(7, 0))
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.server = server
        self.thread = thread


@dataclass
class LiveApp:
    app: Any
    app_factory: Any
    admin_factory: Any
    queue_svc: Any
    sweeper: Any
    transport: Any
    engines: list[Any]
    client: httpx.AsyncClient
    owner_csrf: str
    owner_id: str
    workspace_id: str
    workspace_slug: str
    connection_id: str
    repository_id: str
    now: datetime

    async def close(self) -> None:
        await self.client.aclose()
        if self.transport is not None:
            self.transport.close()
        for engine in self.engines:
            await engine.dispose()


@asynccontextmanager
async def live_app(stack: PgStack, redis_url: str) -> AsyncIterator[LiveApp]:
    from sqlalchemy import select

    from py_contracts.crypto import MasterKeyRing
    from py_contracts.primitives import new_uuid7
    from red2pr_control.api.app import create_app
    from red2pr_control.core.egress import EgressPolicyEngine
    from red2pr_control.core.redaction import Redactor
    from red2pr_control.db.base import InstanceModel, ProviderConnectionModel, RepositoryModel
    from red2pr_control.db.engine import (
        create_admin_engine,
        create_app_engine,
        create_session_factory,
        ensure_compatible_event_loop,
    )
    from red2pr_control.db.rls import workspace_rls_session
    from red2pr_control.iam.sessions import IamService
    from red2pr_control.integrations.github_app import GitHubAppAdapter
    from red2pr_control.integrations.gitlab_client import GitLabAdapter
    from red2pr_control.integrations.webhooks import WebhookIngestService
    from red2pr_control.orchestrator.dramatiq_broker import Red2PrQueueTransport
    from red2pr_control.orchestrator.queue import DurableTaskQueueService
    from red2pr_control.orchestrator.sweeper import QueueLeaseSweeper
    from red2pr_control.secrets.broker import (
        SecretBroker,
        SecretBrokerProviderVault,
        SecretBrokerTotpVault,
    )

    ensure_compatible_event_loop()
    admin_engine = create_admin_engine(stack.admin_url)
    app_engine = create_app_engine(stack.app_url)
    engines = [admin_engine, app_engine]
    admin_factory = create_session_factory(admin_engine)
    app_factory = create_session_factory(app_engine)
    now = datetime.now(tz=UTC)
    async with admin_factory() as session, session.begin():
        if await session.scalar(select(InstanceModel)) is None:
            session.add(
                InstanceModel(
                    id=new_uuid7(now=now),
                    deployment_mode="local",
                    public_base_url=PUBLIC_BASE_URL,
                )
            )
    kek_ring = MasterKeyRing(active_version=1, keys={1: b"\x43" * 32})
    broker = SecretBroker(key_ring=kek_ring, redactor=Redactor())
    iam = IamService(
        session_factory=app_factory,
        totp_vault=SecretBrokerTotpVault(broker),
        iam_seed_key=b"\x24" * 32,
        public_base_url=PUBLIC_BASE_URL,
        deployment_mode="local",
    )
    transport = Red2PrQueueTransport(redis_url=redis_url)
    queue_svc = DurableTaskQueueService(
        session_factory=app_factory,
        signing_key=iam.csrf_signing_key,
        transport=transport,
        redactor=Redactor(),
    )
    sweeper = QueueLeaseSweeper(session_factory=app_factory, transport=transport)
    provider_vault = SecretBrokerProviderVault(broker)
    egress = EgressPolicyEngine()
    webhook_svc = WebhookIngestService(
        session_factory=app_factory,
        github_adapter=GitHubAppAdapter(vault=provider_vault, egress_policy=egress),
        gitlab_adapter=GitLabAdapter(vault=provider_vault, egress_policy=egress),
    )
    app = create_app(
        iam_service=iam,
        task_queue_service=queue_svc,
        webhook_ingest_service=webhook_svc,
        notification_secret_broker=broker,
    )
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=PUBLIC_BASE_URL)
    live = LiveApp(
        app=app,
        app_factory=app_factory,
        admin_factory=admin_factory,
        queue_svc=queue_svc,
        sweeper=sweeper,
        transport=transport,
        engines=engines,
        client=client,
        owner_csrf="",
        owner_id="",
        workspace_id="",
        workspace_slug="s7c-ws",
        connection_id="",
        repository_id="",
        now=now,
    )
    try:
        raw_boot, _ = await iam.issue_bootstrap_token()
        csrf_resp = await client.get("/api/v1/auth/csrf")
        csrf_resp.raise_for_status()
        pre_csrf = str(csrf_resp.json()["csrf_token"])
        claim = await client.post(
            "/api/v1/setup/claim",
            headers={"X-CSRF-Token": pre_csrf, **ORIGIN_HEADERS},
            json={
                "bootstrap_token": raw_boot,
                "display_name": "S7C Owner",
                "email": "owner@s7c.local",
                "password": OWNER_PASSWORD,
            },
        )
        claim.raise_for_status()
        live.owner_csrf = str(claim.json()["csrf_token"])
        live.owner_id = str(claim.json()["user"]["id"])
        created = await client.post(
            "/api/v1/workspaces",
            headers={"X-CSRF-Token": live.owner_csrf, **ORIGIN_HEADERS},
            json={"name": "S7C Workspace", "slug": live.workspace_slug},
        )
        created.raise_for_status()
        live.workspace_id = str(created.json()["id"])
        async with workspace_rls_session(app_factory, workspace_id=live.workspace_id) as db:
            secret_ref, secret_version = await provider_vault.store_provider_credential(
                db,
                workspace_id=live.workspace_id,
                plaintext=WEBHOOK_SECRET.encode("utf-8"),
                purpose="webhook_auth",
                now=now,
            )
            live.connection_id = str(new_uuid7(now=now))
            db.add(
                ProviderConnectionModel(
                    id=live.connection_id,
                    workspace_id=live.workspace_id,
                    provider="github",
                    display_name="S7C GitHub",
                    base_url="https://api.github.com",
                    status="ready",
                    auth_mode="github_app",
                    external_installation_id="99001",
                    account_login="s7c-account",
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
            live.repository_id = str(new_uuid7(now=now))
            db.add(
                RepositoryModel(
                    id=live.repository_id,
                    workspace_id=live.workspace_id,
                    provider_connection_id=live.connection_id,
                    external_repo_id="700101",
                    name="s7c-owner/s7c-repo",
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
        yield live
    finally:
        await live.close()


def percentile(samples: list[float], pct: float) -> float | None:
    if not samples:
        return None
    ordered = sorted(samples)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = int(rank)
    if low >= len(ordered) - 1:
        return ordered[-1]
    frac = rank - low
    return ordered[low] + frac * (ordered[low + 1] - ordered[low])


async def serve_tcp(app: Any) -> tuple[Any, Any, str]:
    """Serve the ASGI app on a real loopback TCP socket; return (server, task, base_url)."""
    import uvicorn

    config = uvicorn.Config(app=app, host="127.0.0.1", port=0, log_level="warning")
    server = uvicorn.Server(config=config)
    task = asyncio_task(server.serve())
    await asyncio_wait_started(server)
    sock = _server_socket(server)
    port = int(sock.getsockname()[1])
    return (server, task, f"http://127.0.0.1:{port}")


def _server_socket(server: Any) -> Any:
    # uvicorn >=0.30 exposes listeners as server.servers; older as server.server.
    for attr in ("servers", "server"):
        value = getattr(server, attr, None)
        if value is None:
            continue
        candidates = value if isinstance(value, (list, tuple)) else [value]
        for candidate in candidates:
            sockets = getattr(candidate, "sockets", None)
            if sockets:
                return sockets[0]
    raise RuntimeError(f"cannot locate listening socket on {type(server)!r}")


def asyncio_task(coro: Any) -> Any:
    import asyncio

    return asyncio.create_task(coro)


async def asyncio_wait_started(server: Any) -> None:
    for _ in range(200):
        if getattr(server, "started", False):
            return
        await asyncio_sleep(0.05)
    raise RuntimeError("TCP server did not start")


async def asyncio_sleep(seconds: float) -> None:
    import asyncio

    await asyncio.sleep(seconds)


def csrf_headers(token: str) -> dict[str, str]:
    return {"X-CSRF-Token": token, **ORIGIN_HEADERS}


__all__ = [
    "PUBLIC_BASE_URL",
    "WEBHOOK_SECRET",
    "FakeRedis",
    "LiveApp",
    "PgStack",
    "admin_url_from",
    "app_url_from",
    "csrf_headers",
    "live_app",
    "percentile",
    "serve_tcp",
]
