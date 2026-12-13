"""Production & self-hosted control-plane ASGI composition root (`red2pr-control`)."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import gc
import hashlib
import os
import re
import ssl
import sys
import threading
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.types import ASGIApp, Receive, Scope, Send
from uvicorn.server import ServerState

from py_contracts.crypto import KeyRing, MasterKeyRing, export_ed25519_public_key_record
from red2pr_control.analytics_audit.audit_chain import (
    AuditCheckpointV1,
    ExternalCheckpointStore,
    append_audit_entry,
    create_audit_checkpoint,
    drain_audit_pending_standalone,
)
from red2pr_control.api.app import create_app
from red2pr_control.core.config import Red2PrConfig, load_config, parse_config_yaml
from red2pr_control.core.egress import EgressPolicyEngine
from red2pr_control.core.errors import ConflictError
from red2pr_control.core.keyring import is_dev_or_test_env, load_master_key_ring_from_file
from red2pr_control.core.logging import get_structured_logger
from red2pr_control.core.redaction import Redactor
from red2pr_control.db.base import ApprovalRequestModel, RepairSessionModel
from red2pr_control.db.engine import (
    assert_non_bypassrls_role,
    create_app_engine,
    create_session_factory,
    ensure_compatible_event_loop,
    run_alembic_upgrade,
)
from red2pr_control.db.rls import instance_rls_session, workspace_rls_session
from red2pr_control.extensions.webhook_relay import CustomerWebhookRelayRunner
from red2pr_control.iam.sessions import IamService
from red2pr_control.inference import (
    AgentProfileService,
    BoundedPatchAgentService,
    DiagnosisAgentService,
    MetaMuseInferenceService,
)
from red2pr_control.inference.budgets import AtomicBudgetLedger
from red2pr_control.integrations import (
    GitHubAppAdapter,
    GitHubIntegrationService,
    GitLabAdapter,
    LocalPollingService,
    MissedEventReconciler,
    WebhookIngestService,
)
from red2pr_control.notifications.telegram.adapter import TelegramApiClient
from red2pr_control.notifications.telegram.commands import TelegramBotSettings
from red2pr_control.notifications.telegram.poller import TelegramBotService
from red2pr_control.operations.setup_wizard import (
    DbEndpointAllowlistProvider,
    SetupStepRegistry,
    SetupWizardService,
)
from red2pr_control.orchestrator import (
    DurableTaskQueueService,
    MtlsH11Protocol,
    OperationReceiptService,
    ReproductionOrchestrator,
    RunnerProfileRegistry,
    WorkerBrokerService,
    WorkerCertificateAuthority,
)
from red2pr_control.orchestrator.dramatiq_broker import (
    NullQueueTransport,
    QueueWakeupTransport,
    Red2PrQueueTransport,
)
from red2pr_control.orchestrator.state_machine import RepairSessionStateMachine
from red2pr_control.orchestrator.sweeper import QueueLeaseSweeper
from red2pr_control.publisher.remote_observer import RemoteCiObserver
from red2pr_control.publisher.saga import PublisherSaga
from red2pr_control.repositories import RepositoryCatalogService
from red2pr_control.runtime_pipeline import RuntimePipelineCoordinator
from red2pr_control.secrets.broker import (
    SecretBroker,
    SecretBrokerProviderVault,
    SecretBrokerTotpVault,
)
from red2pr_control.triage_evidence import TriageEvidenceService
from red2pr_control.triage_evidence.artifact_store import (
    ArtifactStoreProtocol,
    LocalEncryptedArtifactStore,
    S3CompatibleArtifactStore,
)
from red2pr_control.triage_evidence.collector import CiRunCollectorService
from red2pr_control.triage_evidence.s3_sigv4 import S3Credentials
from red2pr_control.verification.service import VerificationService
from red2pr_control.verification.verifier import DeterministicVerifier

_DEFAULT_REPO_WEB_DIST = Path(__file__).resolve().parents[4] / "apps" / "web" / "dist"
_LOOPS_LOGGER = get_structured_logger("red2pr_control.runtime.loops")
_MTLS_LOGGER = get_structured_logger("red2pr_control.runtime.mtls")


class _SpaStaticFallbackApp:
    """Serve built SPA assets on non-API GET/HEAD paths while keeping `/api` & `/internal` pure."""

    def __init__(self, app: ASGIApp, dist_dir: Path) -> None:
        self._app = app
        self._dist_root = dist_dir.resolve(strict=True)
        self._index_file = self._dist_root / "index.html"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        if (
            method not in {"GET", "HEAD"}
            or path in {"/api", "/internal"}
            or path.startswith(("/api/", "/internal/"))
        ):
            await self._app(scope, receive, send)
            return

        rel = path.lstrip("/")
        if rel:
            candidate = (self._dist_root / rel).resolve(strict=False)
            if (
                candidate != self._dist_root
                and candidate.is_relative_to(self._dist_root)
                and not candidate.is_symlink()
                and candidate.is_file()
            ):
                cache_hdr = (
                    "public, max-age=31536000, immutable"
                    if rel.startswith("assets/")
                    else "no-cache"
                )
                resp = FileResponse(candidate, headers={"Cache-Control": cache_hdr})
                await resp(scope, receive, send)
                return
            if "." in Path(rel).name:
                await self._app(scope, receive, send)
                return

        resp = FileResponse(self._index_file, headers={"Cache-Control": "no-store"})
        await resp(scope, receive, send)


def resolve_web_dist_dir(explicit: Path | None = None) -> Path | None:
    """Resolve built `apps/web/dist` directory if available and containing `index.html`."""
    raw_env = os.environ.get("RED2PR_WEB_DIST_DIR", "").strip()
    target = explicit or (Path(raw_env).expanduser() if raw_env else _DEFAULT_REPO_WEB_DIST)
    try:
        resolved = target.resolve(strict=True)
    except OSError:
        return None
    index_path = resolved / "index.html"
    if index_path.is_file() and not index_path.is_symlink():
        return resolved
    return None


def wrap_with_spa_static_files(app: ASGIApp, *, web_dist_dir: Path | None = None) -> ASGIApp:
    """Wrap `app` with SPA static asset serving when a built frontend bundle exists."""
    resolved_dist = resolve_web_dist_dir(web_dist_dir)
    if resolved_dist is None:
        return app
    return _SpaStaticFallbackApp(app, resolved_dist)


def serve_uvicorn_app(config: uvicorn.Config, *, server: uvicorn.Server | None = None) -> None:
    """Run `uvicorn.Server` using `SelectorEventLoop` on Windows for `psycopg` async support."""
    srv = server or uvicorn.Server(config)
    if os.name == "nt":
        asyncio.run(srv.serve(), loop_factory=asyncio.SelectorEventLoop)
    else:
        srv.run()


def _is_internal_path(path: str) -> bool:
    return path == "/internal" or path.startswith("/internal/")


class _InternalPathGuardApp:
    """Restrict `/internal/v1/*` to exactly one listener (plaintext `404` or mTLS-only)."""

    def __init__(self, app: ASGIApp, *, allow_internal: bool) -> None:
        self._app = app
        self._allow_internal = allow_internal

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in {"http", "websocket"}:
            path = str(scope.get("path", "/"))
            if _is_internal_path(path) != self._allow_internal:
                await JSONResponse({"detail": "Not Found"}, status_code=404)(scope, receive, send)
                return
        await self._app(scope, receive, send)


def wrap_plain_http_app(app: ASGIApp) -> ASGIApp:
    """Plaintext listener app: `/internal/v1/*` is never reachable over HTTP 8080."""
    return _InternalPathGuardApp(app, allow_internal=False)


def wrap_mtls_app(app: ASGIApp) -> ASGIApp:
    """mTLS listener app: only `/internal/v1/*` worker routes are served on 8443."""
    return _InternalPathGuardApp(app, allow_internal=True)


def resolve_mtls_port(explicit: int | None = None) -> int:
    """Resolve internal mTLS port from `RED2PR_MTLS_PORT` (default 8443; `0` disables)."""
    if explicit is not None:
        value = explicit
    else:
        raw = os.environ.get("RED2PR_MTLS_PORT", "8443").strip() or "8443"
        try:
            value = int(raw)
        except ValueError as exc:
            raise RuntimeError(f"RED2PR_MTLS_PORT must be an integer port, got {raw!r}.") from exc
    if not 0 <= value <= 65535:
        raise RuntimeError(f"RED2PR_MTLS_PORT out of range (0-65535): {value}.")
    return value


def resolve_worker_count(explicit: int | None = None) -> int:
    """Resolve serving worker count from flag or `RED2PR_WORKERS` (default 1; ADR-061)."""
    if explicit is not None:
        value = explicit
    else:
        raw = os.environ.get("RED2PR_WORKERS", "").strip()
        if not raw:
            return 1
        try:
            value = int(raw)
        except ValueError as exc:
            raise RuntimeError(f"RED2PR_WORKERS must be an integer, got {raw!r}.") from exc
    if not 1 <= value <= 64:
        raise RuntimeError(f"RED2PR_WORKERS out of range (1..64): {value}.")
    return value


def build_plain_app_factory() -> ASGIApp:
    """Uvicorn worker factory for multi-worker serving (ADR-061, import-string entry)."""
    app = wrap_with_spa_static_files(wrap_plain_http_app(build_runtime_app()))
    _freeze_gc_after_startup()
    return app


def _freeze_gc_after_startup() -> None:
    """Exclude the startup object graph from cyclic GC scans (ADR-061 serving diet)."""
    gc.collect()
    gc.freeze()


async def _serve_mtls_supervisor(
    app: FastAPI,
    *,
    host: str,
    port: int,
    ready: threading.Event,
    failures: list[BaseException],
) -> None:
    """Serve the mTLS listener for the supervisor process (multi-worker mode).

    The supervisor's own app never runs lifespan (the mTLS protocol serves
    ASGI scopes directly with lifespan off), so no background tasks start
    here; loop leadership among the serving workers is fenced in lifespan.
    """
    try:
        broker = getattr(app.state, "worker_broker_service", None)
        if not isinstance(broker, WorkerBrokerService):
            raise RuntimeError(
                "WorkerBrokerService is not wired; refusing to start without mTLS CA."
            )
        broker_service: WorkerBrokerService = broker
        hostnames = resolve_mtls_hostnames()

        async def _issue_ssl_context() -> ssl.SSLContext:
            bundle = await broker_service.ca.issue_server_bundle(
                hostnames=hostnames,
                ip_addresses=("127.0.0.1", "::1"),
            )
            return bundle.build_ssl_context(cert_reqs=ssl.CERT_OPTIONAL)

        ssl_context = await _issue_ssl_context()
        config = build_mtls_uvicorn_config(
            wrap_mtls_app(app), host=host, port=port, ssl_context=ssl_context
        )
        await start_mtls_listener(config)
        ready.set()
        await asyncio.Event().wait()
    except BaseException as exc:
        # Log before recording: a failure after `ready.set()` otherwise
        # kills the daemon supervisor thread silently while the plaintext
        # workers keep serving without an mTLS listener (PAND-82).
        if isinstance(exc, asyncio.CancelledError):
            _MTLS_LOGGER.warning(
                "mTLS supervisor serve loop cancelled",
                extra={"event": "mtls.supervisor_cancelled", "ready": ready.is_set()},
            )
        else:
            _MTLS_LOGGER.exception(
                "mTLS supervisor serve loop failed",
                extra={
                    "event": "mtls.supervisor_failed",
                    "ready": ready.is_set(),
                    "error_code": type(exc).__name__,
                },
            )
        failures.append(exc)
        ready.set()


def _start_mtls_supervisor_thread(*, host: str, port: int) -> threading.Thread:
    """Start the supervisor mTLS thread; fail fast (30s) if it cannot bind."""
    ready = threading.Event()
    failures: list[BaseException] = []

    def _target() -> None:
        try:
            supervisor_app = build_runtime_app()
        except BaseException as exc:
            failures.append(exc)
            ready.set()
            return
        asyncio.run(
            _serve_mtls_supervisor(
                supervisor_app, host=host, port=port, ready=ready, failures=failures
            )
        )

    thread = threading.Thread(target=_target, name="red2pr-mtls-supervisor", daemon=True)
    thread.start()
    if not ready.wait(timeout=30):
        raise RuntimeError("mTLS supervisor thread did not become ready within 30s.")
    if failures:
        raise RuntimeError("mTLS supervisor failed to start.") from failures[0]
    return thread


_RFC1123_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


def resolve_mtls_hostnames() -> tuple[str, ...]:
    """Resolve and validate server-cert SAN hostnames (`RED2PR_MTLS_HOSTNAMES`).

    Defaults to `control,localhost` when unset. Every configured entry must
    be a valid RFC 1123 DNS hostname; malformed values (empty labels,
    leading/trailing hyphens, underscores, control characters, wildcards,
    overlong names) fail closed with `RuntimeError` instead of silently
    issuing a server certificate for a bogus SAN (PAND-6 Low).
    """
    raw = os.environ.get("RED2PR_MTLS_HOSTNAMES", "").strip()
    if not raw:
        return ("control", "localhost")
    parts = [part.strip() for part in raw.split(",")]
    names: list[str] = []
    for part in parts:
        if not part or _RFC1123_HOSTNAME_RE.match(part) is None:
            raise RuntimeError(
                f"RED2PR_MTLS_HOSTNAMES entries must be RFC 1123 DNS hostnames, got {part!r}."
            )
        if part not in names:
            names.append(part)
    return tuple(names)


def build_plain_uvicorn_config(app: ASGIApp, *, host: str, port: int) -> uvicorn.Config:
    """Build the plaintext control-plane (8080) `uvicorn.Config` (lifespan owner)."""
    return uvicorn.Config(
        app,
        host=host,
        port=port,
        server_header=False,
        date_header=False,
        access_log=False,
    )


def build_mtls_uvicorn_config(
    app: ASGIApp,
    *,
    host: str,
    port: int,
    ssl_context: ssl.SSLContext,
) -> uvicorn.Config:
    """Build the TLS 1.3 mTLS (8443) `uvicorn.Config` via `MtlsH11Protocol` (no lifespan)."""
    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        http=MtlsH11Protocol,
        lifespan="off",
        server_header=False,
        date_header=False,
        access_log=False,
    )
    config.load()
    config.ssl = ssl_context
    return config


class _TrackedMtlsH11Protocol(MtlsH11Protocol):
    """`MtlsH11Protocol` that registers its live transport in a caller-owned set."""

    def __init__(
        self,
        config: uvicorn.Config,
        server_state: ServerState,
        app_state: dict[str, Any],
        *,
        connections: set[asyncio.Transport],
    ) -> None:
        super().__init__(config=config, server_state=server_state, app_state=app_state)
        self._connections = connections

    def connection_made(  # type: ignore[override]
        self,
        transport: asyncio.Transport,
    ) -> None:
        super().connection_made(transport)
        self._connections.add(transport)

    def connection_lost(self, exc: Exception | None) -> None:
        self._connections.discard(self.transport)
        super().connection_lost(exc)


async def start_mtls_listener(
    config: uvicorn.Config,
    *,
    connections: set[asyncio.Transport] | None = None,
) -> asyncio.Server:
    """Bind the mTLS socket via `MtlsH11Protocol` + the config's TLS 1.3 `SSLContext`.

    Live transports are registered in `connections` (created when omitted) so callers
    can close pooled worker connections during shutdown: `Server.wait_closed()` alone
    also waits for active connections, so idle keep-alive clients would hang exit.
    """
    if config.ssl is None:
        raise RuntimeError("mTLS listener requires an SSL context (build_mtls_uvicorn_config).")
    registry = connections if connections is not None else set()
    server_state = ServerState()
    loop = asyncio.get_running_loop()
    return await loop.create_server(
        lambda: _TrackedMtlsH11Protocol(
            config=config, server_state=server_state, app_state={}, connections=registry
        ),
        host=config.host,
        port=config.port,
        ssl=config.ssl,
    )


async def serve_dual_listeners(
    plain_config: uvicorn.Config,
    *,
    mtls_app: ASGIApp,
    mtls_host: str,
    mtls_port: int,
    issue_ssl_context: Callable[[], Awaitable[ssl.SSLContext]],
) -> None:
    """Serve plaintext (lifespan owner) + mTLS listeners concurrently; fail fast on mTLS bind."""
    ssl_context = await issue_ssl_context()
    mtls_config = build_mtls_uvicorn_config(
        mtls_app, host=mtls_host, port=mtls_port, ssl_context=ssl_context
    )
    connections: set[asyncio.Transport] = set()
    mtls_listener = await start_mtls_listener(mtls_config, connections=connections)
    plain_server = uvicorn.Server(plain_config)
    plain_task = asyncio.create_task(plain_server.serve())
    try:
        await plain_task
    finally:
        mtls_listener.close()
        # Close pooled worker transports first: `wait_closed()` also waits for
        # active connections, so an idle keep-alive client would hang shutdown.
        for transport in list(connections):
            transport.close()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(mtls_listener.wait_closed(), timeout=5.0)
        if not plain_task.done():
            plain_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await plain_task


def serve_dual_uvicorn_app(
    plain_config: uvicorn.Config,
    *,
    mtls_app: ASGIApp,
    mtls_host: str,
    mtls_port: int,
    issue_ssl_context: Callable[[], Awaitable[ssl.SSLContext]],
) -> None:
    """Sync entrypoint for `serve_dual_listeners` (Selector loop on Windows)."""
    serve = serve_dual_listeners(
        plain_config,
        mtls_app=mtls_app,
        mtls_host=mtls_host,
        mtls_port=mtls_port,
        issue_ssl_context=issue_ssl_context,
    )
    if os.name == "nt":
        asyncio.run(serve, loop_factory=asyncio.SelectorEventLoop)
    else:
        asyncio.run(serve)


def _resolve_database_url() -> str:
    direct = os.environ.get("RED2PR_DATABASE_URL", "").strip()
    if direct:
        return direct
    url_file = os.environ.get("RED2PR_DATABASE_URL_FILE", "").strip()
    if url_file:
        return Path(url_file).read_text(encoding="utf-8").strip()
    raise RuntimeError(
        "Configure RED2PR_DATABASE_URL or RED2PR_DATABASE_URL_FILE before starting red2pr-control."
    )


def _resolve_admin_database_url() -> str:
    """Admin URL for --migrate/--print-schema-head (PAND-24 installer step 2).

    RED2PR_ADMIN_DATABASE_URL_FILE (installer-provisioned secret file under
    the 0700 canonical secrets directory)
    takes precedence; RED2PR_ADMIN_DATABASE_URL is the fallback. Fails closed
    when neither is configured, or when the configured file cannot be read.
    """
    url_file = os.environ.get("RED2PR_ADMIN_DATABASE_URL_FILE", "").strip()
    if url_file:
        resolved = Path(url_file).read_text(encoding="utf-8").strip()
        if not resolved:
            raise RuntimeError("RED2PR_ADMIN_DATABASE_URL_FILE is empty.")
        return resolved
    direct = os.environ.get("RED2PR_ADMIN_DATABASE_URL", "").strip()
    if direct:
        return direct
    raise RuntimeError(
        "Set RED2PR_ADMIN_DATABASE_URL_FILE or RED2PR_ADMIN_DATABASE_URL when "
        "passing --migrate or --print-schema-head."
    )


def print_schema_head() -> str:
    """Print the applied Alembic revision (installer rollback compat probe)."""
    admin_url = _resolve_admin_database_url()
    from sqlalchemy import create_engine, text

    engine = create_engine(admin_url)
    try:
        with engine.connect() as connection:
            row = connection.execute(text("SELECT version_num FROM alembic_version")).first()
    finally:
        engine.dispose()
    if row is None:
        raise RuntimeError("alembic_version table is empty; schema is not migrated.")
    return str(row[0])


def _resolve_master_key_ring() -> MasterKeyRing:
    if os.environ.get("RED2PR_MASTER_KEY_FILE", "").strip():
        return load_master_key_ring_from_file()
    bootstrap_secret = os.environ.get("RED2PR_BOOTSTRAP_ISSUER_SECRET", "").strip()
    if bootstrap_secret and is_dev_or_test_env():
        derived = hashlib.sha256(
            b"red2pr:runtime_master_kek:v1:" + bootstrap_secret.encode("utf-8")
        ).digest()
        return MasterKeyRing(active_version=1, keys={1: derived})
    raise RuntimeError(
        "Configure RED2PR_MASTER_KEY_FILE before starting; the bootstrap-derived "
        "fallback is only available in dev/test environments."
    )


def _derive_long_lived_key_material(
    key_ring: MasterKeyRing,
) -> tuple[bytes, bytes, Ed25519PrivateKey, KeyRing, str, str]:
    """Derive IAM/manifest/intent keys from the stable KEK version, not the active one.

    KEK rotation must only affect envelope encryption. Long-lived signing and
    recovery HMAC keys stay anchored to the lowest retained ring version with a
    version-bound manifest key id. The legacy active-derived public key is kept
    for verification continuity when it does not collide with the stable kid.
    """
    stable_version = key_ring.stable_version
    stable_kek = key_ring.get(stable_version)
    if stable_kek is None:
        raise RuntimeError("Stable master KEK version is missing from MasterKeyRing.")
    iam_seed = hashlib.sha256(b"red2pr:iam:seed:v1:" + stable_kek).digest()
    intent_signing_key = hashlib.sha256(b"red2pr:publisher:intent:v1:" + stable_kek).digest()
    manifest_seed = hashlib.sha256(b"red2pr:evidence:manifest:v1:" + stable_kek).digest()
    manifest_signer = Ed25519PrivateKey.from_private_bytes(manifest_seed)
    trust_domain = os.environ.get("RED2PR_EVIDENCE_TRUST_DOMAIN", "worker.red2pr.internal").strip()
    not_before = datetime.now(tz=UTC) - timedelta(days=1)
    records = [
        export_ed25519_public_key_record(
            private_key=manifest_signer,
            key_id=f"runtime-manifest-key-v{stable_version}",
            not_before=not_before,
            trust_domain=trust_domain,
        )
    ]
    active_kek = key_ring.get(key_ring.active_version)
    if key_ring.active_version != stable_version and stable_version != 1 and active_kek is not None:
        legacy_seed = hashlib.sha256(b"red2pr:evidence:manifest:v1:" + active_kek).digest()
        legacy_signer = Ed25519PrivateKey.from_private_bytes(legacy_seed)
        records.append(
            export_ed25519_public_key_record(
                private_key=legacy_signer,
                key_id="runtime-manifest-key-v1",
                not_before=not_before,
                trust_domain=trust_domain,
            )
        )
    manifest_key_id = f"runtime-manifest-key-v{stable_version}"
    return (
        iam_seed,
        intent_signing_key,
        manifest_signer,
        KeyRing(records),
        manifest_key_id,
        trust_domain,
    )


def _load_runtime_config() -> Red2PrConfig:
    """Load instance config from `RED2PR_CONFIG` YAML (env overrides apply) or env/defaults."""
    raw_path = os.environ.get("RED2PR_CONFIG", "").strip()
    if not raw_path:
        return load_config()
    config_path = Path(raw_path).expanduser()
    try:
        text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"RED2PR_CONFIG file could not be read: {config_path}") from exc
    return parse_config_yaml(text)


def _resolve_redis_url() -> str | None:
    """Redis URL from `RED2PR_REDIS_URL_FILE` (installer secret file) or env.

    The file form keeps the password out of container environment/argv
    inspection; it takes precedence over `RED2PR_REDIS_URL`. A configured
    but unreadable/empty file fails closed instead of silently falling
    back to the PostgreSQL-polling transport.
    """
    url_file = os.environ.get("RED2PR_REDIS_URL_FILE", "").strip()
    if url_file:
        try:
            resolved = Path(url_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise RuntimeError(f"RED2PR_REDIS_URL_FILE could not be read: {url_file}") from exc
        if not resolved:
            raise RuntimeError("RED2PR_REDIS_URL_FILE is empty.")
        return resolved
    raw = os.environ.get("RED2PR_REDIS_URL", "").strip()
    return raw or None


def _resolve_app_role_password() -> str | None:
    """`red2pr_app` password for `--migrate` role provisioning (ADR-056).

    `RED2PR_APP_DB_PASSWORD_FILE` (installer-provisioned secret file) takes
    precedence; `RED2PR_APP_DB_PASSWORD` is the dev/test fallback. Returns
    `None` when neither is configured (migration 0001 then keeps the role
    NOLOGIN, matching the pre-dual-role behavior for unmanaged installs).
    """
    url_file = os.environ.get("RED2PR_APP_DB_PASSWORD_FILE", "").strip()
    if url_file:
        try:
            resolved = Path(url_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise RuntimeError(
                f"RED2PR_APP_DB_PASSWORD_FILE could not be read: {url_file}"
            ) from exc
        if not resolved:
            raise RuntimeError("RED2PR_APP_DB_PASSWORD_FILE is empty.")
        return resolved
    direct = os.environ.get("RED2PR_APP_DB_PASSWORD", "").strip()
    return direct or None


def _build_queue_transport(
    *,
    redis_url: str | None,
    check_wiring: bool,
    redactor: Redactor,
) -> QueueWakeupTransport:
    """Redis+Dramatiq wakeup transport when `RED2PR_REDIS_URL` is set.

    Under `--check-wiring` the transport stays in its explicit unconfigured
    fallback so wiring verification performs zero network IO. Without a
    Redis URL, PostgreSQL polling remains the wakeup path (`NullQueueTransport`
    reports `unconfigured` truthfully in system status).
    """
    if redis_url is None or check_wiring:
        return NullQueueTransport()
    return Red2PrQueueTransport(redis_url=redis_url, redactor=redactor)


def _read_secret_file(env_name: str) -> str:
    raw_path = os.environ.get(env_name, "").strip()
    if not raw_path:
        raise RuntimeError(f"{env_name} must point to a secret file when this feature is enabled.")
    try:
        value = Path(raw_path).expanduser().read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RuntimeError(f"{env_name} file could not be read: {raw_path}") from exc
    if not value:
        raise RuntimeError(f"{env_name} file is empty: {raw_path}")
    return value


class FileCaBundleResolver:
    """Resolve `ca_ref` handles to PEM bundle files under `RED2PR_CA_BUNDLES_DIR`.

    Confined to the configured root (default `<data_dir>/ca-bundles`): handles
    must be plain file stems, and the resolved path must stay inside the root.
    Unknown handles resolve to `None` (system trust defaults apply).
    """

    def __init__(self, root_dir: Path) -> None:
        self._root = root_dir.resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    @property
    def root_dir(self) -> Path:
        return self._root

    async def resolve_ca_pem(self, ca_ref: str) -> str | None:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", ca_ref) or ".." in ca_ref:
            return None
        candidate = (self._root / f"{ca_ref}.pem").resolve()
        if not candidate.is_relative_to(self._root) or not candidate.is_file():
            return None

        def _read_nofollow(path: Path) -> str:
            # O_NOFOLLOW closes the resolve-then-read symlink-swap window: a
            # symlink swapped in after the containment check fails with ELOOP
            # instead of escaping the bundles root.
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags)
            with os.fdopen(fd, encoding="utf-8") as handle:
                return handle.read()

        try:
            return await asyncio.to_thread(_read_nofollow, candidate)
        except OSError:
            return None


def _non_bypassrls_enforced() -> bool:
    """Whether the non-BYPASSRLS startup gate is enforced (ADR-056).

    Fail-closed by default: an explicit `RED2PR_ENFORCE_NON_BYPASSRLS` of
    `0/false/no/off` disables the gate, an explicit truthy value enables
    it, and unset enables it everywhere except dev/test environments
    (`is_dev_or_test_env()`), where local pgserver harnesses connect with
    the bootstrap superuser. Compose sets the explicit `1` form.
    """
    raw = os.environ.get("RED2PR_ENFORCE_NON_BYPASSRLS", "").strip().lower()
    if raw in {"0", "false", "no", "off"}:
        return False
    if raw in {"1", "true", "yes", "on"}:
        return True
    return not is_dev_or_test_env()


async def assert_non_bypassrls_if_enabled(
    session_factory: async_sessionmaker[AsyncSession],
) -> str | None:
    """Assert the runtime DB role cannot bypass RLS (fail-closed by default).

    A SUPERUSER/BYPASSRLS runtime role fails startup instead of silently
    defeating tenant isolation; see `_non_bypassrls_enforced` for the
    explicit opt-out and dev/test exemption.
    """
    if not _non_bypassrls_enforced():
        return None
    async with session_factory() as session:
        return await assert_non_bypassrls_role(session)


def _derive_audit_checkpoint_material(
    key_ring: MasterKeyRing,
    *,
    trust_domain: str,
) -> tuple[Ed25519PrivateKey, KeyRing, str]:
    """Derive the audit-checkpoint signer from the stable KEK version (versioned keyring).

    Anchoring to `stable_version` keeps checkpoint signing stable across KEK
    rotation of the active version; the legacy active-derived record is kept
    for verification continuity when it does not collide with the stable kid.
    """
    stable_version = key_ring.stable_version
    stable_kek = key_ring.get(stable_version)
    if stable_kek is None:
        raise RuntimeError("Stable master KEK version is missing from MasterKeyRing.")
    seed = hashlib.sha256(b"red2pr:audit:checkpoint:v1:" + stable_kek).digest()
    signer = Ed25519PrivateKey.from_private_bytes(seed)
    key_id = f"runtime-audit-checkpoint-key-v{stable_version}"
    not_before = datetime.now(tz=UTC) - timedelta(days=1)
    records = [
        export_ed25519_public_key_record(
            private_key=signer,
            key_id=key_id,
            not_before=not_before,
            trust_domain=trust_domain,
        )
    ]
    active_kek = key_ring.get(key_ring.active_version)
    if key_ring.active_version != stable_version and stable_version != 1 and active_kek is not None:
        legacy_seed = hashlib.sha256(b"red2pr:audit:checkpoint:v1:" + active_kek).digest()
        legacy_signer = Ed25519PrivateKey.from_private_bytes(legacy_seed)
        records.append(
            export_ed25519_public_key_record(
                private_key=legacy_signer,
                key_id="runtime-audit-checkpoint-key-v1",
                not_before=not_before,
                trust_domain=trust_domain,
            )
        )
    return signer, KeyRing(records), key_id


class AuditCheckpointWorker:
    """Periodic signed audit checkpoint creation into the external store (PAND-32 S3A)."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        external_store: ExternalCheckpointStore,
        private_key: Ed25519PrivateKey,
        signer_key_id: str,
    ) -> None:
        self._session_factory = session_factory
        self._external_store = external_store
        self._private_key = private_key
        self._signer_key_id = signer_key_id

    async def run_once(self, *, now: datetime | None = None) -> AuditCheckpointV1 | None:
        """Checkpoint all uncheckpointed entries; `None` when there is nothing new."""
        ref_now = now.astimezone(UTC) if now is not None else datetime.now(tz=UTC)
        try:
            # Split-transaction drain (ADR-059 M1): chain staged entries and
            # release the chain lock before the checkpoint scan opens.
            await drain_audit_pending_standalone(self._session_factory)
            async with instance_rls_session(self._session_factory, mode="audit_verifier") as db:
                return await create_audit_checkpoint(
                    db,
                    external_store=self._external_store,
                    private_key=self._private_key,
                    signer_key_id=self._signer_key_id,
                    now=ref_now,
                )
        except ConflictError as exc:
            if exc.code == "audit_checkpoint_empty":
                return None
            raise


class RuntimeBackgroundLoops:
    """Crash-resilient background loops composed at runtime startup (PAND-32 S3A).

    Each cycle runs the worker/lease reconciler (which also sweeps expired
    queue leases), rebuilds Redis wakeup hints from PostgreSQL when a real
    transport is wired, expires due approvals, reconciles missed provider
    events, and signs a periodic audit checkpoint. The lease sweep runs every
    cycle (default 15s, inside the <=30s cadence bounding NFR-02 <=90s
    detection); reconciler and checkpoint tasks run on slower sub-cadences.
    """

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        worker_broker: WorkerBrokerService,
        reconciler: MissedEventReconciler,
        sweeper: QueueLeaseSweeper,
        checkpoint_worker: AuditCheckpointWorker,
        transport: QueueWakeupTransport,
        interval_seconds: float = 15.0,
        reconciler_every_cycles: int = 4,
        checkpoint_every_cycles: int = 2,
        approval_batch_size: int = 100,
    ) -> None:
        self._session_factory = session_factory
        self._worker_broker = worker_broker
        self._reconciler = reconciler
        self._sweeper = sweeper
        self._checkpoint_worker = checkpoint_worker
        self._transport = transport
        self._interval_seconds = max(1.0, interval_seconds)
        self._reconciler_every_cycles = max(1, reconciler_every_cycles)
        self._checkpoint_every_cycles = max(1, checkpoint_every_cycles)
        self._approval_batch_size = max(1, approval_batch_size)
        self._closed = False

    @property
    def checkpoint_worker(self) -> AuditCheckpointWorker:
        return self._checkpoint_worker

    async def run_startup_checks(self) -> str | None:
        """Fail-fast startup preconditions (currently the non-BYPASSRLS gate)."""
        return await assert_non_bypassrls_if_enabled(self._session_factory)

    async def expire_due_approvals(self, *, now: datetime, batch_size: int | None = None) -> int:
        """Expire pending approvals past `expires_at` and their awaiting repairs."""
        ref_now = now.astimezone(UTC)
        limit = max(1, batch_size or self._approval_batch_size)
        async with instance_rls_session(self._session_factory, mode="instance_admin") as db:
            pairs = list(
                (
                    await db.execute(
                        select(
                            ApprovalRequestModel.workspace_id,
                            ApprovalRequestModel.id,
                            ApprovalRequestModel.repair_id,
                        )
                        .where(
                            ApprovalRequestModel.status == "pending",
                            ApprovalRequestModel.expires_at <= ref_now,
                        )
                        .order_by(
                            ApprovalRequestModel.expires_at.asc(), ApprovalRequestModel.id.asc()
                        )
                        .limit(limit)
                    )
                ).all()
            )
        by_workspace: dict[str, list[tuple[str, str]]] = {}
        for ws_raw, approval_raw, repair_raw in pairs:
            by_workspace.setdefault(str(ws_raw), []).append((str(approval_raw), str(repair_raw)))

        expired = 0
        for ws_id, items in by_workspace.items():
            async with workspace_rls_session(self._session_factory, workspace_id=ws_id) as db:
                for approval_id, repair_id in items:
                    approval = await db.scalar(
                        select(ApprovalRequestModel)
                        .where(
                            ApprovalRequestModel.workspace_id == ws_id,
                            ApprovalRequestModel.id == approval_id,
                            ApprovalRequestModel.status == "pending",
                            ApprovalRequestModel.expires_at <= ref_now,
                        )
                        .with_for_update()
                    )
                    if approval is None:
                        continue
                    approval.status = "expired"
                    approval.version += 1
                    repair = await db.scalar(
                        select(RepairSessionModel)
                        .where(
                            RepairSessionModel.workspace_id == ws_id,
                            RepairSessionModel.id == repair_id,
                        )
                        .with_for_update()
                    )
                    if repair is not None and repair.state == "awaiting_approval":
                        repair.state = "expired"
                        repair.version += 1
                    await db.flush()
                    await append_audit_entry(
                        db,
                        workspace_id=ws_id,
                        actor_type="system",
                        actor_id="approval_expiry_sweeper",
                        action="approval.expired",
                        target=f"approval_request:{approval_id}",
                        decision="allow",
                        reason_code="approval_expired",
                        correlation_id=approval.correlation_id,
                        occurred_at=ref_now,
                        metadata={"repair_id": repair_id},
                    )
                    expired += 1
        return expired

    async def drain_pending_audit_entries(self) -> int:
        """Chain staged webhook audit entries into ``audit_log`` (ADR-059).

        Per-batch standalone transactions (PAND-66) bound hash-chain
        lock hold time on the leader instead of one unbounded drain tx.
        """
        from red2pr_control.analytics_audit.audit_chain import drain_audit_pending_standalone

        return await drain_audit_pending_standalone(self._session_factory)

    async def _guarded(self, task_name: str, coro_factory: Callable[[], Any]) -> None:
        try:
            await coro_factory()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # Surface the structured error code/detail (e.g. a poisoned
            # audit_pending row's staging_id in the drain detail) so the
            # failing row is locatable from logs alone (ADR-059).
            _LOOPS_LOGGER.warning(
                "Runtime background loop task failed; continuing",
                extra={
                    "event": "runtime.background_loop_task_error",
                    "error_code": getattr(exc, "code", None) or type(exc).__name__,
                    "error_detail": str(getattr(exc, "detail", "") or "")[:300],
                    "task": task_name,
                },
            )

    async def run_once(self, *, now: datetime | None = None) -> None:
        """Run one full cycle now (all tasks); used by tests and the loop."""
        await self._run_cycle(
            now or datetime.now(tz=UTC),
            include_reconciler=True,
            include_checkpoint=True,
        )

    async def _run_cycle(
        self,
        ref_now: datetime,
        *,
        include_reconciler: bool,
        include_checkpoint: bool,
    ) -> None:
        await self._guarded(
            "worker_lease_reconcile",
            lambda: self._worker_broker.reconcile_stale_workers_and_leases(
                now=ref_now, correlation_id="runtime-background-loops"
            ),
        )
        if isinstance(self._transport, Red2PrQueueTransport):
            await self._guarded(
                "transport_rebuild",
                lambda: self._sweeper.rebuild_transport_from_db(now=ref_now),
            )
        await self._guarded(
            "approval_expiry",
            lambda: self.expire_due_approvals(now=ref_now),
        )
        await self._guarded(
            "audit_pending_drain",
            lambda: self.drain_pending_audit_entries(),
        )
        if include_reconciler:
            await self._guarded(
                "missed_event_reconcile",
                lambda: self._reconciler.reconcile_all_connections(now=ref_now),
            )
        if include_checkpoint:
            await self._guarded(
                "audit_checkpoint",
                lambda: self._checkpoint_worker.run_once(now=ref_now),
            )

    async def run_forever(self) -> None:
        """Run cycles until cancelled; fenced by the shared recovery lease."""
        from red2pr_control.operations.runtime import shared_operation_lease

        if isinstance(self._transport, Red2PrQueueTransport):
            try:
                self._transport.start_worker()
            except Exception as exc:
                _LOOPS_LOGGER.warning(
                    "Queue transport worker failed to start; PostgreSQL polling continues",
                    extra={
                        "event": "runtime.transport_worker_start_error",
                        "error_code": type(exc).__name__,
                    },
                )
        cycle = 0
        while True:
            try:
                async with shared_operation_lease(self._session_factory) as state:
                    if not state.enabled:
                        cycle += 1
                        await self._run_cycle(
                            datetime.now(tz=UTC),
                            include_reconciler=cycle % self._reconciler_every_cycles == 1,
                            include_checkpoint=cycle % self._checkpoint_every_cycles == 1,
                        )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                _LOOPS_LOGGER.warning(
                    "Runtime background loops iteration failed; continuing",
                    extra={
                        "event": "runtime.background_loops_error",
                        "error_code": type(exc).__name__,
                    },
                )
            await asyncio.sleep(self._interval_seconds)

    async def aclose(self) -> None:
        """Stop the Dramatiq transport worker and close Redis resources."""
        if self._closed:
            return
        self._closed = True
        if isinstance(self._transport, Red2PrQueueTransport):
            await asyncio.to_thread(self._transport.close)


def _build_telegram_bot_service(
    cfg: Red2PrConfig,
    *,
    session_factory: async_sessionmaker[AsyncSession],
    egress_policy: EgressPolicyEngine,
    ca_resolver: FileCaBundleResolver,
) -> TelegramBotService | None:
    """Wire the Telegram bot runtime when `notifications.telegram_enabled` is set.

    The bot token (and webhook secret in webhook mode) come from installer
    secret files (`RED2PR_TELEGRAM_BOT_TOKEN_FILE` /
    `RED2PR_TELEGRAM_WEBHOOK_SECRET_FILE`), never plaintext config. In polling
    mode the webhook secret is unused by `setWebhook`; a stable value derived
    from the token itself satisfies the settings invariant without inventing
    a second stored secret.
    """
    if not cfg.notifications.telegram_enabled:
        return None
    username = os.environ.get("RED2PR_TELEGRAM_BOT_USERNAME", "").strip()
    if not username:
        raise RuntimeError(
            "RED2PR_TELEGRAM_BOT_USERNAME must be configured when telegram_enabled=true."
        )
    mode = cfg.notifications.telegram_delivery_mode
    parsed_base = urlsplit(cfg.instance.public_base_url)
    loopback_polling_http = (
        mode == "polling"
        and parsed_base.scheme == "http"
        and parsed_base.hostname in {"127.0.0.1", "localhost", "::1"}
    )
    if parsed_base.scheme != "https" and not loopback_polling_http:
        raise RuntimeError(
            "Telegram wiring requires an https:// instance.public_base_url "
            "(RED2PR_PUBLIC_BASE_URL), or loopback http:// in polling mode; "
            "refusing to start with an insecure base URL."
        )
    token = _read_secret_file("RED2PR_TELEGRAM_BOT_TOKEN_FILE")
    if mode == "webhook":
        webhook_secret = _read_secret_file("RED2PR_TELEGRAM_WEBHOOK_SECRET_FILE")
    else:
        webhook_secret = hashlib.sha256(
            b"red2pr:telegram:webhook-secret:v1:" + token.encode("utf-8")
        ).hexdigest()
    settings = TelegramBotSettings(
        bot_id=os.environ.get("RED2PR_TELEGRAM_BOT_ID", "primary").strip() or "primary",
        username=username,
        mode=mode,
        public_base_url=cfg.instance.public_base_url,
        token=token,
        webhook_secret=webhook_secret,
    )
    api = TelegramApiClient(
        token=token,
        egress_policy=egress_policy,
        ca_bundle_resolver=ca_resolver,
    )
    return TelegramBotService(settings=settings, session_factory=session_factory, api=api)


def _build_artifact_store(
    cfg: Red2PrConfig,
    *,
    data_dir: Path,
    key_ring: MasterKeyRing,
    egress_policy: EgressPolicyEngine,
    ca_bundle_resolver: FileCaBundleResolver | None = None,
) -> ArtifactStoreProtocol:
    """Select the artifact store from `instance.storage_backend` (fail closed for S3)."""
    if cfg.instance.storage_backend != "s3-compatible":
        return LocalEncryptedArtifactStore(
            root_dir=data_dir / "artifacts",
            key_ring=key_ring,
        )
    endpoint_url = os.environ.get("RED2PR_S3_ENDPOINT_URL", "").strip()
    bucket = os.environ.get("RED2PR_S3_BUCKET", "").strip()
    if not endpoint_url or not bucket:
        raise RuntimeError(
            "S3 artifact storage (storage_backend=s3-compatible) requires "
            "RED2PR_S3_ENDPOINT_URL and RED2PR_S3_BUCKET; refusing a silent local fallback."
        )
    region = os.environ.get("RED2PR_S3_REGION", "us-east-1").strip() or "us-east-1"
    return S3CompatibleArtifactStore(
        endpoint_url=endpoint_url,
        bucket=bucket,
        credentials=S3Credentials(
            access_key_id=_read_secret_file("RED2PR_S3_ACCESS_KEY_FILE"),
            secret_access_key=_read_secret_file("RED2PR_S3_SECRET_KEY_FILE"),
            region=region,
        ),
        key_ring=key_ring,
        egress_policy=egress_policy,
        ca_bundle_resolver=ca_bundle_resolver,
    )


def build_runtime_app(
    *,
    database_url: str | None = None,
    data_dir: Path | None = None,
    pricing_catalog_refresh_enabled: bool = True,
    check_wiring: bool = False,
) -> FastAPI:
    """Build a fully wired `FastAPI` control-plane application backed by PostgreSQL."""
    ensure_compatible_event_loop()
    resolved_db_url = database_url or _resolve_database_url()
    key_ring = _resolve_master_key_ring()
    default_data_dir = Path.home() / ".local" / "share" / "red2pr"
    resolved_data_dir = (
        data_dir or Path(os.environ.get("RED2PR_DATA_DIR", str(default_data_dir))).expanduser()
    ).resolve()
    resolved_data_dir.mkdir(parents=True, exist_ok=True)

    cfg = _load_runtime_config()
    # App pool 10+20 (ADR-061 criterion margin): slice bursts hold the
    # workspace connection for most of each delivery; the default 5+10
    # queued otherwise. Worst-case connections per worker process become
    # 30 app + 64 fence — size PostgreSQL max_connections accordingly.
    # pool_pre_ping off (ADR-061): the RLS checkout probe doubles as the
    # liveness check; a dead pooled connection fails one request closed
    # (503, provider/operator retry) and is discarded by the pool.
    app_engine = create_app_engine(
        resolved_db_url, pool_size=10, max_overflow=20, pool_pre_ping=False
    )
    session_factory = create_session_factory(app_engine)
    redactor = Redactor()
    secret_broker = SecretBroker(key_ring=key_ring, redactor=redactor)
    totp_vault = SecretBrokerTotpVault(secret_broker)
    provider_vault = SecretBrokerProviderVault(secret_broker)

    (
        iam_seed,
        intent_signing_key,
        manifest_signer,
        manifest_keyring,
        manifest_key_id,
        trust_domain,
    ) = _derive_long_lived_key_material(key_ring)

    iam = IamService(
        session_factory=session_factory,
        totp_vault=totp_vault,
        iam_seed_key=iam_seed,
        public_base_url=cfg.instance.public_base_url,
        deployment_mode=cfg.instance.deployment_mode,
    )
    step_registry = SetupStepRegistry()
    setup_service = SetupWizardService(
        iam_service=iam,
        step_registry=step_registry,
        redactor=redactor,
    )
    egress_policy = EgressPolicyEngine(
        allowlist_provider=DbEndpointAllowlistProvider(session_factory)
    )
    ca_resolver = FileCaBundleResolver(
        Path(
            os.environ.get("RED2PR_CA_BUNDLES_DIR", "").strip() or resolved_data_dir / "ca-bundles"
        )
    )
    artifact_store = _build_artifact_store(
        cfg,
        data_dir=resolved_data_dir,
        key_ring=key_ring,
        egress_policy=egress_policy,
        ca_bundle_resolver=ca_resolver,
    )
    queue_transport = _build_queue_transport(
        redis_url=_resolve_redis_url(),
        check_wiring=check_wiring,
        redactor=redactor,
    )
    queue_service = DurableTaskQueueService(
        session_factory=session_factory,
        signing_key=iam.csrf_signing_key,
        transport=queue_transport,
        redactor=redactor,
    )
    op_receipts = OperationReceiptService(session_factory=session_factory)
    worker_broker = WorkerBrokerService(
        session_factory=session_factory,
        signing_key=iam.csrf_signing_key,
        queue_service=queue_service,
        artifact_store=artifact_store,
        master_key_ring=key_ring,
        redactor=redactor,
        transport=queue_transport,
    )
    gh_adapter = GitHubAppAdapter(
        vault=provider_vault, egress_policy=egress_policy, ca_bundle_resolver=ca_resolver
    )
    gl_adapter = GitLabAdapter(
        vault=provider_vault, egress_policy=egress_policy, ca_bundle_resolver=ca_resolver
    )
    integration_service = GitHubIntegrationService(
        session_factory=session_factory,
        signing_key=iam.csrf_signing_key,
        vault=provider_vault,
        github_adapter=gh_adapter,
        gitlab_adapter=gl_adapter,
        redactor=redactor,
    )
    webhook_service = WebhookIngestService(
        session_factory=session_factory,
        github_adapter=gh_adapter,
        gitlab_adapter=gl_adapter,
        integration_service=integration_service,
        redactor=redactor,
    )
    poller = LocalPollingService(
        session_factory=session_factory,
        github_adapter=gh_adapter,
        gitlab_adapter=gl_adapter,
        integration_service=integration_service,
    )
    reconciler = MissedEventReconciler(
        session_factory=session_factory,
        github_adapter=gh_adapter,
        gitlab_adapter=gl_adapter,
        poller=poller,
        integration_service=integration_service,
    )
    catalog_service = RepositoryCatalogService(
        session_factory=session_factory,
        signing_key=iam.csrf_signing_key,
        instance_config=cfg,
        redactor=redactor,
    )
    collector_service = CiRunCollectorService(
        session_factory=session_factory,
        artifact_store=artifact_store,
        github_adapter=gh_adapter,
        gitlab_adapter=gl_adapter,
        redactor=redactor,
    )
    triage_service = TriageEvidenceService(
        session_factory=session_factory,
        signing_key=iam.csrf_signing_key,
        artifact_store=artifact_store,
    )
    budget_ledger = AtomicBudgetLedger(
        session_factory=session_factory,
        redactor=redactor,
    )
    meta_service = MetaMuseInferenceService(
        iam_service=iam,
        secret_broker=secret_broker,
        budget_ledger=budget_ledger,
        egress_policy=egress_policy,
        ca_bundle_resolver=ca_resolver,
        redactor=redactor,
    )
    agent_profiles = AgentProfileService(
        session_factory=session_factory,
        iam_service=iam,
        meta_inference_service=meta_service,
    )
    state_machine = RepairSessionStateMachine(session_factory=session_factory)
    profile_registry = RunnerProfileRegistry()
    reproducer = ReproductionOrchestrator(
        session_factory=session_factory,
        worker_broker=worker_broker,
        profile_registry=profile_registry,
        redactor=redactor,
    )
    diagnosis_agent = DiagnosisAgentService(
        session_factory=session_factory,
        state_machine=state_machine,
        meta_inference_service=meta_service,
        agent_profile_service=agent_profiles,
        artifact_store=artifact_store,
        profile_registry=profile_registry,
        redactor=redactor,
    )
    patch_agent = BoundedPatchAgentService(
        session_factory=session_factory,
        state_machine=state_machine,
        reproduction_orchestrator=reproducer,
        meta_inference_service=meta_service,
        agent_profile_service=agent_profiles,
        budget_ledger=budget_ledger,
        artifact_store=artifact_store,
        profile_registry=profile_registry,
        redactor=redactor,
    )
    verifier = DeterministicVerifier(keyring=manifest_keyring)
    verification_service = VerificationService(
        session_factory=session_factory,
        verifier=verifier,
        state_machine=state_machine,
        manifest_keyring=manifest_keyring,
        evidence_trust_domain=trust_domain,
    )
    publisher_saga = PublisherSaga(
        session_factory=session_factory,
        integrations=integration_service,
        artifact_store=artifact_store,
        manifest_keyring=manifest_keyring,
        evidence_trust_domain=trust_domain,
        intent_signing_key=intent_signing_key,
        state_machine=state_machine,
    )
    remote_observer = RemoteCiObserver(
        session_factory=session_factory,
        integrations=integration_service,
        state_machine=state_machine,
    )
    pipeline_coordinator = RuntimePipelineCoordinator(
        session_factory=session_factory,
        queue_service=queue_service,
        collector_service=collector_service,
        state_machine=state_machine,
        diagnosis_agent=diagnosis_agent,
        patch_agent=patch_agent,
        reproducer=reproducer,
        worker_broker=worker_broker,
        verification_service=verification_service,
        verifier=verifier,
        publisher_saga=publisher_saga,
        integration_service=integration_service,
        catalog_service=catalog_service,
        artifact_store=artifact_store,
        profile_registry=profile_registry,
        manifest_signer=manifest_signer,
        manifest_key_id=manifest_key_id,
        manifest_keyring=manifest_keyring,
        evidence_trust_domain=trust_domain,
        polling_service=poller,
        remote_observer=remote_observer,
    )

    # Audit checkpoints: externally replicated signed checkpoints make verified
    # audit search/exports and alarm verification live (was a permanent 503).
    checkpoint_signer, checkpoint_keyring, checkpoint_key_id = _derive_audit_checkpoint_material(
        key_ring, trust_domain=trust_domain
    )
    audit_checkpoint_store = ExternalCheckpointStore(resolved_data_dir / "audit-checkpoints")
    checkpoint_worker = AuditCheckpointWorker(
        session_factory=session_factory,
        external_store=audit_checkpoint_store,
        private_key=checkpoint_signer,
        signer_key_id=checkpoint_key_id,
    )
    telegram_bot_service = _build_telegram_bot_service(
        cfg,
        session_factory=session_factory,
        egress_policy=egress_policy,
        ca_resolver=ca_resolver,
    )
    webhook_relay_runner = CustomerWebhookRelayRunner(
        session_factory=session_factory,
        secret_broker=secret_broker,
        egress_policy=egress_policy,
        webhook_ingest_service=webhook_service,
        ca_bundle_resolver=ca_resolver,
    )
    runtime_loops = RuntimeBackgroundLoops(
        session_factory=session_factory,
        worker_broker=worker_broker,
        reconciler=reconciler,
        sweeper=QueueLeaseSweeper(session_factory=session_factory, transport=queue_transport),
        checkpoint_worker=checkpoint_worker,
        transport=queue_transport,
    )

    app = create_app(
        iam_service=iam,
        setup_wizard_service=setup_service,
        setup_step_registry=step_registry,
        task_queue_service=queue_service,
        operation_receipt_service=op_receipts,
        worker_broker_service=worker_broker,
        github_integration_service=integration_service,
        webhook_ingest_service=webhook_service,
        polling_service=poller,
        reconciler_service=reconciler,
        repository_catalog_service=catalog_service,
        triage_evidence_service=triage_service,
        meta_inference_service=meta_service,
        pricing_catalog_refresh_enabled=pricing_catalog_refresh_enabled,
        agent_profile_service=agent_profiles,
        artifact_store=artifact_store,
        publisher_saga=publisher_saga,
        remote_ci_observer=remote_observer,
        notification_secret_broker=secret_broker,
        relay_secret_broker=secret_broker,
        oidc_secret_broker=secret_broker,
        telegram_bot_service=telegram_bot_service,
        webhook_relay_runner=webhook_relay_runner,
        audit_checkpoint_store=audit_checkpoint_store,
        audit_checkpoint_keyring=checkpoint_keyring,
    )
    app.state.pipeline_coordinator = pipeline_coordinator
    app.state.runtime_loops = runtime_loops
    app.state.queue_transport = queue_transport
    app.state.egress_policy = egress_policy
    app.state.data_dir = resolved_data_dir
    app.state.ca_bundle_resolver = ca_resolver
    app.state.app_engine = app_engine
    return app


def export_worker_ca(destination: Path) -> Path:
    """Write the public Worker CA certificate PEM to `destination` (PAND-6 #1).

    Non-secret provisioning helper: loads (creating on first use) the
    envelope-encrypted internal Worker CA from PostgreSQL and writes only
    the public CA certificate, so an operator/installer can mount it into
    the Z3 worker as `RED2PR_WORKER_CA` without ever exposing a database or
    master-key secret to the worker. Returns the written path.
    """
    ensure_compatible_event_loop()
    database_url = _resolve_database_url()
    key_ring = _resolve_master_key_ring()

    async def _load_ca_pem() -> str:
        engine = create_app_engine(database_url)
        try:
            authority = WorkerCertificateAuthority(
                session_factory=create_session_factory(engine),
                master_key_ring=key_ring,
            )
            return await authority.get_ca_cert_pem()
        finally:
            await engine.dispose()

    pem = asyncio.run(_load_ca_pem())
    destination.parent.mkdir(parents=True, exist_ok=True)
    text = pem if pem.endswith("\n") else pem + "\n"
    destination.write_text(text, encoding="utf-8", newline="\n")
    with contextlib.suppress(OSError):
        os.chmod(destination, 0o600)
    return destination


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `red2pr-control`."""
    parser = argparse.ArgumentParser(description="Start Red2PR FastAPI control plane.")
    parser.add_argument(
        "--host",
        default=os.environ.get("RED2PR_BIND_HOST", "127.0.0.1"),
        help="Bind host address (defaults to 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("RED2PR_HTTP_PORT", "8080")),
        help="Bind TCP port (defaults to 8080).",
    )
    parser.add_argument(
        "--mtls-port",
        type=int,
        default=None,
        help=(
            "Internal TLS 1.3 mTLS port for /internal/v1/* "
            "(defaults to RED2PR_MTLS_PORT or 8443; 0 disables the mTLS listener, "
            "leaving /internal/v1/* unreachable over the plaintext guard)."
        ),
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=None,
        help=(
            "Serve the plaintext listener from N uvicorn worker processes "
            "(defaults to RED2PR_WORKERS or 1; ADR-061). Background loops are "
            "fenced to one leader worker; the mTLS listener runs in the "
            "supervisor process. Size PostgreSQL max_connections for "
            "N x (app pool 30 + fence pool 64) worst-case connections."
        ),
    )
    parser.add_argument(
        "--check-wiring",
        action="store_true",
        help="Verify configuration and build the ASGI application without opening a listener.",
    )
    _exit_action_group = parser.add_mutually_exclusive_group()
    _exit_action_group.add_argument(
        "--migrate",
        action="store_true",
        help=(
            "Run Alembic upgrade to head and exit, using "
            "RED2PR_ADMIN_DATABASE_URL_FILE (fallback RED2PR_ADMIN_DATABASE_URL)."
        ),
    )
    _exit_action_group.add_argument(
        "--print-schema-head",
        action="store_true",
        help=(
            "Print the applied Alembic revision and exit (installer rollback "
            "compatibility probe; same admin URL resolution as --migrate)."
        ),
    )
    _exit_action_group.add_argument(
        "--export-worker-ca",
        metavar="PATH",
        default=None,
        help=(
            "Write the public Worker CA certificate PEM to PATH and exit "
            "(non-secret; mount the result into the worker as RED2PR_WORKER_CA)."
        ),
    )
    args = parser.parse_args(argv)
    if args.export_worker_ca:
        try:
            written = export_worker_ca(Path(args.export_worker_ca).expanduser())
        except OSError as exc:
            sys.stderr.write(f"red2pr-control: failed to export worker CA: {exc}\n")
            return 2
        sys.stdout.write(f"red2pr-control: worker CA exported to {written}\n")
        return 0
    if args.print_schema_head:
        try:
            sys.stdout.write(print_schema_head() + "\n")
        except RuntimeError as exc:
            sys.stderr.write(f"red2pr-control: {exc}\n")
            return 2
        return 0
    if args.migrate:
        # Exit-after-migrate (same _exit_action_group contract as
        # --export-worker-ca/--print-schema-head): the installer runs this
        # as a one-off container BEFORE starting the control plane, so
        # falling through to serve would hang the one-off forever.
        run_alembic_upgrade(
            _resolve_admin_database_url(),
            "head",
            app_role_password=_resolve_app_role_password(),
        )
        return 0
    workers = resolve_worker_count(args.workers)
    app = build_runtime_app(
        pricing_catalog_refresh_enabled=not args.check_wiring,
        check_wiring=args.check_wiring,
    )
    if args.check_wiring:
        return 0
    mtls_port = resolve_mtls_port(args.mtls_port)
    if workers > 1:
        # Multi-worker serving (ADR-061): uvicorn supervises N plaintext
        # workers via the import-string factory; the mTLS listener (which
        # cannot share uvicorn's worker socket) runs in this supervisor
        # process on its own thread/app instance. Lifespan loop leadership
        # inside each worker guarantees exactly one loop leader.
        if mtls_port != 0 and mtls_port == args.port:
            raise RuntimeError(
                f"mTLS port ({mtls_port}) must differ from the plaintext "
                f"control port ({args.port})."
            )
        if mtls_port != 0:
            _start_mtls_supervisor_thread(host=args.host, port=mtls_port)
        uvicorn.run(
            "red2pr_control.runtime:build_plain_app_factory",
            factory=True,
            host=args.host,
            port=args.port,
            workers=workers,
            server_header=False,
            date_header=False,
            access_log=False,
        )
        return 0
    plain_app = wrap_with_spa_static_files(wrap_plain_http_app(app))
    uv_cfg = build_plain_uvicorn_config(plain_app, host=args.host, port=args.port)
    if mtls_port == 0:
        serve_uvicorn_app(uv_cfg)
        return 0
    if mtls_port == args.port:
        raise RuntimeError(
            f"mTLS port ({mtls_port}) must differ from the plaintext control port ({args.port})."
        )
    broker = getattr(app.state, "worker_broker_service", None)
    if not isinstance(broker, WorkerBrokerService):
        raise RuntimeError("WorkerBrokerService is not wired; refusing to start without mTLS CA.")
    broker_service: WorkerBrokerService = broker
    mtls_hostnames = resolve_mtls_hostnames()

    async def _issue_mtls_ssl_context() -> ssl.SSLContext:
        # CERT_OPTIONAL: bootstrap enrollment has no client cert yet; the broker
        # cryptographically enforces an enrolled cert on every other /internal route.
        bundle = await broker_service.ca.issue_server_bundle(
            hostnames=mtls_hostnames,
            ip_addresses=("127.0.0.1", "::1"),
        )
        return bundle.build_ssl_context(cert_reqs=ssl.CERT_OPTIONAL)

    serve_dual_uvicorn_app(
        uv_cfg,
        mtls_app=wrap_mtls_app(app),
        mtls_host=args.host,
        mtls_port=mtls_port,
        issue_ssl_context=_issue_mtls_ssl_context,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
