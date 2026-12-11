"""Reproducible NFR benchmark harness for Red2PR v1.0.0 (U33/U35, PAND-25).

Boots a disposable PostgreSQL 16 (``pgserver``) + Alembic head + FastAPI
control plane in-process (``httpx.ASGITransport``) with a real TCP Redis
wakeup transport (``fakeredis.TcpFakeServer`` driving the production
``Red2PrQueueTransport`` / Dramatiq ``RedisBroker``), seeds deterministic
multi-workspace fixtures, and measures:

- HTTP read / write / signed-webhook-accept latencies (p50/p95/p99, error
  rate; failed requests are INCLUDED in the percentiles, never excluded),
- durable PostgreSQL enqueue accept latency,
- Redis ``FLUSHALL`` wipe recovery via ``QueueLeaseSweeper``,
- consistent-backup duration plus ``pg_dump`` / ``pg_restore`` durations,
- harness process peak RSS and CPU time.

Honesty boundary: every number here is a measured Linux baseline from the
run that produced the evidence files. Enterprise targets that this harness
cannot measure (30-day uptime NFR-09, live provider latency NFR-06, 100 GiB
restore NFR-08, physical macOS/Windows) are reported as unmeasured
``EXTERNAL_GATE`` items in the evidence notes and in ``docs/37``; they are
never fabricated.

Usage:
    uv run python scripts/benchmark_nfr.py --output-dir docs/evidence
    uv run python scripts/benchmark_nfr.py --ci-smoke --output-dir docs/evidence
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import json
import math
import os
import platform
import resource
import sys
import tempfile
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx
import pgserver
import redis
from fakeredis import TcpFakeServer
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine

REPO_ROOT = Path(__file__).resolve().parents[1]
APP_ROLE_NAME = "red2pr_app"
APP_ROLE_PASSWORD = "red2pr_bench_local_pw"  # noqa: S105 - disposable local pgserver role
PUBLIC_BASE_URL = "http://127.0.0.1:4280"
ORIGIN_HEADERS = {"Origin": PUBLIC_BASE_URL}
OWNER_PASSWORD = "BenchOwnerSup3rStr0ng!Pass#25"  # noqa: S105 - disposable benchmark owner
WEBHOOK_SECRET = "bench-webhook-secret-v1-do-not-use-in-prod"  # noqa: S105 - disposable benchmark secret
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "github" / "webhook_workflow_run_failed.json"


def percentile(samples: list[float], pct: float) -> float | None:
    """Return the ``pct`` percentile (0..100) with linear interpolation.

    Returns ``None`` for an empty sample list. Callers must pass ALL samples
    including failed requests so error latency is never hidden.
    """
    if not samples:
        return None
    if pct < 0 or pct > 100:
        raise ValueError("pct must be within 0..100")
    ordered = sorted(samples)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[int(rank)]
    frac = rank - low
    return ordered[low] * (1.0 - frac) + ordered[high] * frac


@dataclass(frozen=True)
class BenchmarkConfig:
    """Deterministic benchmark shape; ``ci_smoke`` shrinks every probe."""

    reads: int = 60
    writes: int = 30
    webhooks: int = 30
    enqueues: int = 30
    seeded_workspaces: int = 3
    ci_smoke: bool = False

    def validate(self) -> None:
        for name, value in (
            ("reads", self.reads),
            ("writes", self.writes),
            ("webhooks", self.webhooks),
            ("enqueues", self.enqueues),
            ("seeded_workspaces", self.seeded_workspaces),
        ):
            if value < 0:
                raise ValueError(f"{name} must be >= 0")
        if self.seeded_workspaces < 1:
            raise ValueError("seeded_workspaces must be >= 1")

    def to_dict(self) -> dict[str, Any]:
        return {
            "reads": self.reads,
            "writes": self.writes,
            "webhooks": self.webhooks,
            "enqueues": self.enqueues,
            "seeded_workspaces": self.seeded_workspaces,
            "ci_smoke": self.ci_smoke,
        }


@dataclass
class ProbeCollector:
    """Collects latencies + error counts for one probe kind."""

    samples_ms: list[float] = field(default_factory=list)
    errors: int = 0

    def record(self, latency_ms: float, *, ok: bool) -> None:
        self.samples_ms.append(latency_ms)
        if not ok:
            self.errors += 1

    def to_dict(self) -> dict[str, Any]:
        count = len(self.samples_ms)
        return {
            "count": count,
            "errors": self.errors,
            "error_rate": (self.errors / count) if count else 0.0,
            "p50_ms": percentile(self.samples_ms, 50.0),
            "p95_ms": percentile(self.samples_ms, 95.0),
            "p99_ms": percentile(self.samples_ms, 99.0),
            "min_ms": min(self.samples_ms) if self.samples_ms else None,
            "max_ms": max(self.samples_ms) if self.samples_ms else None,
            "mean_ms": (sum(self.samples_ms) / count) if count else None,
        }


def _git_sha() -> str:
    """Best-effort HEAD SHA for the evidence record ("unknown" off-repo)."""
    import subprocess

    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],  # noqa: S607 - best-effort PATH git, no shell
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    sha = out.stdout.strip()
    return sha if out.returncode == 0 and sha else "unknown"


def collect_host_info() -> dict[str, Any]:
    """Collect host CPU/RAM/OS/kernel/Python facts for the evidence record."""
    total_ram: int | None = None
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
        pages = os.sysconf("SC_PHYS_PAGES")
        if isinstance(page_size, int) and isinstance(pages, int) and page_size > 0:
            total_ram = page_size * pages
    except (ValueError, OSError):
        total_ram = None
    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "total_ram_bytes": total_ram,
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
    }


def _build_role_url(raw_uri: str, *, username: str, password: str) -> str:
    parsed = urlparse(raw_uri)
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


def _normalize_admin_url(raw_uri: str) -> str:
    parsed = urlparse(raw_uri)
    return urlunparse(
        (
            "postgresql+psycopg",
            parsed.netloc,
            parsed.path or "/postgres",
            parsed.params,
            parsed.query,
            parsed.fragment,
        )
    )


def _csrf_headers(token: str) -> dict[str, str]:
    return {"X-CSRF-Token": token, **ORIGIN_HEADERS}


async def _timed(
    collector: ProbeCollector,
    operation: Callable[[], Awaitable[bool]],
) -> None:
    """Run one probe operation, always recording latency (errors included)."""
    started = time.perf_counter()
    ok = False
    try:
        ok = await operation()
    except Exception:
        ok = False
    collector.record((time.perf_counter() - started) * 1000.0, ok=ok)


EVIDENCE_VERSION = "1.1.0"


def platform_slug(system: str | None = None) -> str:
    """Evidence filename slug for a host OS (``linux``/``darwin``/``windows``)."""
    name = (system if system is not None else platform.system()).lower()
    return {"linux": "linux", "darwin": "macos", "windows": "windows"}.get(name, name or "unknown")


def evidence_basename(version: str = EVIDENCE_VERSION, system: str | None = None) -> str:
    """Canonical evidence stem, e.g. ``nfr-baseline-v1.1.0-linux``."""
    return f"nfr-baseline-v{version}-{platform_slug(system)}"


def collect_process_usage() -> dict[str, Any]:
    """Peak RSS + CPU time of this harness process (labeled as such)."""
    usage = resource.getrusage(resource.RUSAGE_SELF)
    # Linux/FreeBSD report ru_maxrss in KiB; macOS reports it in bytes.
    # Multiplying blindly by 1024 overstates macOS RSS by 1024x.
    rss_factor = 1 if sys.platform == "darwin" else 1024
    rss_bytes = int(usage.ru_maxrss) * rss_factor
    return {
        "scope": "benchmark harness process (control plane in-process)",
        "peak_rss_bytes": rss_bytes,
        "user_cpu_seconds": usage.ru_utime,
        "system_cpu_seconds": usage.ru_stime,
        "process_cpu_seconds": time.process_time(),
    }


async def run_benchmark(config: BenchmarkConfig) -> dict[str, Any]:
    """Run the full benchmark against a disposable pgserver + TCP Redis stack."""
    config.validate()
    # Local imports keep `--help`/unit imports of pure helpers light; the
    # control-plane modules are only needed for an actual run.
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from py_contracts.crypto import MasterKeyRing
    from py_contracts.primitives import new_uuid7
    from red2pr_control.api.app import create_app
    from red2pr_control.core.egress import EgressPolicyEngine
    from red2pr_control.core.redaction import Redactor
    from red2pr_control.db.base import (
        InstanceModel,
        ProviderConnectionModel,
        RepositoryModel,
    )
    from red2pr_control.db.engine import (
        create_admin_engine,
        create_app_engine,
        create_session_factory,
        ensure_compatible_event_loop,
        run_alembic_upgrade,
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
    probes: dict[str, ProbeCollector] = {
        name: ProbeCollector()
        for name in (
            "health_read",
            "workspace_list_read",
            "workspace_create_write",
            "webhook_ack",
            "durable_enqueue",
        )
    }
    report: dict[str, Any] = {
        "schema_version": 1,
        "evidence_version": EVIDENCE_VERSION,
        "git_sha": _git_sha(),
        "generated_at": datetime.now(tz=UTC).isoformat(),
        "mode": "ci-smoke" if config.ci_smoke else "full",
        "config": config.to_dict(),
        "host": collect_host_info(),
        "probes": {},
        "notes": [
            "Measured Linux baseline from this run only; see docs/37_NFR_AND_RECOVERY.md.",
            "NFR-09 (30-day 99.5% uptime observation): UNMEASURED / EXTERNAL_GATE.",
            "NFR-06 (live Meta/GitHub/GitLab provider latency): UNMEASURED / EXTERNAL_GATE; "
            "webhook probe measures local signed ingest + durable commit only.",
            "NFR-08 at 100 GiB reference scale: UNMEASURED / EXTERNAL_GATE; "
            "backup/restore durations below use the seeded benchmark dataset.",
            "Physical macOS/Windows hosts: UNMEASURED / EXTERNAL_GATE.",
        ],
    }

    redis_server = TcpFakeServer(("127.0.0.1", 0), server_type="redis", server_version=(7, 0))
    redis_server.daemon_threads = True
    redis_thread = threading.Thread(target=redis_server.serve_forever, daemon=True)
    redis_thread.start()
    redis_port = int(redis_server.server_address[1])
    redis_url = f"redis://127.0.0.1:{redis_port}/0"

    saved_env = dict(os.environ)
    transport: Red2PrQueueTransport | None = None
    engines: list[AsyncEngine] = []
    try:
        with (
            tempfile.TemporaryDirectory(prefix="red2pr_bench_pg_") as pg_tmp,
            pgserver.get_server(pg_tmp, cleanup_mode="delete") as server,
        ):
            raw_uri = server.get_uri()
            admin_url = _normalize_admin_url(raw_uri)
            app_url = _build_role_url(raw_uri, username=APP_ROLE_NAME, password=APP_ROLE_PASSWORD)
            run_alembic_upgrade(
                admin_url,
                "head",
                app_role_name=APP_ROLE_NAME,
                app_role_password=APP_ROLE_PASSWORD,
            )
            admin_engine = create_admin_engine(admin_url)
            app_engine = create_app_engine(app_url)
            engines.extend([admin_engine, app_engine])
            admin_factory = create_session_factory(admin_engine)
            app_factory: async_sessionmaker[AsyncSession] = create_session_factory(app_engine)

            async with admin_engine.connect() as conn:
                version_num = (await conn.execute(text("SHOW server_version_num"))).scalar_one()
                server_version = (await conn.execute(text("SHOW server_version"))).scalar_one()
            report["postgres"] = {
                "server_version": str(server_version),
                "server_version_num": str(version_num),
                "engine": "pgserver (bundled PostgreSQL binaries)",
            }

            now = datetime.now(tz=UTC)
            async with admin_factory() as session, session.begin():
                existing = await session.scalar(select(InstanceModel))
                if existing is None:
                    session.add(
                        InstanceModel(
                            id=new_uuid7(now=now),
                            deployment_mode="local",
                            public_base_url=PUBLIC_BASE_URL,
                        )
                    )

            kek_ring = MasterKeyRing(active_version=1, keys={1: b"\x42" * 32})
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
            http_transport = httpx.ASGITransport(app=app)

            async with httpx.AsyncClient(
                transport=http_transport, base_url=PUBLIC_BASE_URL
            ) as client:
                raw_boot, _ = await iam.issue_bootstrap_token()
                csrf_resp = await client.get("/api/v1/auth/csrf")
                csrf_resp.raise_for_status()
                pre_csrf = str(csrf_resp.json()["csrf_token"])
                claim = await client.post(
                    "/api/v1/setup/claim",
                    headers=_csrf_headers(pre_csrf),
                    json={
                        "bootstrap_token": raw_boot,
                        "display_name": "Benchmark Owner",
                        "email": "owner.bench@red2pr.local",
                        "password": OWNER_PASSWORD,
                    },
                )
                claim.raise_for_status()
                owner_csrf = str(claim.json()["csrf_token"])

                workspace_ids: list[str] = []
                for idx in range(config.seeded_workspaces):
                    created = await client.post(
                        "/api/v1/workspaces",
                        headers=_csrf_headers(owner_csrf),
                        json={
                            "name": f"Benchmark Workspace {idx}",
                            "slug": f"bench-seed-{idx}",
                        },
                    )
                    created.raise_for_status()
                    workspace_ids.append(str(created.json()["id"]))
                primary_ws = workspace_ids[0]

                # Seed provider connection + repo for signed webhook probes.
                async with workspace_rls_session(app_factory, workspace_id=primary_ws) as db:
                    secret_ref, secret_version = await provider_vault.store_provider_credential(
                        db,
                        workspace_id=primary_ws,
                        plaintext=WEBHOOK_SECRET.encode("utf-8"),
                        purpose="webhook_auth",
                        now=now,
                    )
                    connection_id = new_uuid7(now=now)
                    db.add(
                        ProviderConnectionModel(
                            id=connection_id,
                            workspace_id=primary_ws,
                            provider="github",
                            display_name="Benchmark GitHub",
                            base_url="https://api.github.com",
                            status="ready",
                            auth_mode="github_app",
                            # Must match contracts fixture installation.id (99001):
                            external_installation_id="99001",
                            account_login="bench-account",
                            webhook_secret_ref=secret_ref,
                            webhook_secret_version=secret_version,
                            capabilities_json={},
                            granted_permissions_json={},
                            checked_at=now,
                            created_by_user_id=str(claim.json()["user"]["id"]),
                            version=1,
                            created_at=now,
                            updated_at=now,
                        )
                    )
                    await db.flush()
                    db.add(
                        RepositoryModel(
                            id=new_uuid7(now=now),
                            workspace_id=primary_ws,
                            provider_connection_id=connection_id,
                            external_repo_id="700101",
                            name="bench-owner/bench-repo",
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
                report["_seeded"] = {
                    "connection_id": connection_id,
                    "workspace_ids": workspace_ids,
                    "owner_csrf": owner_csrf,
                    "owner_id": str(claim.json()["user"]["id"]),
                }
                await _run_probes(
                    client=client,
                    config=config,
                    probes=probes,
                    queue_svc=queue_svc,
                    owner_csrf=owner_csrf,
                    workspace_ids=workspace_ids,
                    connection_id=connection_id,
                    now=now,
                )
            await _run_backup_restore_and_wipe(
                report=report,
                config=config,
                admin_url=admin_url,
                app_factory=app_factory,
                queue_svc=queue_svc,
                sweeper=sweeper,
                redis_url=redis_url,
                workspace_ids=workspace_ids,
                owner_id=str(claim.json()["user"]["id"]),
                now=now,
                kek_ring=kek_ring,
                saved_env=saved_env,
            )
    finally:
        if transport is not None:
            transport.close()
        for engine in engines:
            await engine.dispose()
        redis_server.shutdown()
        redis_server.server_close()
        redis_thread.join(timeout=2.0)
        os.environ.clear()
        os.environ.update(saved_env)

    seeded = report.pop("_seeded", {})
    report["seeded_workspaces"] = len(seeded.get("workspace_ids", []))
    report["probes"] = {name: collector.to_dict() for name, collector in probes.items()}
    report["harness_process"] = collect_process_usage()
    return report


async def _run_probes(
    *,
    client: httpx.AsyncClient,
    config: BenchmarkConfig,
    probes: dict[str, ProbeCollector],
    queue_svc: Any,
    owner_csrf: str,
    workspace_ids: list[str],
    connection_id: str,
    now: datetime,
) -> None:
    """Sequential deterministic probes; every attempt is timed incl. errors."""
    from py_contracts.primitives import new_uuid7

    for idx in range(config.reads):

        async def _health(idx: int = idx) -> bool:
            _ = idx
            resp = await client.get("/api/v1/system/health")
            return resp.status_code == 200

        await _timed(probes["health_read"], _health)

        async def _list(idx: int = idx) -> bool:
            _ = idx
            resp = await client.get("/api/v1/workspaces")
            return resp.status_code == 200

        await _timed(probes["workspace_list_read"], _list)

    for idx in range(config.writes):

        async def _write(idx: int = idx) -> bool:
            resp = await client.post(
                "/api/v1/workspaces",
                headers=_csrf_headers(owner_csrf),
                json={"name": f"Bench Write {idx}", "slug": f"bench-write-{idx}"},
            )
            return resp.status_code == 201

        await _timed(probes["workspace_create_write"], _write)

    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    # Webhook ingress rejects browser Cookie auth, so probes must use a
    # cookieless client (the owner client's session cookies would 400).
    hook_client = httpx.AsyncClient(transport=client._transport, base_url=PUBLIC_BASE_URL)
    try:
        await _run_webhook_probes(
            hook_client=hook_client,
            config=config,
            probes=probes,
            fixture=fixture,
            connection_id=connection_id,
            now=now,
        )
    finally:
        await hook_client.aclose()

    for idx in range(config.enqueues):

        async def _enqueue(idx: int = idx) -> bool:
            await queue_svc.enqueue_job(
                workspace_id=workspace_ids[idx % len(workspace_ids)],
                kind="benchmark.probe",
                resource_id=new_uuid7(now=now),
                correlation_id=f"bench-enqueue-{idx}",
                now=now,
            )
            return True

        await _timed(probes["durable_enqueue"], _enqueue)


async def _run_webhook_probes(
    *,
    hook_client: httpx.AsyncClient,
    config: BenchmarkConfig,
    probes: dict[str, ProbeCollector],
    fixture: Any,
    connection_id: str,
    now: datetime,
) -> None:
    """Signed GitHub webhook probes via a cookieless HTTP client."""
    for idx in range(config.webhooks):

        async def _hook(idx: int = idx) -> bool:
            payload = json.loads(json.dumps(fixture))
            payload["workflow_run"]["id"] = 5001 + idx
            # Refresh fixture timestamps: the stale 2026 fixture would exceed
            # the 6h replay threshold and force a live provider lookup.
            # Fresh timestamps exercise the local durable-accept path.
            stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            for field_name in ("created_at", "updated_at", "run_started_at"):
                if field_name in payload["workflow_run"]:
                    payload["workflow_run"][field_name] = stamp
            raw_body = json.dumps(payload).encode("utf-8")
            digest = hmac.new(WEBHOOK_SECRET.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
            resp = await hook_client.post(
                f"/api/v1/hooks/github/{connection_id}",
                content=raw_body,
                headers={
                    "Content-Type": "application/json",
                    "X-GitHub-Event": "workflow_run",
                    "X-GitHub-Delivery": f"bench-delivery-{idx}",
                    "X-Hub-Signature-256": f"sha256={digest}",
                },
            )
            if resp.status_code != 202 and os.environ.get("RED2PR_BENCH_DEBUG"):
                sys.stderr.write(
                    f"webhook probe idx={idx} status={resp.status_code} body={resp.text[:500]}\n"
                )
            return resp.status_code == 202

        await _timed(probes["webhook_ack"], _hook)


async def _run_backup_restore_and_wipe(
    *,
    report: dict[str, Any],
    config: BenchmarkConfig,
    admin_url: str,
    app_factory: Any,
    queue_svc: Any,
    sweeper: Any,
    redis_url: str,
    workspace_ids: list[str],
    owner_id: str,
    now: datetime,
    kek_ring: Any,
    saved_env: dict[str, str],
) -> None:
    """Time consistent backup + dump/restore; prove Redis-wipe rebuild."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from py_contracts.crypto import export_ed25519_public_key_record
    from py_contracts.primitives import new_uuid7
    from red2pr_control.db.base import RepositoryModel
    from red2pr_control.db.engine import create_admin_engine
    from red2pr_control.db.rls import workspace_rls_session
    from red2pr_control.operations.backup_restore import (
        _run_pg_dump,
        _run_pg_restore,
        create_consistent_backup,
    )
    from red2pr_control.triage_evidence.artifact_store import (
        LocalEncryptedArtifactStore,
        persist_encrypted_artifact,
    )

    _ = config
    primary_ws = workspace_ids[0]
    with tempfile.TemporaryDirectory(prefix="red2pr_bench_backup_") as tmp:
        root = Path(tmp)
        master_path = root / "master.key"
        master_path.write_bytes(b"\x42" * 32)
        signer = Ed25519PrivateKey.generate()
        signing_path = root / "sign.pem"
        signing_path.write_bytes(
            signer.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        public_record = export_ed25519_public_key_record(
            private_key=signer,
            key_id="bench-signer",
            not_before=now,
            trust_domain="red2pr-backup",
        )
        trust_path = root / "trust.json"
        trust_path.write_text(
            json.dumps({"keys": [public_record.model_dump(mode="json")]}), encoding="utf-8"
        )
        pg_dump = Path(pgserver.__file__).parent / "pginstall" / "bin" / "pg_dump"
        for name, value in {
            "RED2PR_PG_DUMP": str(pg_dump),
            "RED2PR_PG_RESTORE": str(pg_dump.with_name("pg_restore")),
            "RED2PR_ADMIN_DATABASE_URL": admin_url,
            "RED2PR_BACKUP_DIRECTORY": str(root / "backups"),
            "RED2PR_BUILD_DIGEST": "a" * 64,
            "RED2PR_CONFIG_DIGEST": "b" * 64,
            "RED2PR_BACKUP_SIGNING_KEY_FILE": str(signing_path),
            "RED2PR_BACKUP_SIGNER_KEY_ID": "bench-signer",
            "RED2PR_BACKUP_TRUSTED_KEYS_FILE": str(trust_path),
            "RED2PR_MASTER_KEY_FILE": str(master_path),
        }.items():
            os.environ[name] = value

        store = LocalEncryptedArtifactStore(root_dir=root / "objects", key_ring=kek_ring)
        async with workspace_rls_session(app_factory, workspace_id=primary_ws) as db:
            repo_id = await db.scalar(
                select(RepositoryModel.id).where(RepositoryModel.workspace_id == primary_ws)
            )
            assert repo_id is not None
            for idx in range(2):
                await persist_encrypted_artifact(
                    db,
                    store=store,
                    workspace_id=primary_ws,
                    repository_id=str(repo_id),
                    name=f"bench-artifact-{idx}.txt",
                    kind="benchmark_fixture",
                    mime="text/plain",
                    plaintext=f"benchmark artifact {idx} ".encode() * 64,
                    now=now,
                )

        started = time.perf_counter()
        backup_record, _bundle_path = await create_consistent_backup(
            session_factory=app_factory,
            artifact_store=store,
            created_by_user_id=owner_id,
            correlation_id="bench-backup",
            now=now,
        )
        backup_seconds = time.perf_counter() - started

        dump_path = root / "timing.dump.enc"
        scratch = "bench_restore_timing"
        admin_engine = create_admin_engine(admin_url)
        try:
            # The exported snapshot is only valid while its REPEATABLE READ
            # transaction stays open, so the dump must run inside this block.
            async with admin_engine.connect() as conn:
                from sqlalchemy import text as sa_text

                await conn.execute(sa_text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"))
                snapshot = (await conn.execute(sa_text("SELECT pg_export_snapshot()"))).scalar_one()
                dump_started = time.perf_counter()
                await _run_pg_dump(
                    admin_url, str(snapshot), dump_path, keys=kek_ring, backup_id="bench-timing"
                )
                dump_seconds = time.perf_counter() - dump_started
            async with admin_engine.connect() as conn:
                await conn.execution_options(isolation_level="AUTOCOMMIT")
                await conn.execute(text(f"CREATE DATABASE {scratch}"))
            restore_started = time.perf_counter()
            await _run_pg_restore(
                admin_url,
                scratch,
                dump_path,
                keys=kek_ring,
                backup_id="bench-timing",
                key_version=1,
            )
            restore_seconds = time.perf_counter() - restore_started
            async with admin_engine.connect() as conn:
                await conn.execution_options(isolation_level="AUTOCOMMIT")
                await conn.execute(
                    text(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=:name"
                    ),
                    {"name": scratch},
                )
                await conn.execute(text(f"DROP DATABASE IF EXISTS {scratch}"))
        finally:
            await admin_engine.dispose()

        for idx in range(5):
            await queue_svc.enqueue_job(
                workspace_id=primary_ws,
                kind="benchmark.wipe",
                resource_id=new_uuid7(now=now),
                correlation_id=f"bench-wipe-{idx}",
                now=now,
            )
        redis.Redis.from_url(redis_url).flushall()
        wipe_started = time.perf_counter()
        rebuild = await sweeper.rebuild_transport_from_db(now=now)
        wipe_seconds = time.perf_counter() - wipe_started

        report["backup"] = {
            "consistent_backup_seconds": backup_seconds,
            "backup_id": backup_record.id,
            "object_count": backup_record.object_count,
            "size_bytes": backup_record.size_bytes,
        }
        report["restore"] = {
            "pg_dump_seconds": dump_seconds,
            "pg_restore_seconds": restore_seconds,
            "note": "pg_restore into a scratch database from the encrypted dump; "
            "full execute_restore rehearsal lives in test_v1_resilience_dr_rehearsal.py.",
        }
        report["redis_wipe_recovery"] = {
            "flushall": True,
            "eligible_jobs": rebuild.eligible_jobs,
            "published_wakeups": rebuild.published_wakeups,
            "rebuild_seconds": wipe_seconds,
        }
        os.environ.clear()
        os.environ.update(saved_env)


def _fmt_ms(value: Any) -> str:
    return "-" if value is None else f"{float(value):.2f}"


def render_markdown(report: dict[str, Any]) -> str:
    """Render the human-readable evidence summary from a report dict."""
    host = report.get("host", {})
    postgres = report.get("postgres", {})
    lines: list[str] = [
        f"# Red2PR v{report.get('evidence_version', EVIDENCE_VERSION)} NFR baseline"
        " — measured evidence",
        "",
        f"Generated: `{report.get('generated_at', 'unknown')}` · "
        f"Mode: `{report.get('mode', 'unknown')}` · "
        f"Schema: `{report.get('schema_version', 'unknown')}`",
        "",
        "These numbers were measured by `scripts/benchmark_nfr.py` on the host below. "
        "They are a local baseline, not an SLA and not a certification of the "
        "`docs/37_NFR_AND_RECOVERY.md` enterprise targets.",
        "",
        "## Host",
        "",
        f"- OS: {host.get('os')} {host.get('os_release')} ({host.get('machine')})",
        f"- CPU count: {host.get('cpu_count')}",
        f"- Total RAM bytes: {host.get('total_ram_bytes')}",
        f"- Python: {host.get('python_version')} ({host.get('python_implementation')})",
        f"- PostgreSQL: {postgres.get('server_version')} "
        f"(server_version_num={postgres.get('server_version_num')}, "
        f"{postgres.get('engine')})",
        "",
        "## Probe latencies (all attempts included, errors counted)",
        "",
        "| Probe | Count | Errors | Error rate | p50 ms | p95 ms | p99 ms |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for name, stats in sorted(report.get("probes", {}).items()):
        lines.append(
            f"| {name} | {stats.get('count')} | {stats.get('errors')} "
            f"| {float(stats.get('error_rate') or 0.0):.3f} "
            f"| {_fmt_ms(stats.get('p50_ms'))} | {_fmt_ms(stats.get('p95_ms'))} "
            f"| {_fmt_ms(stats.get('p99_ms'))} |"
        )
    backup = report.get("backup", {})
    restore = report.get("restore", {})
    wipe = report.get("redis_wipe_recovery", {})
    harness = report.get("harness_process", {})
    lines.extend(
        [
            "",
            "## Backup, restore, and wipe recovery",
            "",
            f"- Consistent backup seconds: {backup.get('consistent_backup_seconds')} "
            f"(objects={backup.get('object_count')}, bytes={backup.get('size_bytes')})",
            f"- pg_dump seconds: {restore.get('pg_dump_seconds')}; "
            f"pg_restore seconds: {restore.get('pg_restore_seconds')}",
            f"- Redis FLUSHALL rebuild: eligible={wipe.get('eligible_jobs')}, "
            f"published={wipe.get('published_wakeups')}, "
            f"seconds={wipe.get('rebuild_seconds')}",
            f"- Harness peak RSS bytes: {harness.get('peak_rss_bytes')}; "
            f"CPU seconds (user+system): "
            f"{(harness.get('user_cpu_seconds') or 0) + (harness.get('system_cpu_seconds') or 0)}",
            "",
            "## Unmeasured enterprise targets (EXTERNAL_GATE)",
            "",
        ]
    )
    for note in report.get("notes", []):
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def write_evidence(
    report: dict[str, Any],
    output_dir: Path,
    *,
    version: str = EVIDENCE_VERSION,
    system: str | None = None,
) -> tuple[Path, Path]:
    """Write ``nfr-baseline-v<version>-<os>.json`` + ``.md`` into ``output_dir``."""
    report.setdefault("evidence_version", version)
    output_dir.mkdir(parents=True, exist_ok=True)
    stem = evidence_basename(version=version, system=system)
    json_path = output_dir / f"{stem}.json"
    md_path = output_dir / f"{stem}.md"
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return json_path, md_path


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Red2PR NFR benchmark harness (PAND-25).")
    parser.add_argument(
        "--output-dir",
        default="docs/evidence",
        help="Directory for nfr-baseline-v<version>-<os>.json/.md (default: docs/evidence).",
    )
    parser.add_argument(
        "--evidence-version",
        default=EVIDENCE_VERSION,
        help="Release version stamped into the evidence filename (default: %(default)s).",
    )
    parser.add_argument(
        "--ci-smoke",
        action="store_true",
        help="Small deterministic run for CI (fewer probes, same code paths).",
    )
    parser.add_argument("--reads", type=int, default=None, help="Health/list read iterations.")
    parser.add_argument("--writes", type=int, default=None, help="Workspace-create iterations.")
    parser.add_argument("--webhooks", type=int, default=None, help="Signed webhook iterations.")
    parser.add_argument("--enqueues", type=int, default=None, help="Durable enqueue iterations.")
    parser.add_argument(
        "--seeded-workspaces", type=int, default=None, help="Seeded workspace count (>= 1)."
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.ci_smoke:
        config = BenchmarkConfig(
            reads=args.reads if args.reads is not None else 10,
            writes=args.writes if args.writes is not None else 5,
            webhooks=args.webhooks if args.webhooks is not None else 5,
            enqueues=args.enqueues if args.enqueues is not None else 5,
            seeded_workspaces=(args.seeded_workspaces if args.seeded_workspaces is not None else 2),
            ci_smoke=True,
        )
    else:
        config = BenchmarkConfig(
            reads=args.reads if args.reads is not None else 60,
            writes=args.writes if args.writes is not None else 30,
            webhooks=args.webhooks if args.webhooks is not None else 30,
            enqueues=args.enqueues if args.enqueues is not None else 30,
            seeded_workspaces=(args.seeded_workspaces if args.seeded_workspaces is not None else 3),
            ci_smoke=False,
        )
    try:
        config.validate()
    except ValueError as exc:
        sys.stderr.write(f"benchmark config invalid: {exc}\n")
        return 2
    report = asyncio.run(run_benchmark(config))
    report["evidence_version"] = args.evidence_version
    json_path, md_path = write_evidence(
        report, Path(args.output_dir), version=args.evidence_version
    )
    sys.stdout.write(f"NFR benchmark complete ({report['mode']}):\n")
    sys.stdout.write(f"  - {json_path}\n  - {md_path}\n")
    total_errors = 0
    for name, stats in sorted(report["probes"].items()):
        total_errors += int(stats["errors"])
        sys.stdout.write(
            f"  - {name}: count={stats['count']} errors={stats['errors']} "
            f"p50={_fmt_ms(stats['p50_ms'])}ms p95={_fmt_ms(stats['p95_ms'])}ms "
            f"p99={_fmt_ms(stats['p99_ms'])}ms\n"
        )
    if total_errors > 0:
        sys.stderr.write(
            f"NFR benchmark recorded {total_errors} probe error(s); exiting nonzero.\n"
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
