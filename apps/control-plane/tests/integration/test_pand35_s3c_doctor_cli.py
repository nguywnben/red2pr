"""PAND-35 (S3C) doctor/status evidence on real PostgreSQL 16 + live CLI subprocesses.

Covers expanded `build_doctor_response` checks (database RLS, Redis, artifact
store/disk, worker fleet, audit checkpoint keyring, egress), live
`worker_protocols` in `GET /system/status`, and the acceptance gate: real
`uv run red2pr` subprocesses against a real FastAPI server
(`red2pr-control` subprocess on pgserver PostgreSQL 16) exiting `0` for
`setup --bootstrap-link`, `doctor`, `status`, `worker`, `backup`,
`restore --dry-run`, `rotate-secrets`, and `uninstall --dry-run`.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Protocol

import httpx
import pgserver
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from py_contracts.crypto import KeyRing, PublicKeyRecord, export_ed25519_public_key_record
from py_contracts.primitives import new_uuid7
from red2pr_control.analytics_audit.audit_chain import ExternalCheckpointStore
from red2pr_control.core.redaction import Redactor
from red2pr_control.db.base import WorkerModel
from red2pr_control.db.rls import instance_rls_session
from red2pr_control.inference.budgets import AtomicBudgetLedger
from red2pr_control.operations.doctor import _redis_check, build_doctor_response
from red2pr_control.orchestrator.dramatiq_broker import NullQueueTransport
from red2pr_control.orchestrator.state_machine import RepairSessionStateMachine
from red2pr_control.runtime import build_runtime_app

_SUPPORT_PATH = Path(__file__).with_name("test_agents_and_state_machine.py")
_SPEC = importlib.util.spec_from_file_location("red2pr_pand35_test_support", _SUPPORT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_SUPPORT = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _SUPPORT
_SPEC.loader.exec_module(_SUPPORT)

PUBLIC_BASE_URL = _SUPPORT.PUBLIC_BASE_URL
OWNER_CREDENTIAL = _SUPPORT.OWNER_CREDENTIAL
REPO_ROOT = Path(__file__).resolve().parents[4]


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


def _now() -> datetime:
    return datetime.now(tz=UTC)


_MANAGED_ENV = (
    "RED2PR_REDIS_URL",
    "RED2PR_CONFIG",
    "RED2PR_PUBLIC_BASE_URL",
    "RED2PR_TELEGRAM_BOT_TOKEN_FILE",
    "RED2PR_TELEGRAM_WEBHOOK_SECRET_FILE",
)


def _prepare_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    for name in _MANAGED_ENV:
        monkeypatch.delenv(name, raising=False)
    key_file = tmp_path / "master.key"
    key_file.write_bytes(b"\x42" * 32)
    monkeypatch.setenv("RED2PR_MASTER_KEY_FILE", str(key_file))
    monkeypatch.setenv("RED2PR_ENV", "test")
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "schema_version: 1\n"
        "instance:\n"
        "  deployment_mode: local\n"
        f"  public_base_url: {PUBLIC_BASE_URL}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("RED2PR_CONFIG", str(config_path))
    return config_path


def _build_app(migrated_db: PgTestUrls, tmp_path: Path, *, data_dir_name: str = "data") -> Any:
    return build_runtime_app(
        database_url=migrated_db.app_url,
        data_dir=tmp_path / data_dir_name,
        pricing_catalog_refresh_enabled=False,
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


async def _seed_worker(
    session_factory: Any,
    *,
    worker_id: str,
    status: str,
    protocols: list[str],
    fingerprint_seed: str,
) -> None:
    now = _now()
    async with instance_rls_session(session_factory, mode="instance_admin") as db:
        db.add(
            WorkerModel(
                id=worker_id,
                host_id=f"pand35-{worker_id}",
                trust_domain="pand35-test",
                runtime_name="oci",
                status=status,
                protocol_versions_json=protocols,
                capabilities_json={},
                heartbeat_at=now,
                mtls_cert_serial=f"serial-{worker_id}",
                mtls_cert_fingerprint_sha256=fingerprint_seed * 64,
                mtls_cert_pem="test-certificate",
                mtls_cert_expires_at=now + timedelta(days=30),
                created_at=now,
                updated_at=now,
            )
        )


class _HealthyTransport:
    def probe_health(self) -> tuple[str, None]:
        return ("healthy", None)


@pytest.mark.asyncio
async def test_doctor_expanded_checks_and_live_worker_protocols(
    migrated_db: PgTestUrls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_env(monkeypatch, tmp_path)
    app = _build_app(migrated_db, tmp_path)
    try:
        client, _csrf, _owner_id, _ws_id, _repo_id = await _bootstrap(app, ws_slug="pand35-doctor")
        factory = app.state.iam_service.session_factory
        await _seed_worker(
            factory,
            worker_id=new_uuid7(now=_now()),
            status="online",
            protocols=["worker.v2", "worker.v1"],
            fingerprint_seed="a",
        )
        await _seed_worker(
            factory,
            worker_id=new_uuid7(now=_now()),
            status="offline",
            protocols=["worker.v9"],
            fingerprint_seed="b",
        )

        status_resp = await client.get("/api/v1/system/status")
        assert status_resp.status_code == 200, status_resp.text
        # Only online workers contribute live protocols.
        assert status_resp.json()["worker_protocols"] == ["worker.v1", "worker.v2"]

        doctor_resp = await client.get("/api/v1/system/doctor")
        assert doctor_resp.status_code == 200, doctor_resp.text
        checks = {c["check_id"]: c for c in doctor_resp.json()["checks"]}
        assert {
            "database",
            "database_rls",
            "schema_migrations",
            "redis",
            "artifact_store",
            "disk",
            "worker_fleet",
            "audit_checkpoints",
            "egress",
        } <= checks.keys()
        assert checks["database_rls"]["state"] == "ok"
        # Runtime without RED2PR_REDIS_URL wires NullQueueTransport: the
        # supported PostgreSQL fallback must be a warning, never failed.
        assert checks["redis"]["state"] == "warning"
        assert "polling fallback" in checks["redis"]["summary"]
        assert "1 online" in checks["worker_fleet"]["summary"]
        assert checks["artifact_store"]["state"] == "ok"
        assert checks["audit_checkpoints"]["state"] == "ok"
        assert checks["egress"]["state"] == "ok"
        # No DSN, path, or secret material may leak into doctor summaries.
        blob = json.dumps(checks)
        assert migrated_db.app_url not in blob
        assert str(tmp_path) not in blob

        # Direct probe injection: a healthy queue transport reports ok.
        direct = await build_doctor_response(
            factory,
            queue_transport=_HealthyTransport(),
            artifact_store=app.state.artifact_store,
            checkpoint_store=ExternalCheckpointStore(tmp_path / "ckpts"),
            checkpoint_keyring=KeyRing(
                [
                    PublicKeyRecord(
                        key_id="ckpt-key-1",
                        public_key_b64="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                        not_before=_now(),
                    )
                ]
            ),
            egress_policy=object(),
            data_dir=tmp_path,
        )
        direct_checks = {c.check_id: c for c in direct.checks}
        assert direct_checks["redis"].state == "ok"
        # Reviewer regression: real NullQueueTransport maps to warning.
        null_check = await _redis_check(NullQueueTransport())
        assert null_check.state == "warning"
        assert "polling fallback" in null_check.summary
        assert direct_checks["audit_checkpoints"].state == "ok"
    finally:
        await _dispose_app(app)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _uv_executable() -> str:
    resolved = shutil.which("uv")
    assert resolved is not None, "uv is required for live CLI subprocess tests"
    return resolved


def _run_cli(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    # Test-controlled argv only (literal command + fixed flags); no shell.
    return subprocess.run(  # noqa: S603
        [_uv_executable(), "run", "--frozen", "red2pr", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )


@pytest.mark.asyncio
async def test_live_cli_subprocess_against_real_fastapi(
    migrated_db: PgTestUrls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare_env(monkeypatch, tmp_path)
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    data_dir = tmp_path / "live-data"
    issuer_secret = "e" * 64
    # Backup prerequisites mirror test_durable_queue_recovery: bundled pg_dump,
    # Ed25519 signing key + trust store, build/config digests, backup directory.
    pg_dump = Path(pgserver.__file__).parent / "pginstall" / "bin" / "pg_dump"
    signing_key = Ed25519PrivateKey.generate()
    signing_path = tmp_path / "backup-sign.pem"
    signing_path.write_bytes(
        signing_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_record = export_ed25519_public_key_record(
        private_key=signing_key,
        key_id="pand35-live-backup",
        not_before=_now() - timedelta(minutes=1),
        trust_domain="red2pr-backup",
    )
    trust_path = tmp_path / "backup-trust.json"
    trust_path.write_text(
        json.dumps({"keys": [public_record.model_dump(mode="json")]}), encoding="utf-8"
    )
    (tmp_path / "backups").mkdir(parents=True, exist_ok=True)
    server_env = {
        **os.environ,
        "RED2PR_ENV": "test",
        "RED2PR_DATABASE_URL": migrated_db.app_url,
        "RED2PR_ADMIN_DATABASE_URL": migrated_db.admin_url,
        "RED2PR_DATA_DIR": str(data_dir),
        "RED2PR_MASTER_KEY_FILE": str(tmp_path / "master.key"),
        "RED2PR_PUBLIC_BASE_URL": base_url,
        "RED2PR_BOOTSTRAP_ISSUER_SECRET": issuer_secret,
        "RED2PR_HTTP_PORT": str(port),
        "RED2PR_PG_DUMP": str(pg_dump),
        "RED2PR_PG_RESTORE": str(pg_dump.with_name("pg_restore")),
        "RED2PR_BACKUP_DIRECTORY": str(tmp_path / "backups"),
        "RED2PR_BUILD_DIGEST": "a" * 64,
        "RED2PR_CONFIG_DIGEST": "b" * 64,
        "RED2PR_BACKUP_SIGNING_KEY_FILE": str(signing_path),
        "RED2PR_BACKUP_SIGNER_KEY_ID": "pand35-live-backup",
        "RED2PR_BACKUP_TRUSTED_KEYS_FILE": str(trust_path),
    }
    server_log = tmp_path / "server.log"
    server = subprocess.Popen(  # noqa: S603 - test-controlled argv, no shell
        [
            _uv_executable(),
            "run",
            "--frozen",
            "red2pr-control",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--mtls-port",
            "0",
        ],
        cwd=REPO_ROOT,
        env=server_env,
        stdout=server_log.open("w", encoding="utf-8"),
        stderr=subprocess.STDOUT,
    )
    try:
        deadline = time.monotonic() + 180
        while True:
            if server.poll() is not None:
                raise AssertionError(
                    f"server exited early rc={server.returncode}: "
                    f"{server_log.read_text(encoding='utf-8')[-4000:]}"
                )
            try:
                health = httpx.get(f"{base_url}/api/v1/system/health", timeout=2)
                if health.status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if time.monotonic() > deadline:
                tail = server_log.read_text(encoding="utf-8")[-4000:]
                raise AssertionError(f"server did not become healthy: {tail}")
            time.sleep(0.5)

        cli_env = {
            **server_env,
            "RED2PR_API_URL": base_url,
            "RED2PR_BOOTSTRAP_ISSUER_SECRET": issuer_secret,
        }
        link_run = _run_cli(cli_env, "setup", "--bootstrap-link")
        assert link_run.returncode == 0, link_run.stdout[-2000:] + link_run.stderr[-2000:]
        fragment = link_run.stdout.split("#bootstrap_token=", 1)[1].split()[0]
        boot_token = urllib.parse.unquote(fragment.strip())

        async with httpx.AsyncClient(base_url=base_url, timeout=30) as http_client:
            pre_csrf = str((await http_client.get("/api/v1/auth/csrf")).json()["csrf_token"])
            headers = {"X-CSRF-Token": pre_csrf, "Origin": base_url}
            claim = await http_client.post(
                "/api/v1/setup/claim",
                headers=headers,
                json={
                    "bootstrap_token": boot_token,
                    "display_name": "Owner P35",
                    "email": "owner.pand35@red2pr.local",
                    "password": OWNER_CREDENTIAL,
                },
            )
            assert claim.status_code == 201, claim.text
            csrf_val = str(claim.json()["csrf_token"])
            ws_resp = await http_client.post(
                "/api/v1/workspaces",
                headers={"X-CSRF-Token": csrf_val, "Origin": base_url},
                json={"name": "Pand35 Live", "slug": "pand35-live"},
            )
            assert ws_resp.status_code == 201, ws_resp.text
            ws_id = str(ws_resp.json()["id"])
            step = await http_client.post(
                "/api/v1/auth/step-up",
                headers={"X-CSRF-Token": csrf_val, "Origin": base_url},
                json={"password": OWNER_CREDENTIAL},
            )
            assert step.status_code == 200, step.text
            csrf_val = str(step.json().get("csrf_token") or csrf_val)
            session_cookie = "; ".join(f"{c.name}={c.value}" for c in http_client.cookies.jar)

        cli_env.update(
            {
                "RED2PR_SESSION_COOKIE": session_cookie,
                "RED2PR_CSRF_TOKEN": csrf_val,
                "RED2PR_WORKSPACE_ID": ws_id,
            }
        )

        doctor_run = _run_cli(cli_env, "doctor")
        assert doctor_run.returncode == 0, doctor_run.stdout[-2000:] + doctor_run.stderr[-2000:]
        assert "database_rls" in doctor_run.stdout

        for args in (
            ("status",),
            ("worker",),
        ):
            run = _run_cli(cli_env, *args)
            assert run.returncode == 0, f"{args}: {run.stdout[-1500:]} {run.stderr[-1500:]}"

        backup_run = _run_cli(cli_env, "backup")
        assert backup_run.returncode == 0, backup_run.stdout[-2000:] + backup_run.stderr[-2000:]
        backup_id = str(json.loads(backup_run.stdout)["id"])

        restore_run = _run_cli(cli_env, "restore", "--backup-id", backup_id, "--dry-run")
        assert restore_run.returncode == 0, restore_run.stdout[-2000:] + restore_run.stderr[-2000:]

        rotate_run = _run_cli(cli_env, "rotate-secrets")
        assert rotate_run.returncode == 0, rotate_run.stdout[-2000:] + rotate_run.stderr[-2000:]

        uninstall_run = _run_cli(cli_env, "uninstall", "--dry-run")
        assert uninstall_run.returncode == 0, (
            uninstall_run.stdout[-2000:] + uninstall_run.stderr[-2000:]
        )
    finally:
        server.terminate()
        try:
            server.wait(timeout=30)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=30)
