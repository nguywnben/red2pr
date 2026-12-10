"""Stage-4 sandbox trust-boundary regression suite for Red2PR v1.0.0 (PAND-25).

Proves, at the lowest effective level with real objects (no daemon mocks
where a real one exists):

- Worker enrollment fails closed for missing / non-PEM / garbage /
  wrong-chain `RED2PR_WORKER_CA` (no system-root fallback, TLS 1.3 pinned).
- A revoked worker certificate is rejected on every broker route
  (poll / heartbeat / artifact upload / result submit) while the same
  certificate is accepted before revocation (real PG + real X.509 chain).
- ADR-037 DNS-pinning egress: loopback / private / link-local / metadata /
  IPv6-transition literals and DNS answers are denied, cleartext HTTP and
  userinfo are denied, registered-endpoint CIDRs are enforced exactly, and
  cross-origin redirects strip credential headers (real loopback servers).
- Archive attacks (traversal, absolute paths, symlink, hardlink, FIFO,
  device) and resource caps (bounded output stream, PID/output clamping).
- Docker confinement: hardened invocation flags + Dockerfile/compose
  non-root posture, and — when a Docker daemon is reachable — a real
  container proving uid, NoNewPrivs, CapEff=0, read-only rootfs,
  network-none, and no host socket. Without Docker the live part skips
  with an explicit reason; on Linux CI (Docker present) it must run.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import io
import os
import shutil
import ssl
import subprocess
import tarfile
import tempfile
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpcore
import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import load_pem_x509_certificate

from py_contracts.crypto import (
    CryptoVerificationError,
    generate_worker_ca_keypair,
    generate_worker_csr,
    issue_worker_client_certificate,
    verify_worker_client_certificate,
)
from py_contracts.primitives import new_uuid7
from py_contracts.worker import (
    IsolationCheckResult,
    ResultV1,
    SandboxJobV1,
    SandboxResourceLimits,
    SandboxResourceUsage,
    WorkerArtifactUploadRequest,
    WorkerJobHeartbeatRequest,
    WorkerPollRequest,
)
from red2pr_worker import (
    MAX_ALLOWED_OUTPUT_BYTES,
    MAX_ALLOWED_PIDS_LIMIT,
    REVIEWED_PROFILE_MANIFESTS,
    EphemeralWorkspaceCleaner,
    UnsafeSourceArchiveError,
    WorkerEnrollmentError,
    build_hardened_oci_invocation,
    safe_extract_source_archive,
    write_seccomp_profile,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _sample_job(
    *,
    pids: int = 256,
    output_bytes: int = 1_048_576,
) -> SandboxJobV1:
    now = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    return SandboxJobV1(
        job_id=new_uuid7(now=now),
        workspace_id=new_uuid7(now=now),
        repository_id=new_uuid7(now=now),
        repair_id=new_uuid7(now=now),
        lease_epoch=1,
        capability_nonce="nonce_v1_sandbox_01",
        issued_at=now,
        expires_at=now + timedelta(minutes=5),
        base_sha="a" * 40,
        source_archive_digest="b" * 64,
        profile_id="python-pytest-linux",
        profile_revision=REVIEWED_PROFILE_MANIFESTS["python-pytest-linux"].revision,
        image_digest=REVIEWED_PROFILE_MANIFESTS["python-pytest-linux"].image_digest,
        command_ids=["pytest-targeted"],
        resource_limits=SandboxResourceLimits(
            cpu=1,
            memory_bytes=1_073_741_824,
            disk_bytes=10_737_418_240,
            pids=pids,
            wall_seconds=60,
            output_bytes=output_bytes,
        ),
        network_policy_digest="d" * 64,
        artifact_upload_capability="cap_v1_sandbox_ticket",
        expected_worker_trust_domain="red2pr.internal",
        supervisor_policy_digest="e" * 64,
    )


def test_worker_ca_missing_wrong_and_garbage_fails_closed(tmp_path: Path) -> None:
    """Missing/unreadable/non-PEM/garbage `RED2PR_WORKER_CA` fails closed."""
    from red2pr_worker.runtime import (
        _read_pinned_worker_ca,
        build_pinned_enroll_ssl_context,
    )

    # Missing file.
    with pytest.raises(WorkerEnrollmentError, match="RED2PR_WORKER_CA"):
        _read_pinned_worker_ca(tmp_path / "does-not-exist.crt")

    # Not a PEM bundle.
    not_pem = tmp_path / "ca.txt"
    not_pem.write_text("this is not a certificate\n", encoding="utf-8")
    with pytest.raises(WorkerEnrollmentError, match="PEM certificate"):
        _read_pinned_worker_ca(not_pem)

    # PEM armor around garbage is not a valid CA bundle.
    garbage = tmp_path / "garbage.crt"
    garbage.write_text(
        "-----BEGIN CERTIFICATE-----\nZ2FyYmFnZQ==\n-----END CERTIFICATE-----\n",
        encoding="utf-8",
    )
    with pytest.raises(WorkerEnrollmentError, match="not a valid CA PEM"):
        _read_pinned_worker_ca(garbage)

    # Real CA: pinned context is TLS 1.3-only with hostname verification.
    ca_pem, _ca_key = generate_worker_ca_keypair(now=datetime.now(tz=UTC))
    ca_path = tmp_path / "ca.crt"
    ca_path.write_text(ca_pem, encoding="utf-8")
    assert _read_pinned_worker_ca(ca_path) == ca_pem
    ctx = build_pinned_enroll_ssl_context(ca_path)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.check_hostname is True


def test_wrong_worker_ca_does_not_validate_foreign_leaf() -> None:
    """A leaf issued by CA-A must not verify against pinned CA-B."""
    now = datetime.now(tz=UTC)
    ca_a_pem, ca_a_key = generate_worker_ca_keypair(now=now)
    ca_b_pem, _ca_b_key = generate_worker_ca_keypair(now=now)
    worker_id = new_uuid7(now=now)
    csr_pem, _key_pem = generate_worker_csr(host_id="host-1", trust_domain="red2pr.internal")
    leaf_pem, _serial, _fp, _exp = issue_worker_client_certificate(
        ca_cert_pem=ca_a_pem,
        ca_private_key_pem=ca_a_key,
        csr_pem=csr_pem,
        worker_id=worker_id,
        trust_domain="red2pr.internal",
        now=now,
    )
    verified = verify_worker_client_certificate(cert_der_or_pem=leaf_pem, ca_cert_pem=ca_a_pem)
    assert verified.worker_id == worker_id
    with pytest.raises(CryptoVerificationError):
        verify_worker_client_certificate(cert_der_or_pem=leaf_pem, ca_cert_pem=ca_b_pem)


def test_enrollment_preflight_without_worker_ca_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No saved creds + no env CA -> fail closed (no system-root fallback)."""
    from red2pr_worker.runtime import _preflight_daemon_config

    for var in (
        "RED2PR_WORKER_CA",
        "RED2PR_WORKER_CERT",
        "RED2PR_WORKER_KEY",
        "RED2PR_WORKER_ENROLL_TOKEN_FILE",
    ):
        monkeypatch.delenv(var, raising=False)
    args = argparse.Namespace(
        state_dir=str(tmp_path / "state"),
        scratch_dir=str(tmp_path / "scratch"),
        trust_domain="red2pr.internal",
        control_url="https://127.0.0.1:8443",
        allow_trusted_local_mode=False,
    )
    with pytest.raises(WorkerEnrollmentError, match="system-root CA fallback"):
        _preflight_daemon_config(args)


# ---------------------------------------------------------------------------
# Revoked-certificate rejection on every broker route (real PG + X.509)
# ---------------------------------------------------------------------------


def _sandbox_pg_urls() -> Iterator[tuple[str, str]]:
    import pgserver

    from red2pr_control.db.engine import ensure_compatible_event_loop

    ensure_compatible_event_loop()
    external_admin = os.environ.get("RED2PR_TEST_ADMIN_DATABASE_URL")
    if external_admin:
        parsed = urlparse(external_admin)
        host = parsed.hostname or "127.0.0.1"
        port_part = f":{parsed.port}" if parsed.port else ""
        app_url = urlunparse(
            (
                "postgresql+psycopg",
                f"red2pr_app:red2pr_app_local_test_pw_25@{host}{port_part}",
                parsed.path or "/postgres",
                parsed.params,
                parsed.query,
                parsed.fragment,
            )
        )
        yield external_admin, app_url
        return
    with (
        tempfile.TemporaryDirectory(prefix="red2pr_v1sandbox_pg_") as tmp_dir,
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
        # Mirror the durable-suite role-URL builder: pgserver URIs may be
        # socket-based (no TCP host/port), so the port segment is conditional
        # and the original query (socket dir) is preserved.
        sb_host = parsed.hostname or "127.0.0.1"
        sb_port = f":{parsed.port}" if parsed.port else ""
        app_url = urlunparse(
            (
                "postgresql+psycopg",
                f"red2pr_app:red2pr_app_local_test_pw_25@{sb_host}{sb_port}",
                parsed.path or "/postgres",
                parsed.params,
                parsed.query,
                parsed.fragment,
            )
        )
        yield admin_url, app_url


def _broker_request(leaf_pem: str, path: str = "/internal/v1/workers/poll") -> Any:
    from starlette.requests import Request

    der = load_pem_x509_certificate(leaf_pem.encode("ascii")).public_bytes(Encoding.DER)
    scope = {
        "type": "http",
        "method": "POST",
        "path": path,
        "headers": [],
        "extensions": {"tls": {"tls_version": "TLSv1.3", "client_cert_der": der}},
    }
    return Request(scope)


@pytest.mark.asyncio
async def test_revoked_worker_cert_rejected_on_all_broker_routes(tmp_path: Path) -> None:
    """Poll/heartbeat/upload/result all reject a revoked cert; valid cert passes."""
    from sqlalchemy import select

    from py_contracts.crypto import MasterKeyRing
    from red2pr_control.core.errors import ForbiddenError
    from red2pr_control.db.base import WorkerModel
    from red2pr_control.db.engine import (
        create_app_engine,
        create_session_factory,
        run_alembic_upgrade,
    )
    from red2pr_control.db.rls import instance_rls_session
    from red2pr_control.orchestrator.queue import DurableTaskQueueService
    from red2pr_control.orchestrator.worker_broker import WorkerBrokerService
    from red2pr_control.triage_evidence.artifact_store import LocalEncryptedArtifactStore

    now = datetime.now(tz=UTC)
    _pg_gen = _sandbox_pg_urls()
    admin_url, app_url = next(_pg_gen)
    db_name = "r2pr_v1_sandbox"
    from sqlalchemy import text as sa_text

    from red2pr_control.db.engine import create_admin_engine

    base_engine = create_admin_engine(admin_url)
    try:
        async with base_engine.connect() as conn:
            await conn.execution_options(isolation_level="AUTOCOMMIT")
            await conn.execute(
                sa_text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=:name"
                ),
                {"name": db_name},
            )
            await conn.execute(sa_text(f"DROP DATABASE IF EXISTS {db_name}"))
            await conn.execute(sa_text(f"CREATE DATABASE {db_name}"))
    finally:
        await base_engine.dispose()
    from sqlalchemy.engine import make_url as sa_make_url

    db_admin = sa_make_url(admin_url).set(database=db_name).render_as_string(hide_password=False)
    db_app = sa_make_url(app_url).set(database=db_name).render_as_string(hide_password=False)
    run_alembic_upgrade(
        db_admin,
        "head",
        app_role_name="red2pr_app",
        app_role_password="red2pr_app_local_test_pw_25",
    )
    engine = create_app_engine(db_app)
    factory = create_session_factory(engine)
    signing_key = b"\x48" * 32
    keys = MasterKeyRing(active_version=1, keys={1: b"\x38" * 32})
    broker = WorkerBrokerService(
        session_factory=factory,
        signing_key=signing_key,
        queue_service=DurableTaskQueueService(session_factory=factory, signing_key=signing_key),
        artifact_store=LocalEncryptedArtifactStore(root_dir=tmp_path / "objects", key_ring=keys),
        master_key_ring=keys,
    )
    worker_id = new_uuid7(now=now)
    csr_pem, _csr_key = generate_worker_csr(host_id="sandbox-host", trust_domain="red2pr.internal")
    leaf_pem, identity, _ca_pem = await broker.ca.sign_worker_csr(
        csr_pem=csr_pem,
        worker_id=worker_id,
        trust_domain="red2pr.internal",
        now=now,
    )
    async with instance_rls_session(factory, mode="instance_admin") as db:
        db.add(
            WorkerModel(
                id=worker_id,
                host_id="sandbox-host",
                trust_domain="red2pr.internal",
                runtime_name="oci",
                status="online",
                protocol_versions_json=["worker.v1"],
                capabilities_json={},
                mtls_cert_serial=identity.serial_hex,
                mtls_cert_fingerprint_sha256=identity.fingerprint_sha256,
                mtls_cert_pem=leaf_pem,
                mtls_cert_expires_at=identity.not_valid_after,
                heartbeat_at=now,
                created_at=now,
                updated_at=now,
            )
        )
    job_id = new_uuid7(now=now)
    payload_bytes = b"sandbox upload"
    result = ResultV1(
        job_id=job_id,
        lease_epoch=1,
        capability_nonce="nonce_v1_sandbox_01",
        worker_id=worker_id,
        started_at=now - timedelta(seconds=4),
        ended_at=now,
        exit_code=0,
        termination="exited",
        command_digest="1" * 64,
        image_digest="2" * 64,
        environment_digest="3" * 64,
        source_digest="4" * 64,
        artifact_refs=[],
        resource_usage=SandboxResourceUsage(
            wall_ms=4000,
            max_memory_bytes=64_000_000,
            disk_written_bytes=8192,
            output_bytes=1024,
        ),
        isolation_checks=[
            IsolationCheckResult(check_id="network_none", passed=True, detail="isolated")
        ],
        signer_key_id="dr-sandbox-signer",
        signature="00" * 32,
    )
    try:
        # Positive control: valid cert authenticates and polls.
        ok_request = _broker_request(leaf_pem)
        authenticated = await broker.authenticate_mtls_worker(ok_request, now=now)
        assert authenticated.id == worker_id
        poll_ok = await broker.poll_worker_job(
            _broker_request(leaf_pem),
            worker_id=worker_id,
            payload=WorkerPollRequest(),
            now=now,
        )
        assert poll_ok.worker_status == "online"

        # Revoke, then every route must reject with worker_certificate_revoked.
        async with instance_rls_session(factory, mode="instance_admin") as db:
            row = await db.scalar(select(WorkerModel).where(WorkerModel.id == worker_id))
            assert row is not None
            row.mtls_cert_revoked_at = now

        async def _expect_revoked(coro: Any) -> None:
            with pytest.raises(ForbiddenError) as exc_info:
                await coro
            assert exc_info.value.code == "worker_certificate_revoked"

        await _expect_revoked(
            broker.poll_worker_job(
                _broker_request(leaf_pem),
                worker_id=worker_id,
                payload=WorkerPollRequest(),
                now=now,
            )
        )
        await _expect_revoked(
            broker.heartbeat_sandbox_job(
                _broker_request(leaf_pem),
                job_id=job_id,
                payload=WorkerJobHeartbeatRequest(
                    lease_epoch=1, capability_nonce="nonce_v1_sandbox_01"
                ),
                now=now,
            )
        )
        await _expect_revoked(
            broker.upload_sandbox_artifact(
                _broker_request(leaf_pem),
                job_id=job_id,
                upload_capability="bogus-capability",
                payload=WorkerArtifactUploadRequest(
                    lease_epoch=1,
                    capability_nonce="nonce_v1_sandbox_01",
                    slot_name="stdout",
                    content_b64=base64.b64encode(payload_bytes).decode("ascii"),
                    digest=hashlib.sha256(payload_bytes).hexdigest(),
                ),
                now=now,
            )
        )
        await _expect_revoked(
            broker.submit_sandbox_result(
                _broker_request(leaf_pem),
                job_id=job_id,
                result=result,
                now=now,
            )
        )
    finally:
        await engine.dispose()
        drop_engine = create_admin_engine(admin_url)
        try:
            async with drop_engine.connect() as conn:
                await conn.execution_options(isolation_level="AUTOCOMMIT")
                await conn.execute(
                    sa_text(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=:name"
                    ),
                    {"name": db_name},
                )
                await conn.execute(sa_text(f"DROP DATABASE IF EXISTS {db_name}"))
        finally:
            await drop_engine.dispose()
            next(_pg_gen, None)  # exhaust generator: stops pgserver + cleans temp dir


# ---------------------------------------------------------------------------
# ADR-037 DNS-pinning SSRF denial + redirect credential stripping
# ---------------------------------------------------------------------------


class _FakeDns:
    def __init__(self, mapping: dict[str, tuple[str, ...]]) -> None:
        self._mapping = mapping

    async def resolve(self, host: str, port: int) -> tuple[str, ...]:
        _ = port
        return self._mapping.get(host, (host,))


@pytest.mark.asyncio
async def test_adr037_ssrf_denial_matrix() -> None:
    """Loopback/private/metadata/transition targets denied; rules exact."""
    import httpx as _httpx

    from red2pr_control.core.egress import (
        EgressBlockedError,
        EgressPolicyEngine,
        InMemoryEndpointAllowlistProvider,
        RegisteredEndpointRule,
    )

    async def _denied_code(engine: Any, url: str) -> str:
        with pytest.raises(EgressBlockedError) as exc_info:
            await engine.evaluate_and_resolve(adapter="github", url=_httpx.URL(url))
        return exc_info.value.code

    open_engine = EgressPolicyEngine(dns_resolver=_FakeDns({}))
    # Literal forbidden targets (no DNS involved).
    assert (
        await _denied_code(open_engine, "https://127.0.0.1/admin") == "egress_ip_permanently_denied"
    )
    assert await _denied_code(open_engine, "https://[::1]/admin") == "egress_ip_permanently_denied"
    assert (
        await _denied_code(open_engine, "https://169.254.169.254/latest/meta-data/")
        == "egress_ip_permanently_denied"
    )
    assert (
        await _denied_code(open_engine, "https://[fd00:ec2::254]/")
        == "egress_ip_permanently_denied"
    )
    assert (
        await _denied_code(open_engine, "https://[::ffff:127.0.0.1]/")
        == "egress_ip_permanently_denied"
    )
    assert await _denied_code(open_engine, "https://10.0.0.9/") == "egress_private_ip_denied"
    assert await _denied_code(open_engine, "https://192.168.1.9/") == "egress_private_ip_denied"
    assert await _denied_code(open_engine, "https://[fc00::1]/") == "egress_private_ip_denied"
    # Scheme / cleartext / userinfo policy.
    assert (
        await _denied_code(open_engine, "http://93.184.216.34/") == "egress_cleartext_http_denied"
    )
    assert (
        await _denied_code(open_engine, "https://user:pass@93.184.216.34/")
        == "egress_url_userinfo_denied"
    )
    assert await _denied_code(open_engine, "ftp://93.184.216.34/") == "egress_scheme_denied"

    # DNS rebinding shapes: any bad answer poisons the whole resolution.
    rebinding = EgressPolicyEngine(
        dns_resolver=_FakeDns({"evil.example": ("93.184.216.34", "10.0.0.1")})
    )
    assert await _denied_code(rebinding, "https://evil.example/") == "egress_private_ip_denied"
    metadata_dns = EgressPolicyEngine(
        dns_resolver=_FakeDns({"sneaky.example": ("169.254.169.254",)})
    )
    assert (
        await _denied_code(metadata_dns, "https://sneaky.example/")
        == "egress_ip_permanently_denied"
    )
    public_dns = EgressPolicyEngine(dns_resolver=_FakeDns({"good.example": ("93.184.216.34",)}))
    allowed = await public_dns.evaluate_and_resolve(
        adapter="github", url=_httpx.URL("https://good.example/path")
    )
    assert [ip.compressed for ip in allowed.pinned_ips] == ["93.184.216.34"]

    # Registered endpoint: exact (adapter, scheme, host, port) + CIDR containment.
    rule = RegisteredEndpointRule.from_values(
        endpoint_id="v1-lab",
        adapter="github",
        scheme="http",
        host="lab.internal",
        port=8080,
        cidrs=("10.24.0.0/24",),
    )
    registered = EgressPolicyEngine(
        allowlist_provider=InMemoryEndpointAllowlistProvider([rule]),
        dns_resolver=_FakeDns({"lab.internal": ("10.24.0.10",)}),
    )
    ok = await registered.evaluate_and_resolve(
        adapter="github", url=_httpx.URL("http://lab.internal:8080/health")
    )
    assert [ip.compressed for ip in ok.pinned_ips] == ["10.24.0.10"]
    stray = EgressPolicyEngine(
        allowlist_provider=InMemoryEndpointAllowlistProvider([rule]),
        dns_resolver=_FakeDns({"lab.internal": ("10.25.0.10",)}),
    )
    assert await _denied_code(stray, "http://lab.internal:8080/health") == "egress_cidr_mismatch"
    # Same host on a different port does not inherit the registration.
    assert (
        await _denied_code(registered, "http://lab.internal:9090/health")
        == "egress_cleartext_http_denied"
    )


class _FakeHttpCoreStream(httpcore.AsyncNetworkStream):
    """In-memory httpcore stream: parses one request, replies from routes."""

    def __init__(
        self,
        routes: dict[tuple[int, str], tuple[int, str | None, bytes]],
        seen: list[tuple[int, str, dict[str, str]]],
        port: int,
    ) -> None:
        self._routes = routes
        self._seen = seen
        self._port = port
        self._buffer = bytearray()
        self._response: bytes | None = None
        self._offset = 0
        self._closed = False

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        _ = timeout
        self._buffer.extend(buffer)
        if self._response is None and b"\r\n\r\n" in self._buffer:
            head = bytes(self._buffer).split(b"\r\n\r\n", 1)[0].decode("latin-1")
            lines = head.split("\r\n")
            _method, path, _version = lines[0].split(" ", 2)
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip().lower()] = value.strip()
            self._seen.append((self._port, path, headers))
            status, location, body = self._routes.get((self._port, path), (404, None, b"nf"))
            reason = {200: "OK", 302: "Found", 404: "Not Found"}.get(status, "X")
            response_head = f"HTTP/1.1 {status} {reason}\r\nContent-Length: {len(body)}\r\n"
            if location is not None:
                response_head += f"Location: {location}\r\n"
            response_head += "\r\n"
            self._response = response_head.encode("latin-1") + body

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        _ = timeout
        if self._response is None or self._offset >= len(self._response):
            return b""
        chunk = self._response[self._offset : self._offset + max_bytes]
        self._offset += len(chunk)
        return chunk

    async def close(self) -> None:
        self._closed = True

    async def aclose(self) -> None:
        self._closed = True

    async def start_tls(
        self, ssl_context: Any, server_hostname: str | None = None, timeout: float | None = None
    ) -> Any:
        _ = ssl_context, server_hostname, timeout
        return self

    def get_extra_info(self, info: str) -> Any:
        _ = info
        return None


class _FakeHttpCoreBackend(httpcore.AsyncNetworkBackend):
    """httpcore backend seam: routes by destination port, records requests."""

    def __init__(
        self,
        routes: dict[tuple[int, str], tuple[int, str | None, bytes]],
        seen: list[tuple[int, str, dict[str, str]]],
    ) -> None:
        self._routes = routes
        self._seen = seen

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: Any = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        _ = host, timeout, local_address, socket_options
        return _FakeHttpCoreStream(self._routes, self._seen, port)

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: Any = None
    ) -> Any:
        _ = path, timeout, socket_options
        raise RuntimeError("unix sockets unsupported in fake backend")

    def get_extra_info(self, info: str) -> Any:
        _ = info
        return None

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)


@pytest.mark.asyncio
async def test_redirect_strips_credentials_cross_origin_only() -> None:
    """Cross-origin redirects strip Authorization/Cookie/*-token; same-origin keeps.

    Runs the production EgressSafeHttpClient redirect loop over a fake
    httpcore network backend (the injectable socket seam): policy
    evaluation, DNS pinning, and header stripping are production code;
    only TCP byte carriage is in-memory. Loopback servers cannot be used
    here because ADR-037 permanently denies loopback even when registered.
    """
    import httpx as _httpx

    from red2pr_control.core.egress import (
        EgressBlockedError,
        EgressPolicyEngine,
        EgressSafeHttpClient,
        InMemoryEndpointAllowlistProvider,
        RegisteredEndpointRule,
    )

    port_a, port_b = 18001, 18002
    seen: list[tuple[int, str, dict[str, str]]] = []
    routes: dict[tuple[int, str], tuple[int, str | None, bytes]] = {
        (port_a, "/cross"): (302, f"http://lab-b.internal:{port_b}/landing", b""),
        (port_a, "/same"): (302, "/landing", b""),
        (port_a, "/landing"): (200, None, b"landed-a"),
        (port_a, "/to-private"): (302, "http://10.0.0.9/secret", b""),
        (port_b, "/landing"): (200, None, b"landed-b"),
    }
    rules = [
        RegisteredEndpointRule.from_values(
            endpoint_id="v1-lab-a",
            adapter="github",
            scheme="http",
            host="lab-a.internal",
            port=port_a,
            cidrs=("93.184.216.34/32",),
        ),
        RegisteredEndpointRule.from_values(
            endpoint_id="v1-lab-b",
            adapter="github",
            scheme="http",
            host="lab-b.internal",
            port=port_b,
            cidrs=("93.184.216.35/32",),
        ),
    ]
    engine = EgressPolicyEngine(
        allowlist_provider=InMemoryEndpointAllowlistProvider(rules),
        dns_resolver=_FakeDns(
            {"lab-a.internal": ("93.184.216.34",), "lab-b.internal": ("93.184.216.35",)}
        ),
    )
    backend = _FakeHttpCoreBackend(routes, seen)
    headers = {
        "Authorization": "Bearer [REDACTED]",
        "Cookie": "session=secret-cookie",
        "X-Api-Key": "secret-key-value",
        "X-Custom-Flag": "keep-me",
    }
    async with EgressSafeHttpClient(
        adapter="github",
        policy_engine=engine,
        network_backend=backend,
    ) as client:
        cross = await client.request(
            "GET", _httpx.URL(f"http://lab-a.internal:{port_a}/cross"), headers=headers
        )
        assert cross.status_code == 200
        landed_b = [h for port, path, h in seen if port == port_b and path == "/landing"]
        assert landed_b, "redirect never reached second origin"
        assert "authorization" not in landed_b[-1]
        assert "cookie" not in landed_b[-1]
        assert "x-api-key" not in landed_b[-1]
        assert landed_b[-1].get("x-custom-flag") == "keep-me"

        same = await client.request(
            "GET", _httpx.URL(f"http://lab-a.internal:{port_a}/same"), headers=headers
        )
        assert same.status_code == 200
        landing_a = [h for port, path, h in seen if port == port_a and path == "/landing"]
        assert landing_a, "same-origin redirect never landed"
        assert landing_a[-1].get("authorization") == headers["Authorization"]
        assert landing_a[-1].get("cookie") == "session=secret-cookie"

        with pytest.raises(EgressBlockedError) as exc_info:
            await client.request(
                "GET", _httpx.URL(f"http://lab-a.internal:{port_a}/to-private"), headers=headers
            )
        # Unregistered http redirect target: cleartext denial fires first.
        assert exc_info.value.code == "egress_cleartext_http_denied"


# ---------------------------------------------------------------------------
# Archive attacks + resource caps
# ---------------------------------------------------------------------------


def _tar_bytes(members: list[tuple[str, bytes, str, str | None]]) -> bytes:
    """Build a tar.gz from (name, payload, kind, linkname) member tuples."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, payload, kind, linkname in members:
            info = tarfile.TarInfo(name=name)
            if kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = linkname or ""
                tf.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = linkname or ""
                tf.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                tf.addfile(info)
            elif kind == "chardev":
                info.type = tarfile.CHRTYPE
                info.devmajor = 1
                info.devminor = 3
                tf.addfile(info)
            else:
                info.size = len(payload)
                info.mode = 0o644
                tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def test_archive_zip_slip_symlink_hardlink_fifo_and_device_rejected(tmp_path: Path) -> None:
    """Traversal/absolute/symlink/hardlink/FIFO/device members fail closed."""
    cleaner = EphemeralWorkspaceCleaner(tmp_path / "scratch")
    job = _sample_job()
    dirs = cleaner.prepare_job_directories(job.job_id)
    attacks = [
        _tar_bytes([("../../etc/cron.d/evil", b"x", "file", None)]),
        _tar_bytes([("/abs/path", b"x", "file", None)]),
        _tar_bytes([("link", b"", "symlink", "/etc/passwd")]),
        _tar_bytes([("a.txt", b"x", "file", None), ("hard", b"", "hardlink", "a.txt")]),
        _tar_bytes([("pipe", b"", "fifo", None)]),
        _tar_bytes([("null-dev", b"", "chardev", None)]),
        # Zip-slip shaping inside tar: nested traversal after a legit member.
        _tar_bytes([("ok.txt", b"x", "file", None), ("sub/../../escape", b"x", "file", None)]),
    ]
    for payload in attacks:
        with pytest.raises(UnsafeSourceArchiveError):
            safe_extract_source_archive(payload, worktree_dir=dirs.worktree_dir)
    # Nothing escaped the worktree.
    assert not (dirs.worktree_dir.parent / "escape").exists()
    assert not (tmp_path / "etc").exists()


@pytest.mark.asyncio
async def test_bounded_output_stream_and_invocation_caps(tmp_path: Path) -> None:
    """Output stream truncates at cap; invocation clamps PID/output to NFR-14."""
    from red2pr_worker.oci_runner import _read_bounded_stream

    reader = asyncio.StreamReader()
    reader.feed_data(b"x" * 10_000)
    reader.feed_eof()
    data, truncated = await _read_bounded_stream(reader, max_bytes=1024)
    assert len(data) == 1024
    assert truncated is True

    reader2 = asyncio.StreamReader()
    reader2.feed_data(b"short")
    reader2.feed_eof()
    data2, truncated2 = await _read_bounded_stream(reader2, max_bytes=1024)
    assert data2 == b"short"
    assert truncated2 is False

    cleaner = EphemeralWorkspaceCleaner(tmp_path / "scratch")
    greedy = _sample_job(pids=4096, output_bytes=10**15)
    dirs = cleaner.prepare_job_directories(greedy.job_id)
    seccomp_path = write_seccomp_profile(tmp_path / "seccomp")
    spec = build_hardened_oci_invocation(greedy, dirs=dirs, seccomp_profile_path=seccomp_path)
    assert spec.pids_limit == MAX_ALLOWED_PIDS_LIMIT
    assert f"--pids-limit={MAX_ALLOWED_PIDS_LIMIT}" in spec.cli_args
    assert spec.output_bytes == MAX_ALLOWED_OUTPUT_BYTES


# ---------------------------------------------------------------------------
# Docker confinement (static always; live when a daemon is reachable)
# ---------------------------------------------------------------------------


def test_hardened_invocation_and_deploy_posture_are_non_root_locked_down(
    tmp_path: Path,
) -> None:
    """Guest runs non-root read-only cap-dropped; worker image/compose use 10001."""
    cleaner = EphemeralWorkspaceCleaner(tmp_path / "scratch")
    job = _sample_job()
    dirs = cleaner.prepare_job_directories(job.job_id)
    seccomp_path = write_seccomp_profile(tmp_path / "seccomp")
    spec = build_hardened_oci_invocation(job, dirs=dirs, seccomp_profile_path=seccomp_path)
    assert "--network=none" in spec.cli_args
    assert "--read-only" in spec.cli_args
    assert "--cap-drop=ALL" in spec.cli_args
    assert "--security-opt=no-new-privileges:true" in spec.cli_args
    # Exact non-root guest identity emitted by the production builder.
    assert "--user=65534:65534" in spec.cli_args
    assert not any("docker.sock" in mount for mount in spec.mounts)
    assert not any("docker.sock" in arg for arg in spec.cli_args)

    dockerfile = (REPO_ROOT / "deploy" / "docker" / "worker-supervisor.Dockerfile").read_text(
        encoding="utf-8"
    )
    assert "USER 10001:10001" in dockerfile
    compose = (REPO_ROOT / "deploy" / "compose" / "compose.local.yml").read_text(encoding="utf-8")
    assert 'user: "10001:10001"' in compose
    assert "read_only: true" in compose
    assert "no-new-privileges:true" in compose


def test_docker_confinement_live_when_daemon_available() -> None:
    """Real container: uid!=0, NoNewPrivs=1, CapEff=0, RO rootfs, no net/sock.

    Skips only when Docker is absent/unreachable or the test image cannot
    be pulled; on Linux CI (Docker present) the pull is attempted and the
    assertions run.
    """
    docker = shutil.which("docker")
    if docker is None:
        # S4/ADR-057: real-container proof is mandatory in CI — missing
        # Docker there is a failure, never a silent skip.
        if os.environ.get("CI") == "true":
            pytest.fail("docker binary not available on this host (CI=true fail-closed)")
        pytest.skip("docker binary not available on this host")
    info = subprocess.run(  # noqa: S603 - fixed argv from shutil.which, shell=False
        [docker, "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if info.returncode != 0:
        if os.environ.get("CI") == "true":
            pytest.fail(f"docker daemon unreachable in CI: {info.stderr.strip()[:200]}")
        pytest.skip(f"docker daemon unreachable: {info.stderr.strip()[:200]}")
    # Digest-pinned test image (busybox); override via RED2PR_TEST_SANDBOX_IMAGE.
    image = os.environ.get(
        "RED2PR_TEST_SANDBOX_IMAGE",
        "busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4",
    )
    pull = subprocess.run(  # noqa: S603 - fixed argv, shell=False
        [docker, "pull", image], capture_output=True, text=True, timeout=300, check=False
    )
    if pull.returncode != 0:
        # Mandatory in Linux CI: a pull failure there is a failure, not a skip.
        if os.environ.get("CI") == "true":
            pytest.fail(f"test image {image} pull failed in CI: {pull.stderr.strip()[:200]}")
        pytest.skip(f"test image {image} unavailable: {pull.stderr.strip()[:200]}")
    script = (
        "echo UID=$(id -u); "
        "grep NoNewPrivs /proc/self/status; "
        "grep CapEff /proc/self/status; "
        "if touch /etc/canary 2>/dev/null; then echo ROOTFS_WRITABLE; "
        "else echo ROOTFS_READONLY; fi; "
        "if wget -qO- --timeout=2 http://1.1.1.1/ >/dev/null 2>&1; then echo NET_OK; "
        "else echo NET_NONE; fi; "
        "if [ -S /var/run/docker.sock ]; then echo SOCK_PRESENT; else echo SOCK_ABSENT; fi"
    )
    run = subprocess.run(  # noqa: S603 - fixed argv, shell=False
        [
            docker,
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user=65534:65534",
            "--tmpfs=/tmp:rw,noexec,nosuid,size=65536k",
            image,
            "sh",
            "-c",
            script,
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    output = run.stdout + run.stderr
    assert run.returncode == 0, output
    assert "UID=65534" in output
    assert "NoNewPrivs:\t1" in output or "NoNewPrivs: 1" in output
    assert "CapEff:\t0000000000000000" in output or "CapEff: 0000000000000000" in output
    assert "ROOTFS_READONLY" in output
    assert "NET_NONE" in output
    assert "SOCK_ABSENT" in output
