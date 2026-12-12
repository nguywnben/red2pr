"""Dual-listener wiring (`PAND-6`): plaintext 8080 = control API; 8443 = internal.

Real loopback sockets + TLS 1.3 verify:
- `GET /api/v1/system/health` succeeds on plaintext.
- `/internal/v1/*` returns 404 on plaintext even with a valid worker cert.
- `/internal/v1/*` succeeds over mTLS only with a CA-issued worker client cert;
  no cert -> 401 (broker-style extension check), non-internal paths on mTLS -> 404.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import ssl
import stat
import sys
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from py_contracts.crypto import (
    generate_worker_ca_keypair,
    generate_worker_csr,
    issue_worker_client_certificate,
    issue_worker_server_certificate,
)
from red2pr_control.orchestrator.worker_broker import ServerTlsMaterial
from red2pr_control.runtime import (
    build_mtls_uvicorn_config,
    build_plain_uvicorn_config,
    resolve_mtls_hostnames,
    resolve_mtls_port,
    resolve_worker_count,
    serve_dual_listeners,
    start_mtls_listener,
    wrap_mtls_app,
    wrap_plain_http_app,
)


def _stub_app() -> FastAPI:
    app = FastAPI()

    @app.get("/api/v1/system/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/internal/v1/workers/{worker_id}/poll")
    async def poll(worker_id: str, request: Request) -> JSONResponse:
        tls_ext = (request.scope.get("extensions") or {}).get("tls")
        if not isinstance(tls_ext, dict) or not tls_ext.get("client_cert_der"):
            return JSONResponse({"code": "mtls_client_certificate_required"}, status_code=401)
        return JSONResponse(
            {
                "worker_id": worker_id,
                "tls_version": tls_ext.get("tls_version"),
                "has_client_cert": True,
            }
        )

    return app


def _tls_material() -> tuple[ServerTlsMaterial, str, str, str]:
    ca_cert, ca_key = generate_worker_ca_keypair()
    srv_cert, srv_key = issue_worker_server_certificate(
        ca_cert_pem=ca_cert,
        ca_private_key_pem=ca_key,
        hostnames=("control", "localhost"),
        ip_addresses=("127.0.0.1", "::1"),
    )
    client_csr, client_key = generate_worker_csr(
        host_id="00000000-0000-7000-8000-000000000001", trust_domain="worker.red2pr.internal"
    )
    client_cert, *_ = issue_worker_client_certificate(
        ca_cert_pem=ca_cert,
        ca_private_key_pem=ca_key,
        csr_pem=client_csr,
        worker_id="00000000-0000-7000-8000-000000000001",
        trust_domain="worker.red2pr.internal",
    )
    return (
        ServerTlsMaterial(ca_cert_pem=ca_cert, server_cert_pem=srv_cert, server_key_pem=srv_key),
        ca_cert,
        client_cert,
        client_key,
    )


def _client_ctx(ca_cert: str, cert: str | None = None, key: str | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = False
    ctx.load_verify_locations(cadata=ca_cert)
    if cert is not None and key is not None:
        with tempfile.TemporaryDirectory(prefix="red2pr-dual-client-") as td:
            c = Path(td) / "client.crt"
            k = Path(td) / "client.key"
            c.write_text(cert, encoding="utf-8", newline="\n")
            k.write_text(key, encoding="utf-8", newline="\n")
            ctx.load_cert_chain(certfile=str(c), keyfile=str(k))
    return ctx


@asynccontextmanager
async def _dual_servers(
    tls: ServerTlsMaterial,
) -> AsyncIterator[tuple[str, str]]:
    app = _stub_app()
    plain_cfg = build_plain_uvicorn_config(wrap_plain_http_app(app), host="127.0.0.1", port=0)
    plain_cfg.load()
    plain_server = uvicorn.Server(plain_cfg)
    plain_task = asyncio.create_task(plain_server.serve())
    ssl_ctx = tls.build_ssl_context(cert_reqs=ssl.CERT_OPTIONAL)
    mtls_cfg = build_mtls_uvicorn_config(
        wrap_mtls_app(app), host="127.0.0.1", port=0, ssl_context=ssl_ctx
    )
    mtls_listener = await start_mtls_listener(mtls_cfg)
    try:
        for _ in range(100):
            if plain_server.started:
                break
            await asyncio.sleep(0.05)
        assert plain_server.started
        assert plain_server.servers and plain_server.servers[0].sockets
        plain_port = int(plain_server.servers[0].sockets[0].getsockname()[1])
        assert mtls_listener.sockets
        mtls_port = int(mtls_listener.sockets[0].getsockname()[1])
        yield f"http://127.0.0.1:{plain_port}", f"https://127.0.0.1:{mtls_port}"
    finally:
        mtls_listener.close()
        await mtls_listener.wait_closed()
        plain_server.should_exit = True
        await asyncio.wait_for(plain_task, timeout=10)


def test_resolve_mtls_port_and_hostnames(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RED2PR_MTLS_PORT", raising=False)
    monkeypatch.delenv("RED2PR_MTLS_HOSTNAMES", raising=False)
    assert resolve_mtls_port(None) == 8443
    assert resolve_mtls_port(0) == 0
    assert resolve_mtls_hostnames() == ("control", "localhost")
    monkeypatch.setenv("RED2PR_MTLS_PORT", "9443")
    assert resolve_mtls_port(None) == 9443
    monkeypatch.setenv("RED2PR_MTLS_PORT", "not-a-port")
    with pytest.raises(RuntimeError, match="RED2PR_MTLS_PORT"):
        resolve_mtls_port(None)
    with pytest.raises(RuntimeError, match="range"):
        resolve_mtls_port(70000)
    monkeypatch.setenv("RED2PR_MTLS_HOSTNAMES", "control,workers.example.com,localhost")
    assert resolve_mtls_hostnames() == ("control", "workers.example.com", "localhost")


def test_resolve_worker_count(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RED2PR_WORKERS", raising=False)
    assert resolve_worker_count(None) == 1
    assert resolve_worker_count(4) == 4
    monkeypatch.setenv("RED2PR_WORKERS", "3")
    assert resolve_worker_count(None) == 3
    monkeypatch.setenv("RED2PR_WORKERS", "not-a-count")
    with pytest.raises(RuntimeError, match="RED2PR_WORKERS must be an integer"):
        resolve_worker_count(None)
    with pytest.raises(RuntimeError, match="range"):
        resolve_worker_count(0)
    with pytest.raises(RuntimeError, match="range"):
        resolve_worker_count(65)


@pytest.mark.parametrize(
    "raw",
    [
        "-bad-label",
        "bad-label-",
        "bad..dots",
        "under_score",
        "*.wildcard.example.com",
        "white space",
        "control,,localhost",
        "a" * 64,
        "trailingdot.",
        ".leadingdot",
    ],
)
def test_resolve_mtls_hostnames_rejects_malformed_names(
    monkeypatch: pytest.MonkeyPatch, raw: str
) -> None:
    """RFC 1123 validation fails closed (PAND-6 Low)."""
    monkeypatch.setenv("RED2PR_MTLS_HOSTNAMES", raw)
    with pytest.raises(RuntimeError, match="RFC 1123"):
        resolve_mtls_hostnames()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits only")
def test_server_tls_material_enforces_owner_only_modes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """0700 dir / 0600 cert+key at `load_cert_chain` time (review R1)."""
    tls, _, _, _ = _tls_material()
    seen: dict[str, int] = {}
    original = ssl.SSLContext.load_cert_chain

    def _spy(
        self: ssl.SSLContext,
        certfile: str | Path | None = None,
        keyfile: str | Path | None = None,
        password: str | bytes | None = None,
        **kwargs: Any,
    ) -> None:
        assert certfile is not None and keyfile is not None
        seen["dir"] = stat.S_IMODE(Path(certfile).parent.stat().st_mode)
        seen["cert"] = stat.S_IMODE(Path(certfile).stat().st_mode)
        seen["key"] = stat.S_IMODE(Path(keyfile).stat().st_mode)
        original(self, certfile=certfile, keyfile=keyfile, password=password, **kwargs)

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", _spy)
    tls.build_ssl_context()
    assert seen == {"dir": 0o700, "cert": 0o600, "key": 0o600}


async def test_dual_listener_plaintext_never_exposes_internal() -> None:
    tls, ca_cert, client_cert, client_key = _tls_material()
    async with _dual_servers(tls) as (plain_url, mtls_url):
        async with httpx.AsyncClient(base_url=plain_url, timeout=10.0) as plain:
            health = await plain.get("/api/v1/system/health")
            assert health.status_code == 200
            blocked = await plain.post(
                "/internal/v1/workers/00000000-0000-7000-8000-000000000001/poll", json={}
            )
            assert blocked.status_code == 404

        async with httpx.AsyncClient(
            base_url=mtls_url, verify=_client_ctx(ca_cert, client_cert, client_key), timeout=10.0
        ) as mtls:
            ok = await mtls.post(
                "/internal/v1/workers/00000000-0000-7000-8000-000000000001/poll", json={}
            )
            assert ok.status_code == 200, ok.text
            assert ok.json()["tls_version"] == "TLSv1.3"
            assert ok.json()["has_client_cert"] is True
            api_over_mtls = await mtls.get("/api/v1/system/health")
            assert api_over_mtls.status_code == 404

        async with httpx.AsyncClient(
            base_url=mtls_url, verify=_client_ctx(ca_cert), timeout=10.0
        ) as anon:
            denied = await anon.post(
                "/internal/v1/workers/00000000-0000-7000-8000-000000000001/poll", json={}
            )
            assert denied.status_code == 401


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def test_serve_dual_listeners_shutdown_with_idle_keepalive_client() -> None:
    """Regression: shutdown must not hang on `wait_closed()` with an idle mTLS client."""
    tls, ca_cert, client_cert, client_key = _tls_material()
    app = _stub_app()
    plain_port = _free_loopback_port()
    mtls_port = _free_loopback_port()
    plain_cfg = build_plain_uvicorn_config(
        wrap_plain_http_app(app), host="127.0.0.1", port=plain_port
    )

    async def issue_ssl_context() -> ssl.SSLContext:
        return tls.build_ssl_context(cert_reqs=ssl.CERT_OPTIONAL)

    serve_task = asyncio.create_task(
        serve_dual_listeners(
            plain_cfg,
            mtls_app=wrap_mtls_app(app),
            mtls_host="127.0.0.1",
            mtls_port=mtls_port,
            issue_ssl_context=issue_ssl_context,
        )
    )
    mtls_client = httpx.AsyncClient(
        base_url=f"https://127.0.0.1:{mtls_port}",
        verify=_client_ctx(ca_cert, client_cert, client_key),
        timeout=10.0,
    )
    try:
        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{plain_port}", timeout=10.0
        ) as plain:
            for _ in range(100):
                try:
                    health = await plain.get("/api/v1/system/health")
                except httpx.TransportError:
                    await asyncio.sleep(0.05)
                    continue
                if health.status_code == 200:
                    break
                await asyncio.sleep(0.05)
            else:
                raise AssertionError("plaintext listener never became healthy")
        poll = await mtls_client.post(
            "/internal/v1/workers/00000000-0000-7000-8000-000000000001/poll", json={}
        )
        assert poll.status_code == 200, poll.text
        # The mTLS client stays open (idle keep-alive) across shutdown.
        serve_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(serve_task, timeout=10.0)
    finally:
        await mtls_client.aclose()
        if not serve_task.done():
            serve_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, TimeoutError):
                await asyncio.wait_for(serve_task, timeout=5.0)


async def test_serve_dual_listeners_aborts_before_plaintext_on_issuer_failure() -> None:
    """Fail-fast ordering: an SSL-context issuer failure never opens the plaintext port."""
    app = _stub_app()
    plain_port = _free_loopback_port()
    plain_cfg = build_plain_uvicorn_config(
        wrap_plain_http_app(app), host="127.0.0.1", port=plain_port
    )

    async def failing_issue_ssl_context() -> ssl.SSLContext:
        raise RuntimeError("worker CA unavailable")

    with pytest.raises(RuntimeError, match="worker CA unavailable"):
        await serve_dual_listeners(
            plain_cfg,
            mtls_app=wrap_mtls_app(app),
            mtls_host="127.0.0.1",
            mtls_port=_free_loopback_port(),
            issue_ssl_context=failing_issue_ssl_context,
        )
    with pytest.raises(httpx.ConnectError):
        async with httpx.AsyncClient(timeout=2.0) as client:
            await client.get(f"http://127.0.0.1:{plain_port}/api/v1/system/health")
