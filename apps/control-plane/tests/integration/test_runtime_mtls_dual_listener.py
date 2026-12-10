"""Dual-listener wiring (`PAND-6`): plaintext 8080 = control API; 8443 = internal.

Real loopback sockets + TLS 1.3 verify:
- `GET /api/v1/system/health` succeeds on plaintext.
- `/internal/v1/*` returns 404 on plaintext even with a valid worker cert.
- `/internal/v1/*` succeeds over mTLS only with a CA-issued worker client cert;
  no cert -> 401 (broker-style extension check), non-internal paths on mTLS -> 404.
"""

from __future__ import annotations

import asyncio
import ssl
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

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


def _tls_material(tmp: Path) -> tuple[ServerTlsMaterial, str, str, str]:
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
    del tmp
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


async def test_dual_listener_plaintext_never_exposes_internal(tmp_path: Path) -> None:
    tls, ca_cert, client_cert, client_key = _tls_material(tmp_path)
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
