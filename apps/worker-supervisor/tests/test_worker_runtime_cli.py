"""Unit tests for the standalone `red2pr-worker` CLI composition root."""

from __future__ import annotations

import asyncio
import json
import os
import ssl
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from py_contracts.crypto import (
    generate_worker_ca_keypair,
    issue_worker_client_certificate,
    issue_worker_server_certificate,
    verify_worker_client_certificate,
)
from py_contracts.worker import (
    Worker,
    WorkerEnrollHandshakeResponse,
    WorkerIsolationAttestation,
)
from red2pr_worker.enroll import MtlsWorkerCredentials, WorkerEnroller
from red2pr_worker.runtime import build_pinned_enroll_ssl_context, main
from red2pr_worker.signer import ExternalResultSigner


def test_worker_cli_check_wiring_materializes_signer_and_seccomp(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state_dir = tmp_path / "state"
    scratch_dir = tmp_path / "scratch"
    rc = main(
        [
            "--check-wiring",
            "--state-dir",
            str(state_dir),
            "--scratch-dir",
            str(scratch_dir),
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "wiring verified" in out
    assert (state_dir / "worker_result_ed25519.key").is_file()
    assert (state_dir / "worker_result_ed25519.pub.json").is_file()
    assert (state_dir / "red2pr-seccomp.v1.json").is_file()

    # Idempotent second invocation over read-only seccomp file:
    rc_repeat = main(
        [
            "--check-wiring",
            "--state-dir",
            str(state_dir),
            "--scratch-dir",
            str(scratch_dir),
        ]
    )
    assert rc_repeat == 0


def test_worker_cli_rejects_signer_inside_guest_scratch(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    scratch_dir = tmp_path / "scratch"
    nested_state = scratch_dir / "nested-state"
    rc = main(
        [
            "--check-wiring",
            "--state-dir",
            str(nested_state),
            "--scratch-dir",
            str(scratch_dir),
        ]
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "ADR-035 violation" in err


def test_worker_cli_fails_closed_without_mtls_credentials(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("RED2PR_WORKER_CERT", raising=False)
    monkeypatch.delenv("RED2PR_WORKER_KEY", raising=False)
    monkeypatch.delenv("RED2PR_WORKER_CA", raising=False)
    monkeypatch.delenv("RED2PR_WORKER_ENROLL_TOKEN", raising=False)
    monkeypatch.delenv("RED2PR_WORKER_ENROLL_TOKEN_FILE", raising=False)
    rc = main(
        [
            "--once",
            "--control-url",
            "https://127.0.0.1:8443",
            "--state-dir",
            str(tmp_path / "state"),
            "--scratch-dir",
            str(tmp_path / "scratch"),
        ]
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "RED2PR_WORKER_CA is required" in err


def _write_token_file(tmp_path: Path) -> Path:
    token_file = tmp_path / "enroll.token"
    token_file.write_text("enroll-token-" + "x" * 32 + "\n", encoding="utf-8")
    token_file.chmod(0o600)
    return token_file


def _write_ca_file(tmp_path: Path) -> tuple[Path, str, str]:
    ca_cert, ca_key = generate_worker_ca_keypair()
    ca_file = tmp_path / "ca.crt"
    ca_file.write_text(ca_cert, encoding="utf-8", newline="\n")
    return ca_file, ca_cert, ca_key


def _worker_main_args(tmp_path: Path, *extra: str) -> list[str]:
    return [
        "--once",
        "--control-url",
        "https://127.0.0.1:8443",
        "--state-dir",
        str(tmp_path / "state"),
        "--scratch-dir",
        str(tmp_path / "scratch"),
        *extra,
    ]


def test_worker_cli_enroll_token_without_ca_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A token alone never enrolls: the system-root CA fallback is gone."""
    monkeypatch.delenv("RED2PR_WORKER_CERT", raising=False)
    monkeypatch.delenv("RED2PR_WORKER_KEY", raising=False)
    monkeypatch.delenv("RED2PR_WORKER_CA", raising=False)
    monkeypatch.delenv("RED2PR_WORKER_ENROLL_TOKEN_FILE", raising=False)
    rc = main(_worker_main_args(tmp_path, "--enroll-token-file", str(_write_token_file(tmp_path))))
    assert rc == 2
    assert "RED2PR_WORKER_CA is required" in capsys.readouterr().err


def test_worker_cli_nonexistent_ca_file_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("RED2PR_WORKER_CERT", raising=False)
    monkeypatch.delenv("RED2PR_WORKER_KEY", raising=False)
    monkeypatch.setenv("RED2PR_WORKER_CA", str(tmp_path / "missing-ca.crt"))
    monkeypatch.delenv("RED2PR_WORKER_ENROLL_TOKEN_FILE", raising=False)
    rc = main(_worker_main_args(tmp_path, "--enroll-token-file", str(_write_token_file(tmp_path))))
    assert rc == 2
    assert "must point to an existing Worker CA PEM file" in capsys.readouterr().err


def test_worker_cli_valid_ca_without_token_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ca_file, _, _ = _write_ca_file(tmp_path)
    monkeypatch.delenv("RED2PR_WORKER_CERT", raising=False)
    monkeypatch.delenv("RED2PR_WORKER_KEY", raising=False)
    monkeypatch.setenv("RED2PR_WORKER_CA", str(ca_file))
    monkeypatch.delenv("RED2PR_WORKER_ENROLL_TOKEN_FILE", raising=False)
    rc = main(_worker_main_args(tmp_path))
    assert rc == 2
    assert "enrollment token is required" in capsys.readouterr().err


def test_worker_cli_missing_token_file_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ca_file, _, _ = _write_ca_file(tmp_path)
    monkeypatch.delenv("RED2PR_WORKER_CERT", raising=False)
    monkeypatch.delenv("RED2PR_WORKER_KEY", raising=False)
    monkeypatch.setenv("RED2PR_WORKER_CA", str(ca_file))
    monkeypatch.delenv("RED2PR_WORKER_ENROLL_TOKEN_FILE", raising=False)
    rc = main(_worker_main_args(tmp_path, "--enroll-token-file", str(tmp_path / "missing.token")))
    assert rc == 2
    assert "must point to an existing token file" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_worker_cli_group_readable_token_file_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A 0644 token file is rejected even with a valid pinned CA (review R2)."""
    ca_file, _, _ = _write_ca_file(tmp_path)
    token_file = tmp_path / "enroll.token"
    token_file.write_text("enroll-token-" + "x" * 32 + "\n", encoding="utf-8")
    token_file.chmod(0o644)
    monkeypatch.delenv("RED2PR_WORKER_CERT", raising=False)
    monkeypatch.delenv("RED2PR_WORKER_KEY", raising=False)
    monkeypatch.setenv("RED2PR_WORKER_CA", str(ca_file))
    monkeypatch.delenv("RED2PR_WORKER_ENROLL_TOKEN_FILE", raising=False)
    rc = main(_worker_main_args(tmp_path, "--enroll-token-file", str(token_file)))
    assert rc == 2
    assert "owner-only (0600)" in capsys.readouterr().err


def test_worker_enrolls_over_loopback_tls13_with_pinned_ca(tmp_path: Path) -> None:
    """End-to-end enrollment over loopback TLS 1.3 with a pinned Worker CA.

    A stub enrollment endpoint signs the worker CSR with the same
    `py_contracts` primitives the control plane uses; transport trust comes
    exclusively from `build_pinned_enroll_ssl_context(ca_file)`. A context
    pinned to a different (rogue) CA must fail the handshake.
    """
    ca_file, ca_cert, ca_key = _write_ca_file(tmp_path)
    srv_cert, srv_key = issue_worker_server_certificate(
        ca_cert_pem=ca_cert,
        ca_private_key_pem=ca_key,
        hostnames=("localhost",),
        ip_addresses=("127.0.0.1", "::1"),
    )
    worker_id = "00000000-0000-7000-8000-0000000000aa"
    token = "enroll-token-" + "x" * 32

    class _EnrollHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if (
                self.path != "/internal/v1/workers/enroll"
                or payload.get("enrollment_token") != token
            ):
                self.send_response(401)
                self.end_headers()
                return
            leaf_pem, _, _, expires_at = issue_worker_client_certificate(
                ca_cert_pem=ca_cert,
                ca_private_key_pem=ca_key,
                csr_pem=str(payload["csr_pem"]),
                worker_id=worker_id,
                trust_domain="worker.red2pr.internal",
            )
            now = datetime.now(tz=UTC)
            worker = Worker(
                id=worker_id,
                version=1,
                created_at=now,
                updated_at=now,
                trust_domain="worker.red2pr.internal",
                profile_ids=["python"],
                heartbeat_at=now,
                status="offline",
                host_id="worker-loopback-01",
                isolation_mode="oci_trusted_local",
                runtime_name="test-runtime",
            )
            response = WorkerEnrollHandshakeResponse(
                worker=worker,
                client_cert_pem=leaf_pem,
                ca_cert_pem=ca_cert,
                cert_expires_at=expires_at,
            )
            body = response.model_dump_json().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), _EnrollHandler)
    srv_cert_file = tmp_path / "server.crt"
    srv_key_file = tmp_path / "server.key"
    srv_cert_file.write_text(srv_cert, encoding="utf-8", newline="\n")
    srv_key_file.write_text(srv_key, encoding="utf-8", newline="\n")
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    server_ctx.load_cert_chain(certfile=str(srv_cert_file), keyfile=str(srv_key_file))
    server.socket = server_ctx.wrap_socket(server.socket, server_side=True)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    signer = ExternalResultSigner.generate(
        key_id="loopback-test-signer",
        trust_domain="worker.red2pr.internal",
    )
    attestation = WorkerIsolationAttestation(
        host_id="worker-loopback-01",
        runtime_name="test-runtime",
        isolation_mode="oci_trusted_local",
        rootless_verified=True,
        seccomp_verified=True,
        no_new_privileges_verified=True,
        network_none_supported=True,
        cpu_limit=4,
        memory_limit_bytes=8_589_934_592,
        disk_limit_bytes=42_949_672_960,
        pids_limit=512,
    )

    async def _enroll(ca_path: Path) -> MtlsWorkerCredentials:
        async with httpx.AsyncClient(
            base_url=f"https://127.0.0.1:{port}",
            verify=build_pinned_enroll_ssl_context(ca_path),
            timeout=10.0,
        ) as client:
            return await WorkerEnroller().enroll(
                client=client,
                enrollment_token=token,
                supported_profiles=["python"],
                signer=signer,
                attestation=attestation,
                trust_domain="worker.red2pr.internal",
            )

    try:
        creds = asyncio.run(_enroll(ca_file))
        assert creds.worker_id == worker_id
        verified = verify_worker_client_certificate(
            cert_der_or_pem=creds.client_cert_pem,
            ca_cert_pem=ca_cert,
        )
        assert verified.worker_id == worker_id

        rogue_ca = tmp_path / "rogue-ca.crt"
        rogue_cert, _ = generate_worker_ca_keypair()
        rogue_ca.write_text(rogue_cert, encoding="utf-8", newline="\n")
        with pytest.raises(httpx.ConnectError):
            asyncio.run(_enroll(rogue_ca))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
