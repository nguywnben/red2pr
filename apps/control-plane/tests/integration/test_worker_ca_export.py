"""`red2pr-control --export-worker-ca` provisioning helper (PAND-6 Medium #1).

Real PostgreSQL 16 (`pgserver`): the CLI loads/creates the envelope-
encrypted internal Worker CA and writes only the public CA certificate PEM.
A second export must return the same CA (persisted, not regenerated), and
the exported PEM must parse as an X.509 certificate usable as the worker's
pinned `RED2PR_WORKER_CA`.
"""

from __future__ import annotations

import os
import stat
import tempfile
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlparse, urlunparse

import pgserver
import pytest
from cryptography import x509

from red2pr_control.db.engine import run_alembic_upgrade
from red2pr_control.runtime import main


@pytest.fixture(scope="module")
def admin_url() -> Iterator[str]:
    with (
        tempfile.TemporaryDirectory(prefix="red2pr_ca_export_pg16_") as tmp_dir,
        pgserver.get_server(tmp_dir, cleanup_mode="delete") as server,
    ):
        parsed = urlparse(server.get_uri())
        yield urlunparse(
            (
                "postgresql+psycopg",
                parsed.netloc,
                parsed.path,
                parsed.params,
                parsed.query,
                parsed.fragment,
            )
        )


def test_export_worker_ca_writes_persisted_public_ca_pem(
    admin_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_alembic_upgrade(admin_url, "head")
    monkeypatch.setenv("RED2PR_DATABASE_URL", admin_url)
    monkeypatch.setenv("RED2PR_BOOTSTRAP_ISSUER_SECRET", "ca-export-test-secret")
    monkeypatch.delenv("RED2PR_DATABASE_URL_FILE", raising=False)
    monkeypatch.delenv("RED2PR_MASTER_KEY_FILE", raising=False)

    destination = tmp_path / "worker-certs" / "ca.crt"
    assert main(["--export-worker-ca", str(destination)]) == 0
    pem = destination.read_text(encoding="utf-8")
    assert "-----BEGIN CERTIFICATE-----" in pem
    cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    assert cert.subject.rfc4514_string()

    # Second export returns the persisted CA, not a freshly generated one.
    second = tmp_path / "ca-second.crt"
    assert main(["--export-worker-ca", str(second)]) == 0
    assert second.read_text(encoding="utf-8") == pem
    if os.name == "posix":
        assert stat.S_IMODE(destination.stat().st_mode) == 0o600
