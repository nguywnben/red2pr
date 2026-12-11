"""SIGKILL durability chaos drill (PAND-43, R-07).

A child process commits sequential rows to a real PostgreSQL 16
(pgserver) and prints an ACK only after each COMMIT returns. The parent
SIGKILLs the child mid-stream: every ACKed row must be durable, the
stored sequence must be a contiguous prefix with no gaps and no torn
writes (payload checksum re-verified), and at most a couple of rows may
have committed without their ACK reaching the parent (the in-flight
window between COMMIT and the flushed print).
"""

from __future__ import annotations

import hashlib
import importlib.util
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import psycopg
import pytest

HARNESS_PATH = Path(__file__).resolve().parent.parent / "s7c_harness.py"
_spec = importlib.util.spec_from_file_location("s7c_harness", HARNESS_PATH)
assert _spec is not None and _spec.loader is not None
harness = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = harness
_spec.loader.exec_module(harness)

_CHILD = """
import hashlib, sys, time
import psycopg
dsn = sys.argv[1]
seq = 0
with psycopg.connect(dsn) as conn:
    while True:
        seq += 1
        payload = f"chaos-{seq}".encode()
        digest = hashlib.sha256(payload).hexdigest()
        with conn.transaction():
            conn.execute(
                "INSERT INTO chaos_acks (seq, payload, digest) VALUES (%s, %s, %s)",
                (seq, payload.decode(), digest),
            )
        print(f"ACK {seq}", flush=True)
        time.sleep(0.005)
"""


@pytest.fixture(scope="module")
def pg_stack() -> object:
    stack = harness.PgStack.start()
    try:
        yield stack
    finally:
        stack.stop()


def test_sigkill_mid_stream_preserves_acked_prefix(pg_stack: Any) -> None:
    """@covers T-NFR-01, R-07: SIGKILL loses 0 ACKed commits, leaves no torn rows."""
    with psycopg.connect(pg_stack.admin_dsn) as conn:
        conn.execute(
            "CREATE TABLE chaos_acks "
            "(seq bigint PRIMARY KEY, payload text NOT NULL, digest text NOT NULL)"
        )
        conn.commit()

    proc = subprocess.Popen(  # noqa: S603 - test-controlled argv, no shell
        [sys.executable, "-c", _CHILD, pg_stack.admin_dsn],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    acked: list[int] = []

    def _drain() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            parts = line.split()
            if len(parts) == 2 and parts[0] == "ACK":
                acked.append(int(parts[1]))

    reader = threading.Thread(target=_drain, daemon=True)
    reader.start()
    deadline = time.monotonic() + 30.0
    while len(acked) < 25 and time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            pytest.fail(f"child exited early rc={proc.returncode}: {err}")
        time.sleep(0.02)
    assert len(acked) >= 25, f"child too slow to ack: {len(acked)}"

    proc.send_signal(signal.SIGKILL)
    proc.wait(timeout=10)
    reader.join(timeout=5)
    acked_prefix = max(acked) if acked else 0
    assert acked == list(range(1, acked_prefix + 1)), "ACK stream itself must be contiguous"

    with psycopg.connect(pg_stack.admin_dsn) as conn:
        rows = conn.execute("SELECT seq, payload, digest FROM chaos_acks ORDER BY seq").fetchall()
    seqs = [int(r[0]) for r in rows]
    assert seqs == list(range(1, len(seqs) + 1)), (
        "stored rows must be a contiguous prefix (no gaps)"
    )
    for seq, payload, digest in rows:
        expected_payload = f"chaos-{seq}"
        assert payload == expected_payload
        assert digest == hashlib.sha256(expected_payload.encode()).hexdigest(), (
            f"torn row at seq={seq}"
        )
    assert len(seqs) >= acked_prefix, "every ACKed commit must be durable after SIGKILL"
    assert len(seqs) - acked_prefix <= 3, (
        f"in-flight window too large: stored={len(seqs)} acked={acked_prefix}"
    )
