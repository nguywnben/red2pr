"""Timed backup/restore disaster-recovery drill (PAND-43, R-10, NFR-08).

On a real PostgreSQL 16 (pgserver): seed rows, take a timed ``pg_dump``,
mutate the source (delete + insert), restore into a scratch database
under timing, and verify the restored copy matches the backup-time
state row-for-row. Durations are asserted against generous bounds for a
small drill dataset; the 100 GiB reference-scale drill remains an
external gate (see benchmark notes).
"""

from __future__ import annotations

import hashlib
import importlib.util
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import psycopg
import pytest

HARNESS_PATH = Path(__file__).resolve().parent.parent / "s7c_harness.py"
_spec = importlib.util.spec_from_file_location("s7c_harness", HARNESS_PATH)
assert _spec is not None and _spec.loader is not None
harness = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = harness
_spec.loader.exec_module(harness)

DUMP_BOUND_SECONDS = 60.0
RESTORE_BOUND_SECONDS = 60.0
DRILL_BOUND_SECONDS = 120.0
SCRATCH_DB = "s7c_dr_scratch"


@pytest.fixture(scope="module")
def pg_stack() -> object:
    stack = harness.PgStack.start()
    try:
        yield stack
    finally:
        stack.stop()


def _digest(rows: list[tuple[int, str]]) -> str:
    h = hashlib.sha256()
    for seq, payload in rows:
        h.update(f"{seq}:{payload}\n".encode())
    return h.hexdigest()


def test_timed_dump_mutate_restore_drill(pg_stack: Any, tmp_path: Path) -> None:
    """@covers R-10, NFR-08: timed dump/restore returns backup-time state."""
    bin_dir = pg_stack.pg_bin_dir
    assert (bin_dir / "pg_dump").is_file() and (bin_dir / "pg_restore").is_file()

    with psycopg.connect(pg_stack.admin_dsn) as conn:
        conn.execute("CREATE TABLE dr_probe (seq bigint PRIMARY KEY, payload text NOT NULL)")
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO dr_probe (seq, payload) VALUES (%s, %s)",
                [(i, f"dr-row-{i}") for i in range(1, 501)],
            )
        conn.commit()
    with psycopg.connect(pg_stack.admin_dsn, autocommit=True) as conn:
        conn.execute(f"DROP DATABASE IF EXISTS {SCRATCH_DB}")

    dump_path = tmp_path / "dr-probe.dump"
    drill_started = time.perf_counter()
    dump_started = time.perf_counter()
    subprocess.run(  # noqa: S603 - pgserver binary + test-controlled DSN, no shell
        [str(bin_dir / "pg_dump"), "--format=custom", f"--file={dump_path}", pg_stack.admin_dsn],
        check=True,
        capture_output=True,
        timeout=120,
    )
    dump_seconds = time.perf_counter() - dump_started
    assert dump_seconds <= DUMP_BOUND_SECONDS
    assert dump_path.is_file() and dump_path.stat().st_size > 0

    with psycopg.connect(pg_stack.admin_dsn) as conn:
        before = conn.execute("SELECT seq, payload FROM dr_probe ORDER BY seq").fetchall()
        conn.execute("DELETE FROM dr_probe WHERE seq <= 250")
        conn.execute("INSERT INTO dr_probe (seq, payload) VALUES (9999, 'post-disaster')")
        conn.commit()

    with psycopg.connect(pg_stack.admin_dsn, autocommit=True) as conn:
        conn.execute(f"CREATE DATABASE {SCRATCH_DB}")
    try:
        _parsed = urlparse(pg_stack.admin_dsn)
        scratch_url = urlunparse(_parsed._replace(path=f"/{SCRATCH_DB}"))
        restore_started = time.perf_counter()
        subprocess.run(  # noqa: S603 - pgserver binary + test-controlled DSN, no shell  # noqa: S603 - pgserver binary + test-controlled DSN, no shell
            [str(bin_dir / "pg_restore"), "--no-owner", "--dbname", scratch_url, str(dump_path)],
            check=True,
            capture_output=True,
            timeout=120,
        )
        restore_seconds = time.perf_counter() - restore_started
        assert restore_seconds <= RESTORE_BOUND_SECONDS
        with psycopg.connect(scratch_url) as conn:
            restored = conn.execute("SELECT seq, payload FROM dr_probe ORDER BY seq").fetchall()
    finally:
        with psycopg.connect(pg_stack.admin_dsn, autocommit=True) as conn:
            conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=%s",
                (SCRATCH_DB,),
            )
            conn.execute(f"DROP DATABASE IF EXISTS {SCRATCH_DB}")

    drill_seconds = time.perf_counter() - drill_started
    assert drill_seconds <= DRILL_BOUND_SECONDS
    assert _digest([(int(s), str(p)) for s, p in restored]) == _digest(
        [(int(s), str(p)) for s, p in before]
    ), "restored state must equal backup-time state (post-disaster writes excluded)"
    assert len(restored) == 500
