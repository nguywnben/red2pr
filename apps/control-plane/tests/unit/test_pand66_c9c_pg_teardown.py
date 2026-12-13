"""PAND-66 (C9c): PgStack teardown must not create or mask failures.

QA observed a secondary PG-cleanup teardown error during S9-bis
sampling on ``518c698``. ``PgStack.stop()`` now retries with an
immediate ``pg_ctl`` stop and always removes the temp dir, without
propagating the cleanup error as a fixture teardown ERROR.
"""

from __future__ import annotations

import importlib.util
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

HARNESS_PATH = Path(__file__).resolve().parent.parent / "s7c_harness.py"
_spec = importlib.util.spec_from_file_location("s7c_harness", HARNESS_PATH)
assert _spec is not None and _spec.loader is not None
harness = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = harness
_spec.loader.exec_module(harness)


def test_pgstack_stop_swallows_cleanup_error_and_removes_tmp() -> None:
    tmp = tempfile.TemporaryDirectory(prefix="red2pr_p66_teardown_")

    def _raising_cleanup() -> None:
        raise RuntimeError("pgserver cleanup exploded (simulated)")

    fake_server = SimpleNamespace(
        cleanup=_raising_cleanup,
        pgdata=Path("/nonexistent-pgdata-p66"),
    )
    stack = harness.PgStack(
        raw_uri="postgresql://unused",
        admin_url="postgresql://unused",
        admin_dsn="postgresql://unused",
        app_url="postgresql://unused",
        pg_bin_dir=Path("/nonexistent-pgbin-p66"),
        _tmp=tmp,
        _server=fake_server,
    )
    stack.stop()  # must not raise
    assert not Path(tmp.name).exists()
