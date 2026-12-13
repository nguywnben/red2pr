"""TCP concurrent-load and webhook-burst performance probes (PAND-43, PAND-59, PAND-64).

Serves the real FastAPI app on a loopback TCP socket (uvicorn) and drives
it with a real HTTP client over TCP:
- 60 concurrent authenticated reads must all succeed (no 5xx, no drops).
- A 100-request signed webhook burst must be accepted loss-free, and the
  staged audit entries must chain and verify afterwards (ADR-059).

NFR-03 criterion (docs/37): webhook durable ack p95 <= 1s / p99 <= 3s
under steady 10/s plus a 100/s burst for 60s, thresholds unchanged.
PAND-59 measured the single-worker in-process stack at only ~10-25
deliveries/s (``docs/evidence/nfr03-webhook-throughput-p59.json``) and
recorded the criterion FAILED (xfail-strict tripwire). ADR-061 (PAND-64)
remediates per ADR-059's plan — ingest roundtrip diet, sequence-based
``workspace_seq``, pure-ASGI fence middleware — and serves the criterion
phase from the production multi-worker entrypoint (``red2pr-control
--workers N`` subprocesses with loop-leadership fencing) rather than the
single-worker in-process socket, which remains covered by the loss-free
functional test above.

Criterion scope (PAND-66, C9c): the R-13 criterion is
``test_nfr03_criterion_percentiles`` served with background loops
ENABLED (the production serving configuration: the elected leader runs
the audit drainer, outbox dispatcher, poller/reconciler, checkpoints and
pipeline coordinator alongside the burst). The loops-off variant
(``test_nfr03_loops_off_diagnostic_percentiles``, knob
``RED2PR_DISABLE_BACKGROUND_LOOPS=1`` under ``RED2PR_ENV=test``) is an
ingest-isolation diagnostic only and never counts as R-13 PASS. Both
variants log p50/p95/p99 (failures included) as a JSON line and, when
``RED2PR_NFR03_ARTIFACT`` is set, to that JSON artifact path — on pass
and on fail.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import importlib.util
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from sqlalchemy import func, select

HARNESS_PATH = Path(__file__).resolve().parent.parent / "s7c_harness.py"
_spec = importlib.util.spec_from_file_location("s7c_harness", HARNESS_PATH)
assert _spec is not None and _spec.loader is not None
harness = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = harness
_spec.loader.exec_module(harness)

REPO_ROOT = Path(__file__).resolve().parents[4]
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "github" / "webhook_workflow_run_failed.json"

WEBHOOK_P95_BUDGET_MS = 1000.0
WEBHOOK_P99_BUDGET_MS = 3000.0


@pytest.fixture(scope="module")
def pg_stack() -> object:
    # 600 connections: multi-worker criterion serving holds per-worker
    # app+fence pools (ADR-061), far above PostgreSQL's default 100.
    stack = harness.PgStack.start(max_connections=600)
    try:
        yield stack
    finally:
        stack.stop()


@pytest.fixture(scope="module")
async def live_stack(pg_stack: Any) -> Any:
    """Bootstrapped in-process app data (owner/workspace/connection) in the DB."""
    fake = harness.FakeRedis.start()
    try:
        async with harness.live_app(pg_stack, fake.url) as live:
            yield live
    finally:
        fake.stop()


@pytest.fixture(scope="module")
async def live_server(live_stack: Any) -> Any:
    """One real TCP-served single-worker app for the functional test."""
    server, task, base_url = await harness.serve_tcp(live_stack.app)
    try:
        yield SimpleNamespace(live=live_stack, base_url=base_url)
    finally:
        server.should_exit = True
        await asyncio.wait_for(task, timeout=10)


def _criterion_worker_count() -> int:
    raw = os.environ.get("RED2PR_CRITERION_WORKERS", "").strip()
    if raw:
        return max(1, min(int(raw), 8))
    return min(6, max(2, (os.cpu_count() or 2) - 1))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def _wait_criterion_ready(proc: subprocess.Popen[Any], base_url: str, log_path: Path) -> None:
    deadline = time.monotonic() + 180
    async with httpx.AsyncClient(base_url=base_url, timeout=5.0) as client:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
                raise RuntimeError(f"criterion server exited early (rc={proc.returncode}):\n{tail}")
            try:
                resp = await client.get("/api/v1/auth/csrf")
                if resp.status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.5)
    tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
    raise RuntimeError(f"criterion server not ready within 180s:\n{tail}")


@contextlib.asynccontextmanager
async def _criterion_server_cm(pg_stack: Any, live_stack: Any, *, loops_enabled: bool) -> Any:
    """Production multi-worker serving subprocess (ADR-061).

    ``loops_enabled=True`` is the R-13 criterion configuration: the knob
    is absent and the elected leader runs background loops. ``False`` is
    the ingest-isolation diagnostic: the knob is set under
    ``RED2PR_ENV=test`` (the only profile family the PAND-66 guard
    accepts) so HTTP serving is measured without leader work.
    """
    workers = _criterion_worker_count()
    tmp = tempfile.TemporaryDirectory(prefix="red2pr_criterion_")
    key_file = Path(tmp.name) / "master.key"
    # Same fixed KEK the harness seals the webhook secret with (s7c_harness).
    key_file.write_bytes(b"\x43" * 32)
    log_path = Path(tmp.name) / "server.log"
    port = _free_port()
    env = {
        **os.environ,
        "RED2PR_DATABASE_URL": pg_stack.app_url,
        "RED2PR_MASTER_KEY_FILE": str(key_file),
        "RED2PR_DATA_DIR": str(Path(tmp.name) / "data"),
        "RED2PR_REDIS_URL": "",
        "RED2PR_REDIS_URL_FILE": "",
    }
    if loops_enabled:
        # R-13 criterion attribute: production loops stay enabled even if
        # the outer environment happens to carry the diagnostic knob.
        env.pop("RED2PR_DISABLE_BACKGROUND_LOOPS", None)
    else:
        # Ingest-isolation diagnostic only (never R-13 evidence): the
        # PAND-66 guard accepts the knob only in test/benchmark profiles.
        env["RED2PR_DISABLE_BACKGROUND_LOOPS"] = "1"
        env["RED2PR_ENV"] = "test"
    env.pop("RED2PR_WEB_DIST_DIR", None)
    with open(log_path, "ab") as log_file:
        proc = subprocess.Popen(  # noqa: S603 - test-controlled argv, no shell
            [
                sys.executable,
                "-c",
                "from red2pr_control.runtime import main; main()",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--workers",
                str(workers),
                "--mtls-port",
                "0",
            ],
            env=env,
            cwd=str(REPO_ROOT),
            stdout=log_file,
            stderr=log_file,
            start_new_session=True,
        )
        base_url = f"http://127.0.0.1:{port}"
        try:
            await _wait_criterion_ready(proc, base_url, log_path)
            # Warmup (untimed): first slices otherwise pay worker pool/import
            # and PG cache cold-start inside the measured burst slices.
            async with httpx.AsyncClient(base_url=base_url, timeout=60.0) as warm:
                for i in range(20):
                    raw, headers = _signed_payload(live_stack, 900000 + i, "warmup")
                    await warm.post(
                        f"/api/v1/hooks/github/{live_stack.connection_id}",
                        content=raw,
                        headers=headers,
                    )

                async def _warm_one(i: int) -> None:
                    raw, headers = _signed_payload(live_stack, 901000 + i, "warmupburst")
                    with contextlib.suppress(httpx.HTTPError):
                        await warm.post(
                            f"/api/v1/hooks/github/{live_stack.connection_id}",
                            content=raw,
                            headers=headers,
                        )

                await asyncio.gather(*[_warm_one(i) for i in range(100)])
            yield SimpleNamespace(
                live=live_stack,
                base_url=base_url,
                workers=workers,
                proc=proc,
                loops_enabled=loops_enabled,
                variant="criterion-loops-enabled" if loops_enabled else "diagnostic-loops-off",
            )
        finally:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=10)
    tmp.cleanup()


@pytest.fixture
async def criterion_server(pg_stack: Any, live_stack: Any) -> Any:
    """R-13 criterion server: background loops ENABLED (production config)."""
    async with _criterion_server_cm(pg_stack, live_stack, loops_enabled=True) as server:
        yield server


@pytest.fixture
async def diagnostic_server(pg_stack: Any, live_stack: Any) -> Any:
    """Loops-off diagnostic server: ingest isolation only, never R-13 evidence."""
    async with _criterion_server_cm(pg_stack, live_stack, loops_enabled=False) as server:
        yield server


def _signed_payload(live: Any, idx: int, prefix: str) -> tuple[bytes, dict[str, str]]:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    stamp = live.now.strftime("%Y-%m-%dT%H:%M:%SZ")
    fixture["workflow_run"]["id"] = 7000 + idx
    for field_name in ("created_at", "updated_at", "run_started_at"):
        if field_name in fixture["workflow_run"]:
            fixture["workflow_run"][field_name] = stamp
    raw = json.dumps(fixture).encode("utf-8")
    digest = hmac.new(harness.WEBHOOK_SECRET.encode(), raw, hashlib.sha256).hexdigest()
    return raw, {
        "Content-Type": "application/json",
        "X-GitHub-Event": "workflow_run",
        "X-GitHub-Delivery": f"{prefix}-{idx}",
        "X-Hub-Signature-256": f"sha256={digest}",
    }


async def _timed_hook(
    client: httpx.AsyncClient, live: Any, idx: int, prefix: str
) -> tuple[int, float]:
    """POST one signed webhook; return (status, latency_ms). Errors -> (0, latency)."""
    raw, headers = _signed_payload(live, idx, prefix)
    started = time.perf_counter()
    try:
        resp = await client.post(
            f"/api/v1/hooks/github/{live.connection_id}",
            content=raw,
            headers=headers,
        )
        return resp.status_code, (time.perf_counter() - started) * 1000.0
    except httpx.HTTPError:
        return 0, (time.perf_counter() - started) * 1000.0


def _phase_stats(samples: list[tuple[int, float]]) -> dict[str, Any]:
    """Percentile stats for one phase; failed requests included (docs/37)."""
    latencies = [ms for _status, ms in samples]
    codes: dict[str, int] = {}
    for status, _ms in samples:
        codes[str(status)] = codes.get(str(status), 0) + 1
    return {
        "n": len(samples),
        "errors": sum(1 for s, _ in samples if s != 202),
        "codes": codes,
        "p50_ms": harness.percentile(latencies, 50),
        "p95_ms": harness.percentile(latencies, 95),
        "p99_ms": harness.percentile(latencies, 99),
        "max_ms": max(latencies) if latencies else None,
    }


def _summarize(label: str, samples: list[tuple[int, float]]) -> tuple[float, float]:
    stats = _phase_stats(samples)
    p95 = stats["p95_ms"] or float("inf")
    p99 = stats["p99_ms"] or float("inf")
    print(
        f"\n{label}: n={stats['n']} errors={stats['errors']} "
        f"p50={stats['p50_ms'] or 0:.0f}ms p95={p95:.0f}ms p99={p99:.0f}ms"
    )
    return p95, p99


def _emit_percentile_artifact(results: dict[str, Any]) -> None:
    """Log p50/p95/p99 as JSON on pass and fail; optionally write an artifact.

    Always prints one ``NFR03_PERCENTILES {json}`` line (pytest shows it
    on failure and with ``-s``). When ``RED2PR_NFR03_ARTIFACT`` names a
    path, also writes the same JSON there so sampling runs keep raw
    evidence without depending on captured stdout.
    """
    print(f"NFR03_PERCENTILES {json.dumps(results, sort_keys=True)}")
    artifact = os.environ.get("RED2PR_NFR03_ARTIFACT", "").strip()
    if artifact:
        path = Path(artifact)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"NFR03_PERCENTILES artifact written to {path}")


async def test_tcp_concurrent_reads_and_webhook_burst_loss_free(live_server: Any) -> None:
    """@covers R-10, T-NFR-03 (functional): concurrent reads clean; loss-free burst.

    This proves durable, loss-free acceptance under concurrent load. It does
    NOT claim the docs/37 percentile criterion — see the multi-worker
    criterion test below and docs/evidence/nfr03-webhook-throughput-p64.json.
    """
    live = live_server.live
    base_url = live_server.base_url
    limits = httpx.Limits(max_connections=100, max_keepalive_connections=100)
    async with httpx.AsyncClient(base_url=base_url, timeout=60.0) as client:
        csrf_resp = await client.get("/api/v1/auth/csrf")
        csrf_resp.raise_for_status()
        tcp_csrf = str(csrf_resp.json()["csrf_token"])
        login = await client.post(
            "/api/v1/auth/login",
            headers=harness.csrf_headers(tcp_csrf),
            json={"identifier": "owner@s7c.local", "password": harness.OWNER_PASSWORD},
        )
        assert login.status_code == 200, login.text[:300]

        async def _read(idx: int) -> int:
            resp = await client.get("/api/v1/workspaces")
            return resp.status_code

        results = await asyncio.gather(*[_read(i) for i in range(60)])
        assert results == [200] * 60, results

    async with httpx.AsyncClient(base_url=base_url, timeout=120.0, limits=limits) as hooks:
        started = time.perf_counter()
        burst = await asyncio.gather(*[_timed_hook(hooks, live, i, "burst") for i in range(100)])
        elapsed = time.perf_counter() - started
    assert [s for s, _ in burst] == [202] * 100, burst[:10]
    _p95, _p99 = _summarize("webhook burst (100 concurrent)", burst)
    print(f"webhook burst: 100 deliveries in {elapsed:.2f}s ({100 / elapsed:.1f}/s)")

    # ADR-059: staged entries chain in batch and verify after the burst.
    from red2pr_control.analytics_audit.audit_chain import drain_audit_pending_all
    from red2pr_control.db.base import AuditLogModel, AuditPendingModel
    from red2pr_control.db.rls import instance_rls_session

    async with instance_rls_session(live.app_factory, mode="audit_verifier") as db:
        before = await db.scalar(select(func.count()).select_from(AuditLogModel))
        chained = await drain_audit_pending_all(db)
        pending_after = await db.scalar(select(func.count()).select_from(AuditPendingModel))
        after = await db.scalar(select(func.count()).select_from(AuditLogModel))
    assert chained == 200, chained  # trigger.recorded + webhook.ingested per delivery
    assert pending_after == 0
    assert before is not None and after is not None and after - before == 200


async def _run_paced_workload(
    server: Any,
    *,
    steady_slices: int,
    burst_slices: int,
    steady_offset: int,
    burst_offset: int,
    delivery_prefix: str,
) -> dict[str, Any]:
    """Run the paced steady+burst workload; return stats for both phases.

    Paced phases with fail-fast abort: when a 1s slice takes over twice
    its budget to complete, offered load exceeds measured capacity and
    the phase stops early (samples from every attempted request are
    kept; failures count at their elapsed latency and never excluded).
    Both phases always run and are summarised before any assertion, so
    percentiles are recorded even when the steady phase misses budget.
    """
    live = server.live
    limits = httpx.Limits(max_connections=250, max_keepalive_connections=250)
    results: dict[str, Any] = {
        "steady": None,
        "burst": None,
    }
    async with httpx.AsyncClient(base_url=server.base_url, timeout=30.0, limits=limits) as hooks:
        # Steady phase: 10/s in 1s slices.
        steady: list[tuple[int, float]] = []
        idx = steady_offset
        steady_start = time.perf_counter()
        for slice_no in range(steady_slices):
            slice_start = time.perf_counter()
            batch = await asyncio.gather(
                *[_timed_hook(hooks, live, idx + i, f"{delivery_prefix}steady") for i in range(10)]
            )
            idx += 10
            steady.extend(batch)
            wall = time.perf_counter() - slice_start
            if wall > 2.0 and slice_no >= 4:
                print(f"steady abort after slice {slice_no}: slice wall {wall:.2f}s")
                break
            delay = 1.0 - (time.perf_counter() - steady_start - slice_no)
            if delay > 0:
                await asyncio.sleep(delay)
        steady_elapsed = time.perf_counter() - steady_start
        steady_stats = _phase_stats(steady)
        steady_stats["elapsed_s"] = round(steady_elapsed, 2)
        steady_stats["slices_attempted"] = len(steady) // 10
        results["steady"] = steady_stats
        print(
            f"\nsteady 10/s phase: n={steady_stats['n']} errors={steady_stats['errors']} "
            f"p50={steady_stats['p50_ms'] or 0:.0f}ms "
            f"p95={steady_stats['p95_ms'] or 0:.0f}ms p99={steady_stats['p99_ms'] or 0:.0f}ms"
        )

        # Burst phase: 100/s in 1s slices.
        burst: list[tuple[int, float]] = []
        burst_idx = burst_offset
        burst_start = time.perf_counter()
        for slice_no in range(burst_slices):
            slice_start = time.perf_counter()
            batch = await asyncio.gather(
                *[
                    _timed_hook(hooks, live, burst_idx + i, f"{delivery_prefix}burst")
                    for i in range(100)
                ]
            )
            burst_idx += 100
            burst.extend(batch)
            wall = time.perf_counter() - slice_start
            if wall > 2.0:
                print(f"burst abort after slice {slice_no}: slice wall {wall:.2f}s")
                break
            delay = 1.0 - wall
            if delay > 0:
                await asyncio.sleep(delay)
        burst_elapsed = time.perf_counter() - burst_start
        burst_stats = _phase_stats(burst)
        burst_stats["elapsed_s"] = round(burst_elapsed, 2)
        burst_stats["slices_attempted"] = len(burst) // 100
        results["burst"] = burst_stats
        print(
            f"\nburst 100/s phase: n={burst_stats['n']} errors={burst_stats['errors']} "
            f"p50={burst_stats['p50_ms'] or 0:.0f}ms "
            f"p95={burst_stats['p95_ms'] or 0:.0f}ms p99={burst_stats['p99_ms'] or 0:.0f}ms"
        )
    return results


def _percentile_record(server: Any) -> dict[str, Any]:
    return {
        "variant": server.variant,
        "loops_enabled": server.loops_enabled,
        "workers": server.workers,
        "criterion": "loops-enabled" if server.loops_enabled else "diagnostic-loops-off",
    }


async def test_nfr03_criterion_percentiles(criterion_server: Any) -> None:
    """@covers T-NFR-03: docs/37 steady 10/s + burst 100/s percentile criterion.

    This is the R-13 criterion (PAND-66): served by the production
    multi-worker entrypoint subprocess (ADR-061) with background loops
    ENABLED, thresholds unchanged (p95 <= 1s / p99 <= 3s, failures
    included). Percentiles are emitted as JSON before assertions so
    margin is recorded on pass and on fail.
    """
    record = _percentile_record(criterion_server)
    phases: dict[str, Any] = {}
    try:
        phases = await _run_paced_workload(
            criterion_server,
            steady_slices=30,
            burst_slices=60,
            steady_offset=3000,
            burst_offset=5000,
            delivery_prefix="criterion",
        )
        record.update(phases)
    finally:
        _emit_percentile_artifact(record)

    steady = phases["steady"]
    burst = phases["burst"]
    assert steady["elapsed_s"] >= 25.0 or steady["n"] < 300, (
        f"steady phase aborted early at {steady['elapsed_s']:.1f}s (capacity below 10/s pacing)"
    )
    assert steady["errors"] == 0, "steady phase had non-202 outcomes"
    assert steady["p95_ms"] is not None and steady["p95_ms"] <= WEBHOOK_P95_BUDGET_MS, (
        f"steady p95 {steady['p95_ms']}ms > 1s"
    )
    assert steady["p99_ms"] is not None and steady["p99_ms"] <= WEBHOOK_P99_BUDGET_MS, (
        f"steady p99 {steady['p99_ms']}ms > 3s"
    )
    assert burst["n"] == 6000, f"burst phase aborted at {burst['n']}/6000 deliveries"
    assert burst["errors"] == 0, "burst phase had non-202 outcomes"
    assert burst["p95_ms"] is not None and burst["p95_ms"] <= WEBHOOK_P95_BUDGET_MS, (
        f"burst p95 {burst['p95_ms']}ms > 1s"
    )
    assert burst["p99_ms"] is not None and burst["p99_ms"] <= WEBHOOK_P99_BUDGET_MS, (
        f"burst p99 {burst['p99_ms']}ms > 3s"
    )


async def test_nfr03_loops_off_diagnostic_percentiles(diagnostic_server: Any) -> None:
    """Ingest-isolation diagnostic (loops OFF) — NOT the R-13 criterion.

    Retained from the pre-PAND-66 loops-off criterion to isolate the
    durable-ack path from leader work. It proves loss-free acceptance
    and logs p50/p95/p99 for comparison, but no percentile budget is
    asserted here and this result never counts toward R-13 PASS: the
    criterion is the loops-enabled test above. Shorter paced window
    (10 steady + 10 burst slices) by design; it is not a 60s criterion
    replication.
    """
    record = _percentile_record(diagnostic_server)
    phases: dict[str, Any] = {}
    try:
        phases = await _run_paced_workload(
            diagnostic_server,
            steady_slices=10,
            burst_slices=10,
            steady_offset=30000,
            burst_offset=32000,
            delivery_prefix="diagnostic",
        )
        record.update(phases)
    finally:
        _emit_percentile_artifact(record)

    assert phases["steady"]["errors"] == 0, "diagnostic steady phase had non-202 outcomes"
    assert phases["burst"]["errors"] == 0, "diagnostic burst phase had non-202 outcomes"
    assert phases["burst"]["n"] == 1000, (
        f"diagnostic burst aborted at {phases['burst']['n']}/1000 deliveries"
    )
