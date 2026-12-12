"""TCP concurrent-load and webhook-burst performance probes (PAND-43, PAND-59).

Serves the real FastAPI app on a loopback TCP socket (uvicorn) and drives
it with a real HTTP client over TCP:
- 60 concurrent authenticated reads must all succeed (no 5xx, no drops).
- A 100-request signed webhook burst must be accepted loss-free, and the
  staged audit entries must chain and verify afterwards (ADR-059).

NFR-03 criterion honesty (docs/37): webhook durable ack p95 <= 1s /
p99 <= 3s under steady 10/s plus a 100/s burst for 60s. The hash-chain
advisory lock is no longer taken on the 202 path (audit entries stage in
``audit_pending`` and chain in batches), and the maintenance-fence lock
pool no longer serializes mutating requests — but measured ingest on this
single-worker stack remains CPU-bound at roughly 10-25 deliveries/s
(separate-process measurement in
``docs/evidence/nfr03-webhook-throughput-p59.json``), so the percentile
criterion is recorded as FAILED, not PASS. ``test_nfr03_criterion_percentiles``
asserts the exact docs/37 percentiles and is marked ``xfail(strict=True)``:
it fails loudly today and will XPASS-fail the suite the day throughput
actually meets the criterion, forcing marker removal and evidence updates.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib.util
import json
import sys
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
    stack = harness.PgStack.start()
    try:
        yield stack
    finally:
        stack.stop()


@pytest.fixture(scope="module")
async def live_server(pg_stack: Any) -> Any:
    """One real TCP-served app shared by the functional and criterion tests."""
    fake = harness.FakeRedis.start()
    server = None
    task = None
    try:
        async with harness.live_app(pg_stack, fake.url) as live:
            server, task, base_url = await harness.serve_tcp(live.app)
            yield SimpleNamespace(live=live, base_url=base_url)
    finally:
        if server is not None:
            server.should_exit = True
            if task is not None:
                await asyncio.wait_for(task, timeout=10)
        fake.stop()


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


def _summarize(label: str, samples: list[tuple[int, float]]) -> tuple[float, float]:
    latencies = [ms for _status, ms in samples]
    p95 = harness.percentile(latencies, 95) or float("inf")
    p99 = harness.percentile(latencies, 99) or float("inf")
    print(
        f"\n{label}: n={len(samples)} errors={sum(1 for s, _ in samples if s != 202)} "
        f"p50={harness.percentile(latencies, 50):.0f}ms p95={p95:.0f}ms p99={p99:.0f}ms"
    )
    return p95, p99


async def test_tcp_concurrent_reads_and_webhook_burst_loss_free(live_server: Any) -> None:
    """@covers R-10, T-NFR-03 (functional): concurrent reads clean; loss-free burst.

    This proves durable, loss-free acceptance under concurrent load. It does
    NOT claim the docs/37 percentile criterion — see the xfail criterion
    test and docs/evidence/nfr03-webhook-throughput-p59.json.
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


@pytest.mark.xfail(
    strict=True,
    reason=(
        "NFR-03 FAILED (ADR-059 exception): single-worker ingest is CPU-bound "
        "~10-25/s, below the docs/37 100/s burst criterion. Measured evidence: "
        "docs/evidence/nfr03-webhook-throughput-p59.json. Remove this marker "
        "only when paced percentiles meet p95<=1s / p99<=3s."
    ),
)
async def test_nfr03_criterion_percentiles(live_server: Any) -> None:
    """@covers T-NFR-03: docs/37 steady 10/s + burst 100/s percentile criterion.

    Paced phases with fail-fast abort: when a 1s slice takes over twice its
    budget to complete, offered load exceeds measured capacity and the
    phase stops early (samples from every attempted request are kept;
    failures count at their elapsed latency and never excluded).
    """
    live = live_server.live
    base_url = live_server.base_url
    limits = httpx.Limits(max_connections=250, max_keepalive_connections=250)
    async with httpx.AsyncClient(base_url=base_url, timeout=30.0, limits=limits) as hooks:
        # Steady phase: 10/s for up to 30s.
        steady: list[tuple[int, float]] = []
        idx = 3000
        steady_start = time.perf_counter()
        for slice_no in range(30):
            slice_start = time.perf_counter()
            batch = await asyncio.gather(
                *[_timed_hook(hooks, live, idx + i, "steady") for i in range(10)]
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
        steady_p95, steady_p99 = _summarize("steady 10/s phase", steady)
        assert steady_elapsed >= 25.0 or len(steady) < 300, (
            f"steady phase aborted early at {steady_elapsed:.1f}s (capacity below 10/s pacing)"
        )
        assert all(s == 202 for s, _ in steady), "steady phase had non-202 outcomes"
        assert steady_p95 <= WEBHOOK_P95_BUDGET_MS, f"steady p95 {steady_p95:.0f}ms > 1s"
        assert steady_p99 <= WEBHOOK_P99_BUDGET_MS, f"steady p99 {steady_p99:.0f}ms > 3s"

        # Burst phase: 100/s in 1s slices for up to 60s.
        burst: list[tuple[int, float]] = []
        burst_idx = 5000
        for slice_no in range(60):
            slice_start = time.perf_counter()
            batch = await asyncio.gather(
                *[_timed_hook(hooks, live, burst_idx + i, "criterion") for i in range(100)]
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
        burst_p95, burst_p99 = _summarize("burst 100/s phase", burst)
        assert len(burst) == 6000, f"burst phase aborted at {len(burst)}/6000 deliveries"
        assert all(s == 202 for s, _ in burst), "burst phase had non-202 outcomes"
        assert burst_p95 <= WEBHOOK_P95_BUDGET_MS, f"burst p95 {burst_p95:.0f}ms > 1s"
        assert burst_p99 <= WEBHOOK_P99_BUDGET_MS, f"burst p99 {burst_p99:.0f}ms > 3s"
