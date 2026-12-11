"""TCP concurrent-load and webhook-burst performance probes (PAND-43, R-10).

Serves the real FastAPI app on a loopback TCP socket (uvicorn) and drives
it with a real HTTP client over TCP:
- 60 concurrent authenticated reads must all succeed (no 5xx, no drops).
- A 100-request signed webhook burst must be accepted with zero losses.

Rate honesty: webhook ingest commits run/job/outbox/audit rows before
returning 202, and audit appends serialize on the hash-chain head
advisory lock, so sustained full-ingest throughput on this stack is
~10-20/s (see docs/evidence/nfr-baseline-v1.0.0-linux.json: webhook p50
~98ms sequential), not a sustained 100/s. The burst assertion therefore
proves loss-free acceptance of a 100-delivery burst within a generous
bound and records the measured rate; it does not claim 100/s sustained
ingest. A provider bursting at 100/s would currently outpace ingest and
rely on provider retries — flagged in docs/23_PROGRESS.md (PAND-43).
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
from typing import Any

import httpx
import pytest

HARNESS_PATH = Path(__file__).resolve().parent.parent / "s7c_harness.py"
_spec = importlib.util.spec_from_file_location("s7c_harness", HARNESS_PATH)
assert _spec is not None and _spec.loader is not None
harness = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = harness
_spec.loader.exec_module(harness)

REPO_ROOT = Path(__file__).resolve().parents[4]
FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "github" / "webhook_workflow_run_failed.json"


@pytest.fixture(scope="module")
def pg_stack() -> object:
    stack = harness.PgStack.start()
    try:
        yield stack
    finally:
        stack.stop()


async def test_tcp_concurrent_reads_and_webhook_burst_rate(
    pg_stack: Any,
) -> None:
    """@covers R-10, T-NFR-03: concurrent TCP reads clean; loss-free 100-burst."""
    fake = harness.FakeRedis.start()
    server = None
    task = None
    try:
        async with harness.live_app(pg_stack, fake.url) as live:
            server, task, base_url = await harness.serve_tcp(live.app)
            async with httpx.AsyncClient(base_url=base_url, timeout=60.0) as client:
                # Authenticate over TCP (session cookies like a real client).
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

                # Signed webhook burst: cookieless client, fresh timestamps.
                fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
                stamp = live.now.strftime("%Y-%m-%dT%H:%M:%SZ")

                limits = httpx.Limits(max_connections=100, max_keepalive_connections=100)
                async with httpx.AsyncClient(
                    base_url=base_url, timeout=60.0, limits=limits
                ) as hook_client:

                    async def _hook(idx: int) -> int:
                        payload = json.loads(json.dumps(fixture))
                        payload["workflow_run"]["id"] = 7000 + idx
                        for field_name in ("created_at", "updated_at", "run_started_at"):
                            if field_name in payload["workflow_run"]:
                                payload["workflow_run"][field_name] = stamp
                        raw = json.dumps(payload).encode("utf-8")
                        digest = hmac.new(
                            harness.WEBHOOK_SECRET.encode(), raw, hashlib.sha256
                        ).hexdigest()
                        resp = await hook_client.post(
                            f"/api/v1/hooks/github/{live.connection_id}",
                            content=raw,
                            headers={
                                "Content-Type": "application/json",
                                "X-GitHub-Event": "workflow_run",
                                "X-GitHub-Delivery": f"s7c-burst-{idx}",
                                "X-Hub-Signature-256": f"sha256={digest}",
                            },
                        )
                        return resp.status_code

                    started = time.perf_counter()
                    burst = await asyncio.gather(*[_hook(i) for i in range(100)])
                    elapsed = time.perf_counter() - started
                assert burst == [202] * 100, burst[:10]
                rate = 100 / elapsed
                # Loss-free completion bound (measured ~7s locally); the
                # rate is printed by pytest -s and recorded in evidence.
                assert elapsed <= 15.0, f"100-burst took {elapsed:.2f}s (rate={rate:.1f}/s)"
                print(f"\nwebhook burst: 100 deliveries in {elapsed:.2f}s ({rate:.1f}/s)")
    finally:
        if server is not None:
            server.should_exit = True
            if task is not None:
                await asyncio.wait_for(task, timeout=10)
        fake.stop()
