"""SSE latency p95 probe over real TCP (PAND-43, NFR-04).

Opens concurrent Server-Sent Event streams against the served app and
measures time-to-first-frame (connection comment / heartbeat) per
stream; p95 must stay within the bound. The production poll interval is
0.5s, so first frames arrive on connect as an immediate comment frame.
"""

from __future__ import annotations

import asyncio
import importlib.util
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

STREAMS = 12
P95_BOUND_MS = 5000.0


@pytest.fixture(scope="module")
def pg_stack() -> object:
    stack = harness.PgStack.start()
    try:
        yield stack
    finally:
        stack.stop()


async def test_sse_first_frame_p95_over_tcp(pg_stack: Any) -> None:
    """@covers NFR-04, R-10: SSE first-frame p95 bounded under concurrency."""
    fake = harness.FakeRedis.start()
    server = None
    task = None
    try:
        async with harness.live_app(pg_stack, fake.url) as live:
            server, task, base_url = await harness.serve_tcp(live.app)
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

                async def _first_frame(idx: int) -> float:
                    started = time.perf_counter()
                    async with client.stream(
                        "GET", f"/api/v1/workspaces/{live.workspace_slug}/events"
                    ) as resp:
                        assert resp.status_code == 200, resp.status_code
                        async for line in resp.aiter_lines():
                            if line.strip():
                                return (time.perf_counter() - started) * 1000.0
                    raise AssertionError(f"stream {idx} closed without a frame")

                samples = await asyncio.wait_for(
                    asyncio.gather(*[_first_frame(i) for i in range(STREAMS)]),
                    timeout=60.0,
                )
                p95 = harness.percentile(list(samples), 95.0)
                assert p95 is not None and p95 <= P95_BOUND_MS, (
                    f"SSE first-frame p95={p95}ms exceeds {P95_BOUND_MS}ms; samples={samples}"
                )
    finally:
        if server is not None:
            server.should_exit = True
            if task is not None:
                await asyncio.wait_for(task, timeout=10)
        fake.stop()
