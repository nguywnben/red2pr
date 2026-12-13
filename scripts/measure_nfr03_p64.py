#!/usr/bin/env python3
"""Separate-process NFR-03 webhook ingest measurement (PAND-64, ADR-061).

Boots a disposable PostgreSQL 16 (pgserver) + harness-seeded workspace via
the S7C harness, serves production multi-worker ``red2pr-control``
subprocesses (``--workers N``), then drives signed GitHub webhook deliveries
from this separate client process:

- sequential trigger x20
- burst 100 concurrent (trigger)
- paced 100/s in 1s slices (--paced-slices, default 10; 60 for the full
  docs/37 criterion replication)

Server CPU is summed (utime+stime) over the supervisor and its worker
children via /proc. Writes JSON evidence to the --output path (default
docs/evidence/nfr03-webhook-throughput-p64.json) and prints a summary.

Usage: uv run python scripts/measure_nfr03_p64.py [--workers 4]
       [--paced-slices 60] [--output path]
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import hmac
import importlib.util
import json
import os
import platform
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
HARNESS_PATH = REPO_ROOT / "apps/control-plane/tests/s7c_harness.py"
_spec = importlib.util.spec_from_file_location("s7c_harness", HARNESS_PATH)
assert _spec is not None and _spec.loader is not None
harness = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = harness
_spec.loader.exec_module(harness)

FIXTURE_PATH = REPO_ROOT / "contracts" / "fixtures" / "github" / "webhook_workflow_run_failed.json"


def _proc_tree_pids(root_pid: int) -> list[int]:
    children: dict[int, list[int]] = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text().split()
            ppid = int(stat[3])
        except (OSError, ValueError, IndexError):
            continue
        children.setdefault(ppid, []).append(int(entry.name))
    found = [root_pid]
    queue = [root_pid]
    while queue:
        pid = queue.pop()
        for child in children.get(pid, []):
            found.append(child)
            queue.append(child)
    return found


def _cpu_seconds(pids: list[int]) -> float:
    total_ticks = 0
    for pid in pids:
        try:
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
            # fields[11]=utime, fields[12]=stime relative to (comm) start
            total_ticks += int(fields[11]) + int(fields[12])
        except (OSError, ValueError, IndexError):
            continue
    return total_ticks / os.sysconf("SC_CLK_TCK")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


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


async def _timed_hook(client: Any, live: Any, idx: int, prefix: str) -> tuple[int, float]:
    import httpx

    raw, headers = _signed_payload(live, idx, prefix)
    started = time.perf_counter()
    try:
        resp = await client.post(
            f"/api/v1/hooks/github/{live.connection_id}", content=raw, headers=headers
        )
        return resp.status_code, (time.perf_counter() - started) * 1000.0
    except httpx.HTTPError:
        return 0, (time.perf_counter() - started) * 1000.0


def _stats(samples: list[tuple[int, float]]) -> dict[str, Any]:
    latencies = [ms for _s, ms in samples]
    codes: dict[str, int] = {}
    for status, _ms in samples:
        codes[str(status)] = codes.get(str(status), 0) + 1
    return {
        "codes": codes,
        "n": len(samples),
        "p50_ms": round(harness.percentile(latencies, 50) or 0.0, 1),
        "p95_ms": round(harness.percentile(latencies, 95) or 0.0, 1),
        "p99_ms": round(harness.percentile(latencies, 99) or 0.0, 1),
        "max_ms": round(max(latencies), 1) if latencies else 0.0,
    }


async def _wait_ready(proc: subprocess.Popen[Any], base_url: str, log_path: Path) -> None:
    import httpx

    deadline = time.monotonic() + 180
    async with httpx.AsyncClient(base_url=base_url, timeout=5.0) as client:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
                raise RuntimeError(f"server exited early (rc={proc.returncode}):\n{tail}")
            try:
                resp = await client.get("/api/v1/auth/csrf")
                if resp.status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.5)
    raise RuntimeError("server not ready within 180s")


async def main_async(args: argparse.Namespace) -> dict[str, Any]:
    import httpx

    stack = harness.PgStack.start(max_connections=600)
    fake = harness.FakeRedis.start()
    tmp = tempfile.TemporaryDirectory(prefix="red2pr_nfr03_p64_")
    key_file = Path(tmp.name) / "master.key"
    key_file.write_bytes(b"\x43" * 32)
    log_path = Path(tmp.name) / "server.log"
    port = _free_port()
    env = {
        **os.environ,
        "RED2PR_DATABASE_URL": stack.app_url,
        "RED2PR_MASTER_KEY_FILE": str(key_file),
        "RED2PR_DATA_DIR": str(Path(tmp.name) / "data"),
        "RED2PR_REDIS_URL": "",
        "RED2PR_REDIS_URL_FILE": "",
    }
    if args.loops_off_diagnostic:
        # Ingest-isolation diagnostic only (never criterion evidence):
        # the PAND-66 guard accepts the knob only in test profiles.
        env["RED2PR_DISABLE_BACKGROUND_LOOPS"] = "1"
        env["RED2PR_ENV"] = "test"
    else:
        # Criterion configuration (PAND-66): production loops enabled.
        env.pop("RED2PR_DISABLE_BACKGROUND_LOOPS", None)
    env.pop("RED2PR_WEB_DIST_DIR", None)
    proc: subprocess.Popen[Any] | None = None
    try:
        async with harness.live_app(stack, fake.url) as live:
            with open(log_path, "ab") as log_file:
                proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
                    [
                        sys.executable,
                        "-c",
                        "from red2pr_control.runtime import main; main()",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(port),
                        "--workers",
                        str(args.workers),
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
                await _wait_ready(proc, base_url, log_path)
                pids = _proc_tree_pids(proc.pid)
                print(f"supervisor pid={proc.pid} tree={pids} workers={args.workers} port={port}")
                limits = httpx.Limits(max_connections=250, max_keepalive_connections=250)
                async with httpx.AsyncClient(
                    base_url=base_url, timeout=120.0, limits=limits
                ) as client:
                    phases: dict[str, Any] = {}

                    cpu0 = _cpu_seconds(_proc_tree_pids(proc.pid))
                    seq: list[tuple[int, float]] = []
                    t0 = time.perf_counter()
                    for i in range(20):
                        seq.append(await _timed_hook(client, live, 1000 + i, "p64seq"))
                    cpu1 = _cpu_seconds(_proc_tree_pids(proc.pid))
                    phases["sequential_trigger_n20"] = {
                        **_stats(seq),
                        "wall_s": round(time.perf_counter() - t0, 2),
                        "server_cpu_ms_per_request": round((cpu1 - cpu0) * 1000 / 20, 1),
                    }

                    cpu0 = _cpu_seconds(_proc_tree_pids(proc.pid))
                    t0 = time.perf_counter()
                    burst = await asyncio.gather(
                        *[_timed_hook(client, live, 2000 + i, "p64burst") for i in range(100)]
                    )
                    wall = time.perf_counter() - t0
                    cpu1 = _cpu_seconds(_proc_tree_pids(proc.pid))
                    phases["burst100_concurrent_trigger"] = {
                        **_stats(burst),
                        "wall_s": round(wall, 2),
                        "throughput_per_s": round(100 / wall, 1),
                        "server_cpu_ms_per_request": round((cpu1 - cpu0) * 1000 / 100, 1),
                    }

                    cpu0 = _cpu_seconds(_proc_tree_pids(proc.pid))
                    t0 = time.perf_counter()
                    paced: list[tuple[int, float]] = []
                    for slice_no in range(args.paced_slices):
                        slice_start = time.perf_counter()
                        batch = await asyncio.gather(
                            *[
                                _timed_hook(client, live, 3000 + slice_no * 100 + i, "p64paced")
                                for i in range(100)
                            ]
                        )
                        paced.extend(batch)
                        delay = 1.0 - (time.perf_counter() - slice_start)
                        if delay > 0:
                            await asyncio.sleep(delay)
                        p95_now = harness.percentile([ms for _s, ms in paced], 95) or 0.0
                        slice_wall = time.perf_counter() - slice_start
                        print(
                            f"paced slice {slice_no}: wall={slice_wall:.2f}s "
                            f"running p95={p95_now:.0f}ms n={len(paced)}"
                        )
                    wall = time.perf_counter() - t0
                    cpu1 = _cpu_seconds(_proc_tree_pids(proc.pid))
                    phases[f"paced100_per_s_x{args.paced_slices}s"] = {
                        **_stats(paced),
                        "wall_s": round(wall, 2),
                        "server_cpu_s": round(cpu1 - cpu0, 2),
                        "server_cpu_ms_per_request": round(
                            (cpu1 - cpu0) * 1000 / max(1, len(paced)), 1
                        ),
                        "note": "offered 100/s in 1s slices; failures included in percentiles",
                    }

            pg_version = "?"
            try:
                import psycopg

                with psycopg.connect(stack.admin_dsn) as conn:
                    _ver = conn.execute("SHOW server_version").fetchone()
                    _max = conn.execute("SHOW max_connections").fetchone()
                    pg_version = str(_ver[0]) if _ver else "?"
                    max_conn = str(_max[0]) if _max else "600 (set at boot)"
            except Exception:
                max_conn = "600 (set at boot)"

            result: dict[str, Any] = {
                "measure": (
                    "PAND-64 NFR-03 webhook ingest throughput after ADR-061 "
                    "(roundtrip diet, sequence workspace_seq, pure-ASGI fence, "
                    "multi-worker serving with loop-leadership fencing)"
                ),
                "criterion": (
                    "docs/37 NFR-03: webhook durable ack p95 <= 1000ms, "
                    "p99 <= 3000ms at steady 10/s with 100/s burst for 60s; "
                    "failures included in percentiles"
                ),
                "environment": {
                    "host": f"{platform.system()} {platform.machine()}, {os.cpu_count()} CPUs",
                    "python": platform.python_version(),
                    "postgres": (
                        f"{pg_version} via pgserver (disposable, unix socket), "
                        f"max_connections={max_conn}"
                    ),
                    "topology": (
                        f"red2pr-control supervisor + {args.workers} uvicorn workers "
                        "(production --workers path, mtls listener off; "
                        + (
                            "background loops DISABLED via "
                            "RED2PR_DISABLE_BACKGROUND_LOOPS=1 under "
                            "RED2PR_ENV=test — ingest-isolation diagnostic "
                            "only, never NFR-03 criterion evidence)"
                            if args.loops_off_diagnostic
                            else "background loops ENABLED on the elected "
                            "leader — the PAND-66 R-13 criterion "
                            "configuration)"
                        )
                        + "; load generator in a separate process; "
                        "server CPU from /proc utime+stime summed over "
                        "supervisor+workers"
                    ),
                    "loops_enabled": not args.loops_off_diagnostic,
                    "variant": (
                        "diagnostic-loops-off"
                        if args.loops_off_diagnostic
                        else "criterion-loops-enabled"
                    ),
                    "date_utc": time.strftime("%Y-%m-%d", time.gmtime()),
                },
                "phases": phases,
            }
            paced_stats = phases.get(f"paced100_per_s_x{args.paced_slices}s", {})
            if args.loops_off_diagnostic:
                # Diagnostic evidence only: never an NFR-03 criterion verdict.
                result["verdict"] = "DIAGNOSTIC (loops-off; not criterion evidence)"
            elif (
                paced_stats.get("codes", {}).get("202") == paced_stats.get("n")
                and paced_stats.get("p95_ms", 1e9) <= 1000.0
                and paced_stats.get("p99_ms", 1e9) <= 3000.0
                and args.paced_slices >= 60
            ):
                result["verdict"] = "PASS"
            elif (
                paced_stats.get("p95_ms", 1e9) <= 1000.0
                and paced_stats.get("p99_ms", 1e9) <= 3000.0
            ):
                result["verdict"] = "PASS (paced window shorter than full 60s criterion)"
            else:
                result["verdict"] = "FAILED"
            return result
    finally:
        if proc is not None and proc.poll() is None:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=10)
        fake.stop()
        stack.stop()
        tmp.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--paced-slices", type=int, default=10)
    parser.add_argument(
        "--loops-off-diagnostic",
        action="store_true",
        help=(
            "Disable background loops (RED2PR_DISABLE_BACKGROUND_LOOPS=1 "
            "under RED2PR_ENV=test) for ingest-isolation diagnosis only. "
            "Default is the loops-enabled criterion configuration."
        ),
    )
    parser.add_argument(
        "--output",
        default=str(REPO_ROOT / "docs/evidence/nfr03-webhook-throughput-p64.json"),
    )
    args = parser.parse_args()
    result = asyncio.run(main_async(args))
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    print(f"wrote {output}")
    return 0 if result["verdict"].startswith("PASS") else 1


if __name__ == "__main__":
    raise SystemExit(main())
