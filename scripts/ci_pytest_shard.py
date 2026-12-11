#!/usr/bin/env python3
"""Deterministic pytest shard selector for CI (S7B).

Collects the full test suite with ``pytest --collect-only`` and prints
the node IDs assigned to one shard (``sha256(nodeid) % shards == index``),
one per line. Hash-based assignment needs no extra pytest plugin, is
stable across runs for a given test list, and balances shards by test
count without depending on directory layout. The caller runs the
selected node IDs with a second ``pytest`` invocation.
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys


def shard_index(nodeid: str, shards: int) -> int:
    digest = hashlib.sha256(nodeid.encode("utf-8")).hexdigest()
    return int(digest[:8], 16) % shards


def collect_nodeids() -> list[str]:
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        print(completed.stdout, file=sys.stderr)
        print(completed.stderr, file=sys.stderr)
        raise SystemExit(f"pytest collection failed with exit {completed.returncode}")
    nodeids = [
        line.strip()
        for line in completed.stdout.splitlines()
        if "::" in line and not line.startswith(("=", "<"))
    ]
    if not nodeids:
        raise SystemExit("pytest collection produced no node IDs; refusing empty shards")
    return nodeids


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shards", type=int, required=True, help="total shard count")
    parser.add_argument("--index", type=int, required=True, help="zero-based shard index")
    args = parser.parse_args(argv)
    if args.shards < 1 or not 0 <= args.index < args.shards:
        parser.error("--index must satisfy 0 <= index < shards and shards >= 1")
    selected = [
        nodeid for nodeid in collect_nodeids() if shard_index(nodeid, args.shards) == args.index
    ]
    if not selected:
        print(f"shard {args.index}/{args.shards} selected no tests", file=sys.stderr)
        return 1
    print("\n".join(selected))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
