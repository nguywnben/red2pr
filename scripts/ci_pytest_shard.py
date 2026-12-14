#!/usr/bin/env python3
"""Deterministic pytest shard selector for CI (S7B).

Collects the full test suite with ``pytest --collect-only`` and prints
the node IDs assigned to one shard (``sha256(nodeid) % shards == index``),
one per line. Hash-based assignment needs no extra pytest plugin, is
stable across runs for a given test list, and balances shards by test
count without depending on directory layout. The caller runs the
selected node IDs with a second ``pytest`` invocation.

Performance-certification separation (PAND-85, PAND-148): the node
IDs in ``PERF_CERTIFICATION_NODEIDS`` are reference-hardware
performance certification, not functional regression checks. They
are excluded from every functional shard and from release.yml's
4-vCPU verify job (both consume this list as the single source),
and run only by the dedicated
``.github/workflows/perf-certification.yml`` workflow (labelled
8-vCPU reference runner, workflow_dispatch-only per D4=A until a
reference runner exists, 3-of-3 samples) whose JSON percentile
artifacts feed docs/33 R-13 exactly as the shard-0 runs did.
Thresholds, workload, and the 3-of-3 rule are unchanged; no other
test is excluded.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys

# Reference-hardware performance certification (PAND-85, R-13):
# loops-enabled criterion only. The loops-off diagnostic in the same
# module is a functional-scope test and stays in the shards.
PERF_CERTIFICATION_NODEIDS: tuple[str, ...] = (
    "apps/control-plane/tests/perf/test_tcp_load_and_burst.py::test_nfr03_criterion_percentiles",
)

# Node-id shape every consumer (shards, release.yml verify exclusion,
# perf-certification.yml) validates before trusting the list: a
# leading-dash or otherwise malformed entry must refuse loudly, never
# become a pytest option or silently deselect nothing (PAND-148 SA).
_PERF_NODEID_RE = re.compile(r"^[A-Za-z0-9_./][A-Za-z0-9_./-]*::[A-Za-z_][A-Za-z0-9_]*$")


def validate_perf_certification_nodeids() -> tuple[str, ...]:
    """Refuse an empty or malformed SSOT instead of certifying by accident."""
    if not PERF_CERTIFICATION_NODEIDS:
        raise SystemExit(
            "PERF_CERTIFICATION_NODEIDS is empty; refusing to run the "
            "R-13 criterion inside functional shards"
        )
    for nodeid in PERF_CERTIFICATION_NODEIDS:
        if _PERF_NODEID_RE.fullmatch(nodeid) is None:
            raise SystemExit(f"malformed PERF_CERTIFICATION_NODEIDS entry {nodeid!r}; refusing")
    return PERF_CERTIFICATION_NODEIDS


def is_perf_certification(nodeid: str) -> bool:
    return nodeid in PERF_CERTIFICATION_NODEIDS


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
    validate_perf_certification_nodeids()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shards", type=int, required=True, help="total shard count")
    parser.add_argument("--index", type=int, required=True, help="zero-based shard index")
    args = parser.parse_args(argv)
    if args.shards < 1 or not 0 <= args.index < args.shards:
        parser.error("--index must satisfy 0 <= index < shards and shards >= 1")
    selected = [
        nodeid
        for nodeid in collect_nodeids()
        if not is_perf_certification(nodeid) and shard_index(nodeid, args.shards) == args.index
    ]
    if not selected:
        print(f"shard {args.index}/{args.shards} selected no tests", file=sys.stderr)
        return 1
    print("\n".join(selected))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
