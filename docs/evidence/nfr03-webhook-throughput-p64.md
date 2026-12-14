# NFR-03 webhook ingest throughput — PAND-64 (ADR-061)

**Verdict on this measurement host: FAILED against the docs/37 criterion**
(webhook durable ack p95 <= 1s, p99 <= 3s at steady 10/s with 100/s burst
for 60s) — with all 6000 burst deliveries accepted loss-free (202).
Machine-readable twin:
[`nfr03-webhook-throughput-p64.json`](nfr03-webhook-throughput-p64.json).
Reproduce with
`uv run python scripts/measure_nfr03_p64.py --workers 6 --paced-slices 60`.

## What changed (ADR-061, implementing ADR-059's remediation path)

- Ingest roundtrip diet: positive-only connection→workspace routing cache
  (status/auth/secret always re-read fresh in the tenant transaction),
  column-only text reads, combined tombstone/prior probes, deferred
  single-UPDATE inbox mutations, bulk-staged audit rows, pure-ASGI
  maintenance fence with 1s state cache, probe-based RLS pool guards,
  fence pool without pre-ping, raw psycopg execution on the session
  connection for hot-path statements, and GC freeze after worker startup.
- Single-call trigger recording: migration `0030` PL/pgSQL function claims
  the semantic trigger, tombstone, sequence-allocated outbox event, triage
  job and staged audit row in one round trip (winner-only writes preserved).
- Sequence-based `workspace_seq`: migration `0029` shared sequence replaces
  the contended `workspaces.last_event_seq` update (values unique and
  monotonic per workspace, gaps allowed; SSE head resolves via MAX).
- Multi-worker serving: `red2pr-control --workers N` / `RED2PR_WORKERS`
  supervises N uvicorn workers for the plaintext listener (mTLS stays in
  the supervisor process); lifespan background loops are fenced to one
  leader via a session advisory lock with follower takeover.

## Measured (separate-process load generator, 2026-12-12)

Host: shared Linux dev VM, 6 vCPUs (heavily throttled per-core: a bare
Starlette app + httpx burst measures ~240 trivial GET/s here), Python
3.12.16, PostgreSQL 16.2 via pgserver (max_connections=600), supervisor +
6 uvicorn workers, load generator in a separate process.

| Phase | Result | p50 | p95 | p99 |
|---|---|---:|---:|---:|
| Sequential trigger ×20 | all 202 | 124ms | 530ms | 980ms |
| Burst 100 concurrent (trigger) | 34.2/s, server CPU 66ms/req | 1606ms | 2829ms | 2906ms |
| Paced 100/s × 60 slices (6000) | all 202, loss-free, server CPU 38ms/req | 1619ms | 3014ms | 3685ms |

Per-request server CPU fell from ~57ms (PAND-59 single worker, pre-diet)
to ~38ms under sustained load, and single-process burst throughput rose
from ~16/s to ~34-57/s depending on host load, but this VM's effective
compute (~1-2 modern cores after neighbour load) cannot reach 100/s:
offered load queues in front of the workers while PG backends sit brief
and idle between statements. The criterion test
(`test_nfr03_criterion_percentiles`, xfail removed) is excluded from
the `ci.yml` shards and from the `release.yml` verify job; it runs
only in the dispatch-only `perf-certification.yml` workflow on a
registered quiet 8-vCPU reference runner (ADR-062/PAND-149, D4), and
its result is the separating evidence for or against the docs/37
budget at reference-class hardware (docs/37 reference server: 8 vCPU).
Enterprise `R-13` stays `FAIL` until 3/3 loops-enabled samples pass there. Deliveries remain loss-free
throughout; no delivery was dropped or errored.
