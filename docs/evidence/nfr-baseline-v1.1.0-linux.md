# Red2PR v1.1.0 NFR baseline — measured evidence

Generated: `2026-12-11T09:52:19.493256+00:00` · Mode: `full` · Schema: `1`

These numbers were measured by `scripts/benchmark_nfr.py` on the host below. They are a local baseline, not an SLA and not a certification of the `docs/37_NFR_AND_RECOVERY.md` enterprise targets.

## Host

- OS: Linux 7.0.0-48-generic (x86_64)
- CPU count: 6
- Total RAM bytes: 12536012800
- Python: 3.12.16 (CPython)
- PostgreSQL: 16.2 (server_version_num=160002, pgserver (bundled PostgreSQL binaries))

## Probe latencies (all attempts included, errors counted)

| Probe | Count | Errors | Error rate | p50 ms | p95 ms | p99 ms |
|---|---:|---:|---:|---:|---:|---:|
| durable_enqueue | 30 | 0 | 0.000 | 20.34 | 27.00 | 55.89 |
| health_read | 60 | 0 | 0.000 | 2.40 | 4.18 | 5.79 |
| webhook_ack | 30 | 0 | 0.000 | 76.57 | 103.12 | 435.59 |
| workspace_create_write | 20 | 0 | 0.000 | 52.85 | 75.49 | 77.30 |
| workspace_list_read | 60 | 0 | 0.000 | 24.89 | 47.83 | 55.71 |

## Backup, restore, and wipe recovery

- Consistent backup seconds: 0.5081054180045612 (objects=2, bytes=682335)
- pg_dump seconds: 0.2714011509960983; pg_restore seconds: 0.9711088100157212
- Redis FLUSHALL rebuild: eligible=35, published=35, seconds=0.05779190600151196
- Harness peak RSS bytes: 234987520; CPU seconds (user+system): 11.611876

## Unmeasured enterprise targets (EXTERNAL_GATE)

- Measured Linux baseline from this run only; see docs/37_NFR_AND_RECOVERY.md.
- NFR-09 (30-day 99.5% uptime observation): UNMEASURED / EXTERNAL_GATE.
- NFR-06 (live Meta/GitHub/GitLab provider latency): UNMEASURED / EXTERNAL_GATE; webhook probe measures local signed ingest + durable commit only.
- NFR-08 at 100 GiB reference scale: UNMEASURED / EXTERNAL_GATE; backup/restore durations below use the seeded benchmark dataset.
- Physical macOS/Windows hosts: UNMEASURED / EXTERNAL_GATE.
