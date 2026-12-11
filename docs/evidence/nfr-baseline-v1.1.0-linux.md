# Red2PR v1.1.0 NFR baseline — measured evidence

Generated: `2026-12-11T10:03:45.516735+00:00` · Mode: `full` · Schema: `1`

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
| durable_enqueue | 30 | 0 | 0.000 | 27.58 | 51.84 | 59.53 |
| health_read | 60 | 0 | 0.000 | 2.93 | 4.79 | 5.70 |
| webhook_ack | 30 | 0 | 0.000 | 92.66 | 149.77 | 517.18 |
| workspace_create_write | 20 | 0 | 0.000 | 80.38 | 109.92 | 114.67 |
| workspace_list_read | 60 | 0 | 0.000 | 41.85 | 73.87 | 80.40 |

## Backup, restore, and wipe recovery

- Consistent backup seconds: 0.38808007902116515 (objects=2, bytes=682419)
- pg_dump seconds: 0.24887333501828834; pg_restore seconds: 1.5944419160077814
- Redis FLUSHALL rebuild: eligible=35, published=35, seconds=0.5248834989906754
- Harness peak RSS bytes: 235069440; CPU seconds (user+system): 14.891623

## Unmeasured enterprise targets (EXTERNAL_GATE)

- Measured Linux baseline from this run only; see docs/37_NFR_AND_RECOVERY.md.
- NFR-09 (30-day 99.5% uptime observation): UNMEASURED / EXTERNAL_GATE.
- NFR-06 (live Meta/GitHub/GitLab provider latency): UNMEASURED / EXTERNAL_GATE; webhook probe measures local signed ingest + durable commit only.
- NFR-08 at 100 GiB reference scale: UNMEASURED / EXTERNAL_GATE; backup/restore durations below use the seeded benchmark dataset.
- Physical macOS/Windows hosts: UNMEASURED / EXTERNAL_GATE.
