# Red2PR v1.0.0 NFR baseline — measured Linux evidence

Generated: `2026-12-11T09:21:50.941717+00:00` · Mode: `full` · Schema: `1`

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
| durable_enqueue | 30 | 0 | 0.000 | 26.49 | 46.04 | 137.22 |
| health_read | 60 | 0 | 0.000 | 2.49 | 3.65 | 4.18 |
| webhook_ack | 30 | 0 | 0.000 | 182.47 | 313.77 | 1344.33 |
| workspace_create_write | 20 | 0 | 0.000 | 79.80 | 198.08 | 198.86 |
| workspace_list_read | 60 | 0 | 0.000 | 24.43 | 33.72 | 37.49 |

## Backup, restore, and wipe recovery

- Consistent backup seconds: 0.599475517985411 (objects=2, bytes=682554)
- pg_dump seconds: 0.31758382002590224; pg_restore seconds: 1.2951052860007621
- Redis FLUSHALL rebuild: eligible=35, published=35, seconds=0.13389273200300522
- Harness peak RSS bytes: 233693184; CPU seconds (user+system): 18.179106

## Unmeasured enterprise targets (EXTERNAL_GATE)

- Measured Linux baseline from this run only; see docs/37_NFR_AND_RECOVERY.md.
- NFR-09 (30-day 99.5% uptime observation): UNMEASURED / EXTERNAL_GATE.
- NFR-06 (live Meta/GitHub/GitLab provider latency): UNMEASURED / EXTERNAL_GATE; webhook probe measures local signed ingest + durable commit only.
- NFR-08 at 100 GiB reference scale: UNMEASURED / EXTERNAL_GATE; backup/restore durations below use the seeded benchmark dataset.
- Physical macOS/Windows hosts: UNMEASURED / EXTERNAL_GATE.
