# Red2PR v1.0.0 NFR baseline — measured Linux evidence

Generated: `2026-12-10T11:55:32.594761+00:00` · Mode: `full` · Schema: `1`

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
| durable_enqueue | 30 | 0 | 0.000 | 19.40 | 26.66 | 44.88 |
| health_read | 60 | 0 | 0.000 | 2.80 | 3.89 | 4.05 |
| webhook_ack | 30 | 0 | 0.000 | 97.96 | 130.28 | 519.02 |
| workspace_create_write | 30 | 0 | 0.000 | 61.00 | 81.47 | 86.89 |
| workspace_list_read | 60 | 0 | 0.000 | 28.16 | 43.33 | 45.19 |

## Backup, restore, and wipe recovery

- Consistent backup seconds: 0.32891479700629134 (objects=2, bytes=681670)
- pg_dump seconds: 0.22849052499805111; pg_restore seconds: 1.0723900939919986
- Redis FLUSHALL rebuild: eligible=35, published=35, seconds=0.07828936701116618
- Harness peak RSS bytes: 235184128; CPU seconds (user+system): 13.910839

## Unmeasured enterprise targets (EXTERNAL_GATE)

- Measured Linux baseline from this run only; see docs/37_NFR_AND_RECOVERY.md.
- NFR-09 (30-day 99.5% uptime observation): UNMEASURED / EXTERNAL_GATE.
- NFR-06 (live Meta/GitHub/GitLab provider latency): UNMEASURED / EXTERNAL_GATE; webhook probe measures local signed ingest + durable commit only.
- NFR-08 at 100 GiB reference scale: UNMEASURED / EXTERNAL_GATE; backup/restore durations below use the seeded benchmark dataset.
- Physical macOS/Windows hosts: UNMEASURED / EXTERNAL_GATE.
