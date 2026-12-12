# NFR-03 webhook ingest throughput — PAND-59 (ADR-059)

**Verdict: FAILED against the docs/37 criterion** (webhook durable ack
p95 <= 1s, p99 <= 3s at steady 10/s with 100/s burst for 60s). This record
replaces the weak elapsed-time assertion that previously backed the R-13
PASS label. Machine-readable twin:
[`nfr03-webhook-throughput-p59.json`](nfr03-webhook-throughput-p59.json).

## What changed

- Audit entries on the webhook ingest path are staged in `audit_pending`
  inside the business transaction and chained in batches by
  `drain_audit_pending_all` (background loop every cycle; pre-step of
  checkpoint/verification under `audit_verifier`). The global hash-chain
  advisory lock is never taken before the 202 ack (ADR-059).
- Maintenance-fence lock pool raised 2+2 → 32+32 connections; it previously
  serialized every mutating request through two fence connections.

## Measured (separate-process load generator, 2026-12-12)

| Phase | Result | p50 | p95 | p99 |
|---|---|---:|---:|---:|
| Sequential trigger ×20 | all 202 | 71ms | 356ms | — |
| Burst 100 concurrent (non-trigger) | 27.2/s, server CPU 36ms/req | 2472ms | 3595ms | 3605ms |
| Burst 100 concurrent (trigger) | 15.7/s, server CPU 57ms/req | 4237ms | 5842ms | 6154ms |
| Paced 100/s × 10 slices (1000) | all 202, backlog grew, 0.94 server cores | 4314ms | 6904ms | 7876ms |

Every delivery was accepted loss-free (202); under sustained >20/s trigger
load the ack latency exceeds the 1s/3s budget because the single uvicorn
worker burns ~57ms CPU per trigger delivery across ~40 sequential
PostgreSQL roundtrips. The in-process CI harness (client+server sharing
one core) measures lower still (~10/s) and is used only as a loss-free
functional probe plus a strict-xfail criterion tripwire
(`test_nfr03_criterion_percentiles`).

## Remediation path (tracked outside PAND-59)

Multi-worker ingest serving with background-loop leadership fencing;
ingest roundtrip diet (single-session lookup, fewer re-SELECTs,
validation reuse, fence-state caching); sequence-based `workspace_seq`
allocation replacing the contended `workspaces.last_event_seq` update.
Until then, providers bursting at 100/s rely on retry/backoff; no
delivery is lost, but NFR-03 ack percentiles are not met.
