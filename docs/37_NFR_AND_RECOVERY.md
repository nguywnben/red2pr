# Operating targets, recovery and capacity — P2

> **v1.1.0 candidate reconciliation (`E6`, `PAND-83`, exact candidate code SHA `b6e88a9ef971545f546be404b441a6d4b7035ab8`; supersedes the S8, pre-C9, and S9-bis `26106ea` banners):** measured Linux baselines exist, and the `S7C` chaos, load and timed-DR suites verify the candidate on Linux. **`R-13` remains honestly `FAIL / BLOCKED` on the external dedicated quiet 8-vCPU / 16 GiB / 100 GiB SSD reference-hardware prerequisite:** internal remediation (`C9a`/`C9c`, ADR-061), webhook fence/pool fixes (`C9d`, PR #71), and the `E4` (`PAND-81`, PR #73) measurement & profiling campaign confirmed no code defect with proven material effect; `test_nfr03_criterion_percentiles` runs loops-enabled with unchanged budgets (`p95 <= 1s` / `p99 <= 3s`) and logs JSON percentiles; burst 100/s × 60s continues to miss on 6-vCPU VPS (`0/3` in `E4`, `docs/evidence/nfr03-webhook-throughput-p81.json`) and on 4-vCPU CI (`main` push CI `49101838140` on `b6e88a9e`: steady p95 `110ms`, burst `6000×202`, `0` errors, p95 `1291ms`, p99 `1468ms`; single-sample green shard-0 runs on PR #75 `c14e89f7` or E1 attempt 3 earn zero credit). No budget/test weakening and no loops-off credit are permitted; `R-13` sits in the external register of [24](24_RELEASE_READINESS.md) pending 3/3 loops-enabled samples on the dedicated quiet 8-vCPU reference control host. The 30-day uptime observation (`NFR-09`), the 100 GiB DR restore (`NFR-08`) and live provider latency calibration (`NFR-06`) also stay `EXTERNAL_GATE`. Targets below remain targets. ADR-062 (PAND-149) splits the tiers: the Standard Release claims the functional/loss-free baseline in this file only, Enterprise `R-13` stays `FAIL` until 3/3 loops-enabled samples pass on a quiet 8-vCPU host, and the criterion test runs only in the dispatch-only `perf-certification.yml` workflow (excluded from CI shards and the `release.yml` verify job). Current verified state is consolidated in [33](33_RELEASE_EVIDENCE_LEDGER.md), [24](24_RELEASE_READINESS.md), and [38](38_REQUIREMENTS_TRACEABILITY.md).

**All values below are PROPOSED TARGETS under ADR-036, not measurements, guarantees or a contracted SLA.** Release certification requires recorded hardware, software versions, dataset, load generator, raw output and independent reviewer. A measured Linux baseline now exists (see below); it does not certify these targets.

## Measured Linux baseline (2026-12-10, PAND-25)

Measured by `scripts/benchmark_nfr.py` (full mode) on this host; raw evidence in
[`docs/evidence/nfr-baseline-v1.0.0-linux.json`](evidence/nfr-baseline-v1.0.0-linux.json) and
[`docs/evidence/nfr-baseline-v1.0.0-linux.md`](evidence/nfr-baseline-v1.0.0-linux.md).
Reproduce with `uv run python scripts/benchmark_nfr.py --output-dir docs/evidence`
(`--ci-smoke` runs the same code paths with fewer probes in CI). These are local
baselines on a disposable pgserver + TCP Redis stack, **not** certification of the
enterprise targets below. The `v1.1.0` RC baseline from `S7C` (PR #28, 2026-12-11) is recorded in
[`docs/evidence/nfr-baseline-v1.1.0-linux.json`](evidence/nfr-baseline-v1.1.0-linux.json) and
[`docs/evidence/nfr-baseline-v1.1.0-linux.md`](evidence/nfr-baseline-v1.1.0-linux.md); the table below
remains the historical `v1.0.0` measurement.

Host: Linux 7.0.0-48-generic (x86_64), 6 CPUs,
12536012800 bytes RAM, Python 3.12.16,
PostgreSQL 16.2 via pgserver.

| Probe (all attempts included) | Count | Errors | Error rate | p50 ms | p95 ms | p99 ms |
|---|---:|---:|---:|---:|---:|---:|
| durable_enqueue | 30 | 0 | 0.000 | 19.40 | 26.66 | 44.88 |
| health_read | 60 | 0 | 0.000 | 2.80 | 3.89 | 4.05 |
| webhook_ack | 30 | 0 | 0.000 | 97.96 | 130.28 | 519.02 |
| workspace_create_write | 30 | 0 | 0.000 | 61.00 | 81.47 | 86.89 |
| workspace_list_read | 60 | 0 | 0.000 | 28.16 | 43.33 | 45.19 |

- Consistent backup: 0.329s (2 objects, 681670 bytes bundle);
  pg_dump 0.228s; pg_restore to scratch DB 1.072s.
- Redis FLUSHALL recovery: 35 eligible jobs rebuilt, 35 wakeups republished in 0.078s.
- DR/fence/lease behaviour is proven functionally by
  `test_v1_resilience_dr_rehearsal.py` (backup→mutate→dry-run→restore, epoch/fence/audit,
  interrupted-restore recovery, crash/wipe/lease fencing) and sandbox/mTLS/SSRF
  regressions by `test_v1_sandbox_security_regressions.py`.

### PAND-59 correction (2026-12-12, ADR-059): NFR-03 criterion FAILED

The R-13 PASS above rested on a weak elapsed-time burst assertion. With the
hash-chain lock staged off the 202 path (`audit_pending` + batched drainer)
and the maintenance-fence lock pool raised 2+2 → 32+32, separate-process
measurement (single uvicorn worker, production topology) shows: sequential
trigger p95 356ms; burst-100 trigger throughput ~16/s (server CPU ~57ms per
delivery); paced 100/s × 10 slices all-202 but p95 6904ms / p99 7876ms.
Against the criterion below (p95 <= 1s, p99 <= 3s at 100/s burst) the
verdict is **FAILED** — recorded in
[`docs/evidence/nfr03-webhook-throughput-p59.json`](evidence/nfr03-webhook-throughput-p59.json)
with remediation path (multi-worker serving, ingest roundtrip diet,
sequence-based `workspace_seq`). Deliveries remain loss-free (provider
retry covers the gap); no PASS is claimed. The CI criterion test is
`xfail(strict=True)` until capacity meets the percentiles.

**Release interpretation (C8, PAND-63):** under the rule at the end of this
document ("missed=FAIL"), `NFR-03` is a measured miss and `R-13` records
`FAIL` in [33](33_RELEASE_EVIDENCE_LEDGER.md). ADR-059's scoped exception
describes current behavior (loss-free, slow ack under sustained >20/s
trigger load). It is **not** an approved performance-target exception:
that would require Owner acceptance and a public scope, and the remediation
path above is internally achievable. `R-13` can return to `PASS` (Linux scope)
only when the `xfail(strict=True)` criterion test passes as a normal test and
a separate-process measurement on recorded hardware meets `p95 <= 1s` /
`p99 <= 3s` at 100/s for 60s, with failures included.

**PAND-64 correction (2026-12-12, ADR-061): remediation implemented.** ADR-059's path has landed: multi-worker serving with loop-leadership fencing, the ingest roundtrip diet (including the migration-0030 single-call trigger recorder), and sequence-based `workspace_seq` (migration 0029). The criterion test is no longer `xfail(strict)`: `test_nfr03_criterion_percentiles` asserts the unchanged p95 <= 1s / p99 <= 3s budgets against the production multi-worker topology. Separate-process measurement on the shared dev VM used for development (6 throttled vCPUs; bare-stack control ~240 trivial GET/s) reached 6000/6000 loss-free at p95 3014ms — a hardware-bound miss on that VM, recorded honestly in `docs/evidence/nfr03-webhook-throughput-p64.json`. `R-13` returns to `PASS` (Linux scope) only when the criterion test and a separate-process measurement on recorded reference-class hardware meet the percentiles; until that evidence exists the FAILED recording above stands and providers bursting at 100/s rely on retry/backoff (deliveries are not lost).

**PAND-66 correction (2026-12-13, ADR-061 amendment): criterion scope is loops-enabled.** The S9-bis review found that the only criterion test hard-set `RED2PR_DISABLE_BACKGROUND_LOOPS=1`, so its PASS showed ingest-path isolation only, while production serving runs the leader's background loops (audit drain, outbox dispatch, polling/reconcile, checkpoints, pipeline coordinator) alongside the burst. Criterion scope is now disclosed and fixed: **`test_nfr03_criterion_percentiles` with background loops enabled is the R-13 criterion** (production multi-worker entrypoint, unchanged p95 <= 1s / p99 <= 3s budgets, steady 10/s + 100/s burst for 60s, failures included); the loops-off variant (`test_nfr03_loops_off_diagnostic_percentiles`) is retained only as a labelled ingest-isolation diagnostic and **never counts as R-13 PASS**. Both variants log p50/p95/p99 as JSON on pass and on fail. The knob itself is fail-closed outside explicit `RED2PR_ENV=test|testing|benchmark` profiles (docs/25, ADR-061). Local re-measurement on the shared dev VM (below reference hardware, where even loops-off misses p95) is recorded honestly in [`docs/evidence/nfr03-webhook-throughput-p66.json`](evidence/nfr03-webhook-throughput-p66.json): loops-enabled burst p95 improved with the PAND-66 margin work (permanent provider-failure triage classification, bounded coordinator yield, column-only checkpoint scan; SEC-037 and leadership fencing unchanged) from 4061ms to 2658ms paced-10 on that VM, against 2264ms loops-off — still a VM miss, so **R-13 remains FAIL until 3/3 loops-enabled samples meet the unchanged budgets on the exact post-C9c candidate SHA** (CI criterion run plus QA sampling); prior loops-off samples on `518c698` are diagnostic history only. **CI measurement (2026-12-13, run `49047022055`, head `30c1a04`):** on the 4-vCPU GitHub runner the loops-enabled criterion recorded steady p95 116ms but burst p95 1647ms aborting at 2300/6000 (~56/s sustained), against QA's loops-off baseline on the same runner class of p95 1099–1288ms — so `p95 <= 1s` at 100/s for 60s is not attainable on that runner even loops-off, and loops-on margin work (below) cannot close a >35% gap there. The criterion therefore needs measurement on reference-class hardware (8 vCPU control host above) through an approved path; until Tech Lead/Product Architect decide that path, R-13 remains `FAIL` with the unchanged budgets and no loops-off credit. Evidence: `docs/evidence/nfr03-webhook-throughput-p66.json`. V2 margin on the same runner (run `49048701317`) completed the full 6000 loss-free at burst p95 1325ms / p99 1537ms — improved from the v1 abort, still over budget on 4 vCPUs.

**Final `S9-bis` disposition (`2026-12-13`, `PAND-63`/`PAND-66`/`PAND-67`, post-C9d SHA `26106ea`):** QA & Debugger sampled `test_nfr03_criterion_percentiles` 3/3 times loops-enabled on `f187ecd` (6-vCPU VPS, workers=5): steady 10/s passed 3/3 loss-free (p95 430–582ms), while burst 100/s aborted early 0/3 (p95 1800–2216ms, 0 errors/loss, raw JSON attached on `PAND-66`). Owner and Tech Lead closed `PAND-66` with no further 6-vCPU churn and classified `R-13` honestly as `FAIL / BLOCKED` on the external 8-vCPU reference control host below. Subsequently, `S9-bis` halted `f187ecd` on two CRITICAL C9a defects (non-`postgres` webhook recovery-fence bypass and nested pool self-deadlock), fixed in `C9d` (`PAND-67`, PR #71 @ `26106ea`, ADR-061 amendment): PR #71 CI run `49069754491` (on tree-identical head `53b74a8`) passed shard 2 (`test_tcp_concurrent_reads_and_webhook_burst_loss_free`) and all 19 non-criterion jobs, with shard 0 red solely on `test_nfr03_criterion_percentiles` (steady p95 134ms, burst 5998×202 + 2 client transport resets, 0 server 503s, p95 1571ms on 4-vCPU CI). `R-13` can return to `PASS` only when 3/3 loops-enabled samples of `test_nfr03_criterion_percentiles` meet unchanged budgets (`p95 <= 1s` / `p99 <= 3s`, failures included, recorded JSON percentiles) on an 8-vCPU reference host on `26106ea` or a successor SHA.

**E4 re-measurement (`2026-12-13`, `PAND-81`, baseline `918f62f0`):** hardware inventory first — this host is a shared 6-vCPU KVM VPS (AMD EPYC, ~11.4 GiB usable, load average 7.8–11.5 during sampling) and GitHub CI is 4-vCPU; no 8-vCPU/16 GiB reference host exists in authorized resources, and none is claimed. Three loops-enabled criterion samples on this host (workers=5, raw JSON in [`docs/evidence/nfr03-webhook-throughput-p81.json`](evidence/nfr03-webhook-throughput-p81.json)): steady p95 1320/579/524ms (1 FAIL, 2 PASS, all 300×202, 0 errors); burst aborted after slice 1 in all 3 (n=100/6000, p95 2088/2057/4530ms, 0 errors/loss) — **0/3 criterion samples pass**. Separate-process paced-10 diagnostics: loops-enabled p95 2658ms vs loops-off (diagnostic only) 2157ms, so leader loops are not the root cause; worker sensitivity w3/w6/w8 (3073/3949/3139ms) confirms the default topology is already near-best here. Sampled worker profiles (py-spy, 250 Hz) are wait-bound (`Condition.wait` 47.5%, `Connection._recv` 14.6%, event-loop idle 8.7%; no Python hot spot ≥2%) and PostgreSQL wait sampling shows no lock convoy or fsync bottleneck (advisory/WAL waits negligible; backends mostly idle-in-transaction between statements). Component CPU at 100/s offered load is ~2.5 cores (server workers) + ~1.7 cores (client process) before PostgreSQL, all sharing 6 contended vCPUs. No code defect with a proven material effect was found (leader drain/dispatch/poll load, pool sizing, per-delivery round trips, and cache behaviour were each inspected and measured; the ADR-061 diet already in place covers the removable costs), so no churn was shipped: SEC-037 proofs, leadership fencing, and ingest correctness/idempotency/ordering guarantees are untouched, thresholds/workload/3-of-3 are unchanged, and no loops-off credit is taken. **`R-13` remains `FAIL / BLOCKED`** pending 3/3 loops-enabled samples on a dedicated quiet 8-vCPU/16 GiB/100 GiB-SSD reference host (exact specification and commands in the P81 evidence file; feeds the consolidated Owner request via `PAND-83`).

**E6 final reconciliation & diagnostic replay record (`2026-12-13`, `PAND-83`, candidate `b6e88a9e`):** On the final candidate code SHA `b6e88a9e` (PR #75 merge; zero webhook-ingest runtime changes vs `918f62f0` — only `prefetched_secret` type annotations, mTLS failure logging, `--workers` help text, and test/web/harness/doc hardening), `main` push CI run `49101838140` shard 0 (`151041508007`, 4-vCPU runner) corroborated the exact same hardware-bound burst miss: steady 10/s `n=300`, `errors=0`, `p95=110ms`, `p99=164ms`; burst 100/s `n=6000` (`6000×202`, `errors=0`, `elapsed=82.14s`), `p50=718ms`, `p95=1291ms > 1000ms`, `p99=1468ms` (`test_nfr03_criterion_percentiles` sole failure in shard 0; all 18 non-criterion jobs green). Single-sample shard-0 passes on PR #75 (`c14e89f7`) and E1 attempt 3 (`918f62f0`) earn zero `R-13` credit. **Reference-class replay commands (including E4 diagnostic replay per PR #73 CR Optional):** on the dedicated quiet 8-vCPU / 16 GiB / 100 GiB SSD Linux x86_64 host at exact candidate `b6e88a9e` (or successor), run the criterion three times (`for i in 1 2 3; do RED2PR_NFR03_ARTIFACT="artifacts/nfr03-sample-${i}.json" uv run pytest apps/control-plane/tests/perf/test_tcp_load_and_burst.py::test_nfr03_criterion_percentiles -s; done`); if any sample misses, replay diagnostics with `uv run python scripts/measure_nfr03_p64.py --paced-slices 10`, worker CPU/wait sampling via `py-spy record --format speedscope --rate 250 --duration 30 --subprocesses -o artifacts/pyspy.speedscope.json --pid <supervisor_pid>`, and PostgreSQL wait sampling every 100ms via `SELECT state, wait_event_type, wait_event, count(*) FROM pg_stat_activity WHERE datname = current_database() GROUP BY 1, 2, 3;` archived alongside the raw `RED2PR_NFR03_ARTIFACT` JSONs for QA & Debugger independent verdict.

Still **unmeasured / EXTERNAL_GATE** (never claim from the table above): NFR-09 30-day
99.5% uptime observation; NFR-06 live Meta/GitHub/GitLab provider latency and spend;
NFR-08 restore at the 100 GiB reference scale; physical macOS/Windows hosts; the
reference server/worker VM sizing at the top of this document.

## Reference load and measurement method
Candidate server reference: 8 vCPU,16GiB RAM control/database host, SSD100GiB usable excluding artifacts; two separate worker VMs each4vCPU/8GiB/40GiB. Candidate local:4vCPU/8GiB/40GiB free plus profile dependencies, one repair at a time; monitor-only may need less but no certified minimum yet. Network bandwidth/RTT to provider, artifact storage, fsync/storage durability and worker architecture must be logged. Dataset:10 workspaces,100 repositories,50 concurrent authenticated users,1million audit/events,10k repairs,100GB artifacts. Isolated worker load is capped independently of UI/API load.
Test steady60min at10 API reads/s +2 writes/s,10 webhook events/s with100/s burst60s; two concurrent repair jobs with synthetic timed execution plus real certified benchmark separately. Report p50/p95/p99, errors, saturation and dropped/replayed messages; never exclude failed requests from percentiles. Provider latency/quota reported separately, not hidden inside app performance claim.

| Requirement | TARGET / boundary | Acceptance measurement / release gate |
|---|---|---|
| NFR-01 durability | zero acknowledged inbox/job/approval intent loss after process crash; commit durable before2xx/202; fsync enabled | T-NFR-01: kill API/queue worker at each commit boundary100 iterations; committed ledger equals recovered state; R-07 |
| NFR-02 recovery | worker heartbeat15s, lease60s, orphan detected<=90s; new eligible lease<=120s when capacity exists; no stale write | T-NFR-02: kill worker/Redis, restart, verify fence + exactly one logical effect; R-05,R-07 |
| NFR-03 API/ingress | API reads p95<=500ms,p99<=1500ms; async command acceptance p95<=800ms; webhook durable ack p95<=1s,p99<=3s; app5xx<0.1% | T-NFR-03: reference load; do not wait inference/tests in request; R-13 |
| NFR-04 realtime/reconcile | SSE committed event visible p95<=2s; revoke closes stream/blocks action<=5s; polling default60s + jitter; missed webhook caught<=5min when provider available | T-NFR-04: disconnect/replay/revoke/missed event; provider outage marked excluded with duration; R-02,R-03,R-11,R-13 |
| NFR-05 fairness/rate | per-workspace running repair cap2 by default; no eligible workspace starvation>120s after capacity frees; read120/min/user,mutate30/min/user,login5failed/15min/account+IP TARGET | T-NFR-05: noisy tenant vs quiet tenant, multi-process limiter consistency,429 Retry-After; no indefinite account DoS lockout; R-06,R-07,R-13 |
| NFR-06 spend/time |30 calls,120k total tokens,2 patch attempts,30min session,USD5 estimated ceiling default; backend reserves max potential usage before send | T-NFR-06: parallel reservation,429/timeout/cancel/unknown usage; no cap bypass; price snapshot required; R-04,R-12 |
| NFR-07 retention | raw provider logs7d; redacted evidence/artifacts30d; audit+usage365d; inbox/delivery dedup tombstones90d; SSE replay24h; configurable longer within storage budget | T-NFR-07: expiry across DB/blob/cache/exports, legal hold, delete retry; replay older than retention cannot re-publish; R-06,R-10,R-15 |
| NFR-08 backup | production server RPO<=15min with WAL/archive continuous plus object checkpoint; RTO<=4h for reference dataset; local daily backup RPO<=24h,RTO<=8h | T-NFR-08: timed isolated restore of DB+100GB objects+key refs, manifest verify; no claim PITR if local snapshot only; R-10 |
| NFR-09 availability | server service objective99.5% monthly excluding planned maintenance<=2h/month, dependent on owner infrastructure; single-node failure can exceed target | T-NFR-09:30day operational observation for claim; distinguish dependency vs app downtime; R-13; no HA promise |
| NFR-10 upgrade | preflight detects incompatible schema/worker, writes drained<=5min when no unsafe in-flight effect; binary rollback<=15min only compatible schema | T-NFR-10: interrupted upgrade and old-worker handshake; migration restore timed under NFR-08; R-09,R-10 |
| NFR-11 accessibility/UI | WCAG2.2AA target; all critical actions keyboard+screen reader;320px mobile and200%zoom reflow; diff may scroll with accessible alternative | T-NFR-11: automated+manual critical journeys/dark-light, no critical/serious unresolved violations; R-11 |
| NFR-12 frontend responsiveness | primary overview interactive<=3s p75 on defined4Mbps/150ms mobile emulation; 50kline log/diff opens<=2s after first chunk; no unbounded DOM | T-NFR-12: pinned browser/device trace, bounded paging/virtualization + keyboard tests; R-11,R-13 |
| NFR-13 observability |100% state changes and privileged effects have correlation+audit; no sampled-away security audit; alarms within5min of sustained queue lag/failed backup/worker quarantine | T-NFR-13: synthetic injected incidents, alert route and runbook recovery; logs/traces redact secret canaries; R-06,R-13 |
| NFR-14 artifacts/quotas | default per-log20MiB,download archive100MiB compressed/500MiB expanded/10kfiles; worker output100MiB/job,disk40GiB,pids512; storage soft80% hard90% | T-NFR-14: zip bomb/diskfull/large logs halt safely, report truncated vs unavailable, never partial pass; R-05,R-13 |
| NFR-15 evidence integrity | every published intent linked to valid local manifest + V-01…07; zero false-green/unauthorized publishes in negative suite | T-NFR-15: tampering/wrongSHA/zero-test/skipped-required-check; invariant non-waivable; R-02,R-03,R-05,R-06 |
| NFR-16 notification | healthy channel enqueue→first attempt p95<=30s;8attempts/max24h; revoked recipient suppress<=5s; critical inbox persists independent of external failure | T-NFR-16: outage,timeout,bounce429,role change,quiet hours; receipt ≠ read; R-08 |

## Recovery decisions and data consistency
| Incident | Detection / containment | Recovery proof and operator UI |
|---|---|---|
| PostgreSQL unavailable | reject new mutating acceptance503, stop scheduling/publisher; existing guest bounded | DB reconnect then lease/state reconcile; no in-memory “accepted” jobs; UI degraded |
| Redis lost | DB intents remain; pause dispatch and rebuild queue from authoritative eligible rows | duplicates fenced/deduped; no event-order assumption; queue recovery receipt |
| Worker lost / compromised | expiry or integrity failure; revoke capabilities, quarantine trust domain, stop new jobs | discard untrusted result, preserve forensic redacted refs; fresh worker and new lease; no silent proof reuse |
| Model outage/rate cap | suspend at safe checkpoint; no retries outside budget | explicit resume after capability/consent check; unknown bill accounted |
| Provider revoke/outage | permissions denied / read failures; stop writes, keep unknown outcome intent | reauthorization + object/SHA reconciliation; do not assume timeout means no PR |
| Disk/object storage full | watermark alert, prevent admission, preserve audit space | owner extends/purges by retention; missing artifacts invalidate proof; do not delete evidence merely to get green |
| Notification outage | queue/DLQ alert and in-app visibility | requeue subject to current grant/consent; dedup/unknown warnings retained |
| Signing/master key loss | stop decrypt/sign/publish; expose recovery blocker | separately backed-up wrapped keys + key inventory; if unavailable encrypted backup is not restorable |
| Restore to earlier time | maintenance, disable ingress workers/publisher/outbound dispatcher | rotate instance recovery epoch, re-enroll/fence workers, compare provider state, resume only approved operations |
| Incompatible migration | stop writes, preserve backup/log, mark maintenance_failed | schema-compatible rollback or consistent full restore; don't mix old DB with new blobs |

Backup manifest binds snapshot timestamp/DB LSN, object inventory+digests, schema version, build version, workspace inventory, encrypted key-reference inventory and config hash. Secret wrapping keys stored separately from data backup with tested recovery access. Snapshot/objects need common watermark and deletion hold during backup; WAL alone cannot reconstruct missing artifacts. Verify immutable objects and referential consistency before enabling writes.
Restore starts on isolated destination with no provider/model/notification egress. Dry-run verifies signature, key availability, version/profile compatibility, capacity and target scope. Owner reviews plan digest and confirms; unknown publish/delivery intents reconcile against providers after explicit enablement, never blind replay. Old workers/tokens cannot write into restored epoch. Retention tombstones applied after restore so expired/deleted personal data is not resurrected. RPO/RTO measured from incident to usable authorized operation, including decrypt/reconciliation, not just DB import.
Uninstall defaults preserve data/backups/keys; purge requires explicit scoped confirmation and resolved path ownership guard, no recursive delete of generic user/home/parent folders. Support bundle preview lists exactly included redacted files, expiry and consent; no secrets/source by default.

## Release interpretation
Targets require owner review; unmeasured=NOT RUN, missed=FAIL, unavailable environment=BLOCKED. Target exception for performance needs ADR and public scope, cannot exempt security invariants or silently lower feature priority. ADR-062 records the Standard/Enterprise split for these targets: Standard = functional baseline only, Enterprise = certified 8-vCPU/30-day/100 GiB scope. R-13 evidence must distinguish load test from long-term99.5% observation; synthetic uptime is not30day operational validation. A release without necessary observation remains preproduction rather than inventing production readiness.


[← Specification index](00_INDEX.md) · [Decisions](20_DECISIONS_ADR.md) · [Traceability](38_REQUIREMENTS_TRACEABILITY.md)
