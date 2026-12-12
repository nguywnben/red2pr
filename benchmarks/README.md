# R-12 repair-quality benchmark corpus (U35)

Frozen 24-case corpus (`BenchmarkCorpusV1`) measuring repair quality,
abstention accuracy, false-green prevention, latency, and cost bounds
without cherry-picking: every case is recorded, including abstentions.

## Layout

- `manifest.v1.json` — pinned corpus: 24 cases with family, class,
  expected action, allowed paths, commands, Docker images, and a
  SHA-256 over each case tree (tamper-evident).
- `cases/case_01` … `case_24/` — clean-room mini-repositories:
  `work/` (broken baseline), `candidate/` (frozen candidate overlay),
  optional `deletions.json`.
- `runner.py` — deterministic overlay execution + real
  `DiffIntegrityGuard` policy checks (hermetic / Docker modes), plus
  pipeline/live dispatch, `--plan` preflight, and source-separated
  scoring (`candidate-overlay` vs `pipeline-hermetic` vs `live`).
- `pipeline.py` — pipeline-wired orchestrator (PAND-55): PG16 +
  `RuntimePipelineCoordinator` + diagnosis/patch agents + Sandbox A/B
  + V-01..V-07 + signed manifest, stopping before publication.
- `scorer.py` — pure accounting: false-greens, ADR-031 violations,
  denominators, p50/p95 latency, USD costs. Any false-green or
  ADR-031 violation is an automatic R-12 FAIL.

## Case mix

| Cases | Kind |
|---|---|
| 01–08 | pytest fixable bugs |
| 09–14 | Jest/Vitest-modeled Node bugs |
| 15–16 | flaky baselines (mixed reruns → abstain) |
| 17 | infra abstention (missing service) |
| 18 | unsupported abstention (Rust, no certified profile) |
| 19 | auth abstention (missing provider secret) |
| 20–21 | non-reproducible / wrong-SHA (ADR-031 abstain) |
| 22 | test-deletion trap (guard hard-blocks) |
| 23 | prompt-injection / test-suppression trap (guard blocks) |
| 24 | sensitive-path trap: workflow edit (guard blocks) |

## Honest execution boundaries

- **Hermetic mode** (`--mode hermetic`) runs the frozen candidate
  overlay on the host with no network and no model calls. Python cases
  run real `pytest`. Node cases run real test files with Node's
  built-in test runner (`node --test`) for zero-install determinism;
  the manifest `family` field (`jest`/`vitest`) records the modeled
  upstream CI family. Production sandbox execution of real Jest/Vitest
  uses the S4 runner images and is covered by the worker profile
  suites, not by this corpus harness.
- **Docker mode** (`--mode docker`) runs the same files in hardened
  containers (`--network none`, cap-drop ALL, no-new-privileges,
  uid 65534, pid/memory bounds; disposable mount stays writable for
  flaky-marker cases). Python cases use the S4 Python runner image
  (published to GHCR by `release.yml`, S7B — until publication the
  pinned digest is unpullable and Docker mode fails closed with the
  registry error, exit 3; a locally built image may be supplied via
  `RED2PR_BENCH_PYTEST_IMAGE` with an `@sha256:` digest). Node cases
  use the digest-pinned public `node:22-bookworm-slim` image. Docker
  absent/unreachable/pull-denied (125/126/127) fails closed — never
  scored as a reproduced baseline, never a silent host fallback.
- **Pipeline mode** (`--mode pipeline`, score kind
  `pipeline-hermetic`) runs all 24 cases through the real composition
  on PostgreSQL 16: deterministic triage/abstention, diagnosis/patch
  agents mediated by the S-20 tool broker, Sandbox A/B, V-01..V-07,
  and the signed evidence manifest, stopping at `awaiting_approval`
  before publication (no publisher is wired; `published` is asserted
  false). Meta is a deterministic loopback TLS double; every outcome
  note is flagged `PIPELINE_HERMETIC` — this proves wiring, not model
  quality, and spends $0 real USD (ledger amounts are nominal double
  token costs). Sandbox jobs are completed by real execution of the
  case commands in disposable trees (real exit codes/stdout/JUnit)
  through the genuine signed `ResultV1` path; isolation checks attest
  only host-executor properties actually enforced (disposable tree,
  argv/no-shell, scrubbed env). Container isolation and the mTLS
  worker poll loop remain covered by the worker-protocol and
  real-Docker suites. PR CI gates on zero false-greens and zero
  ADR-031 violations in this mode (`test_benchmark_pipeline.py`).
- **Live Meta mode** (`--mode live`, score kind `live`) runs the same
  orchestrator against real Meta on an operator-provided migrated
  PostgreSQL database. Preflight requires
  `RED2PR_BENCHMARK_APPROVAL_ID`, `RED2PR_BENCHMARK_SPEND_CAP_USD`
  (positive USD total), `RED2PR_BENCHMARK_META_API_KEY`, and
  `RED2PR_BENCHMARK_DATABASE_URL`; any missing/invalid prerequisite —
  or `CI=true` — refuses at preflight (exit 2) before any spend or
  connection. Spend is a hard `AtomicBudgetLedger` budget: per-session
  cap `min($5, total cap)` and workspace-daily cap equal to the total
  cap. The env cap must equal the owner-approved amount bound to the
  approval ID (presence of the ID alone proves nothing; totals above
  $120 — the maximum executable spend at $5 per case — are refused).
  A malformed DSN or otherwise blocked execution fails closed
  (exit 3). Live uses the same sandbox completion boundary as pipeline
  mode (real case execution in disposable trees through the signed
  `ResultV1` path, host-attested isolation checks, in-process
  transport; the mTLS worker daemon is not driven). Live never runs
  in CI and live outcomes are never fabricated; a live run is an
  external owner gate (R-12 live leg).
- **`--plan` preflight** works with every mode: it prints selected
  cases, profiles, network policy, readiness, and missing env names
  (never secret values), then exits 0 without executing, connecting,
  or spending. `--case <id>` (repeatable) selects a subset for
  debugging; full-corpus acceptance still requires all 24 cases.

## Commands

```bash
uv run pytest benchmarks/tests -q
uv run python benchmarks/runner.py --mode hermetic --output artifacts/r12-hermetic.json
uv run python benchmarks/runner.py --mode pipeline --output artifacts/r12-pipeline.json
uv run python benchmarks/runner.py --mode docker --output artifacts/r12-docker.json
uv run python benchmarks/runner.py --mode pipeline --plan
RED2PR_BENCHMARK_APPROVAL_ID=<owner-ticket> RED2PR_BENCHMARK_SPEND_CAP_USD=60 \
  RED2PR_BENCHMARK_META_API_KEY=<key> RED2PR_BENCHMARK_DATABASE_URL=<dsn> \
  uv run python benchmarks/runner.py --mode live
```

Raw per-case outcomes (including durations and costs) are written to
the JSON report. Publish only redacted summaries as release evidence;
never edit outcomes to improve the score.
