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
- `runner.py` — deterministic execution + real `DiffIntegrityGuard`
  policy checks (hermetic / Docker / live modes).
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
- **Live Meta mode** (`--mode live`) requires
  `RED2PR_BENCHMARK_APPROVAL_ID` (owner-approved bounded spend) and a
  running control plane with a configured Meta provider connection.
  This harness intentionally fails closed (exit 3) rather than
  fabricating live outcomes. A live run is an external owner gate
  (R-12 live leg), not CI evidence.

## Commands

```bash
uv run pytest benchmarks/tests -q
uv run python benchmarks/runner.py --mode hermetic --output artifacts/r12-hermetic.json
uv run python benchmarks/runner.py --mode docker --output artifacts/r12-docker.json
RED2PR_BENCHMARK_APPROVAL_ID=<owner-ticket> uv run python benchmarks/runner.py --mode live
```

Raw per-case outcomes (including durations and costs) are written to
the JSON report. Publish only redacted summaries as release evidence;
never edit outcomes to improve the score.
