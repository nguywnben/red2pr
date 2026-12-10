# 1.0.0 release evidence ledger — required artifact and signoff

**Status:** POPULATED for Stage 6 (`ADR-054`, PAND-27). Linux/Docker/CI/Playwright-verifiable gates record observed evidence below; every external gate remains `EXTERNAL_GATE — NOT RUN IN CI`. Final `PRODUCTION_READY` sign-off and the `v1.0.0` tag remain owner actions (see "Final sign-off" below). The `v0.1.0` early-adopter record is `main` @ `8e59baa` with `Release & Packages` run `48496905624` (`success`).

## Provenance
| Field | Required evidence |
|---|---|
| Version, git tag and immutable commit SHA | Signed/annotated tag, release commit. `v1.0.0` tag: **not pushed** (human gate); distribution version `1.0.0` on branch `pand-27-v1-version-bump-ga-reconciliation` from `e5f716e`. |
| Code provenance | Repo, commit history, change log, reviewed commits (stage PRs #8–#12 below). |
| Build provenance | Reproducible CI jobs, image/package digests, dependency lockfiles, SBOM. GHCR digests publish only from the tagged `release.yml` run. |
| Deployment artifacts | Linux installer lifecycle rehearsal verified in CI (Stage 3); Windows/macOS installer signatures and tested OS versions remain `EXTERNAL_GATE`. |
| Database migration | Upgrade/downgrade/backup compatibility notes and logs (Stages 3–4); frozen Alembic `0001`–`0025` untouched. |
| Official vendor compatibility | Live Meta model capability, GitHub App, GitLab webhook, Telegram support matrix remain `EXTERNAL_GATE`. |

## Gate matrix (all required for full v1.0.0 claim)
`actual_exit_code` `0` means the named CI job/command completed successfully on the cited commit. `human_reviewer` for merged stage rows is the parallel review recorded on each PR (Code Reviewer `APPROVE` + Security Auditor `PASSED`) before `gh pr merge --merge --delete-branch`.

| Gate ID | commit_sha | environment | command | actual_exit_code | artifact_uri_or_path | status |
|---|---|---|---|---|---|---|
| R-01 | `83548a8` (#8), `0ef10c4` (#9), `0c28193` (#10), `94614c1` (#11), `e5f716e` (#12) | Linux CI (ubuntu-latest; Python 3.12.16, Node 22.22.1) | Full CI matrix per stage PR (Python gates, Frontend gates, Website, Quickstart, E2E, Installer rehearsal) | 0 | PRs #8–#12 check rollups; `docs/38_REQUIREMENTS_TRACEABILITY.md` | `VERIFIED_LINUX_CI` for implementation/API/UI/test mapping on Linux CI; certified-build owner sign-off pending |
| R-02 | `0ef10c4` (#9) | Linux CI + local fixtures only | Playwright journeys (draft PR explorer, exact-SHA remote checks) + adapter contract suites | 0 | `apps/web/e2e/journeys-a11y.spec.ts`; PR #9 `Browser E2E & WCAG 2.2 AA certification` check | Fixture/adapter path `VERIFIED_LINUX_CI`; live GitHub.com account run `EXTERNAL_GATE — NOT RUN IN CI` |
| R-03 | `0ef10c4` (#9) | Linux CI + local fixtures only | GitLab adapter suites + Playwright journeys | 0 | `apps/web/e2e/`; PR #9 checks | Fixture/adapter path `VERIFIED_LINUX_CI`; live GitLab.com account run `EXTERNAL_GATE — NOT RUN IN CI` |
| R-04 | `94614c1` (#11) | Linux CI + local TLS wire double only | Meta inference broker/budget suites (no live API spend) | 0 | PR #11 `Python gates` check | Local contract path `VERIFIED_LINUX_CI`; live Meta Muse measured run `EXTERNAL_GATE — NOT RUN IN CI` |
| R-05 | `94614c1` (#11), head `97eeef8` | Linux CI (Docker-backed confinement job) | `test_v1_sandbox_security_regressions.py` + Stage 4 sandbox suites | 0 | PR #11 checks; `apps/worker-supervisor/tests/test_v1_sandbox_security_regressions.py` | `VERIFIED_LINUX_CI`; production-class dedicated-host certification `EXTERNAL_GATE` |
| R-06 | `83548a8` (#8) → `94614c1` (#11) | Linux CI (pgserver PostgreSQL 16, loopback TLS 1.3) | Full Python suite incl. IAM/RBAC/RLS/SSRF/webhook-replay suites; worker mTLS fail-closed tests | 0 | PR #8/#11 `Python gates` checks | `VERIFIED_LINUX_CI`; live corporate IdP certification `EXTERNAL_GATE` |
| R-07 | `94614c1` (#11), head `97eeef8` | Linux CI (pgserver PG16 + TCP Redis/Dramatiq) | `test_v1_resilience_dr_rehearsal.py` (crash/restart, Redis FLUSHALL, lease expiry, duplicate-effect fencing) | 0 | PR #11 checks | `VERIFIED_LINUX_CI` |
| R-08 | `0ef10c4` (#9) | Linux CI + local fixtures only | Notification dispatcher/Telegram adapter suites (fixture destinations) | 0 | PR #9 checks | Fixture path `VERIFIED_LINUX_CI`; live Telegram/SMTP/Slack/Discord/webhook sinks `EXTERNAL_GATE — NOT RUN IN CI` |
| R-09 | `0c28193` (#10), head `e892cf8` | Linux CI (Docker) | `installer-rehearsal` job: fresh install → upgrade → rollback → uninstall → purge; `test_installer_dry_run.sh` | 0 | PR #10 `Installer rehearsal` check; `apps/cli/tests/installer_rehearsal.sh` | Linux `VERIFIED_LINUX_CI`; physical macOS/Windows hosts `EXTERNAL_GATE — NOT RUN IN CI` |
| R-10 | `0c28193` (#10), `94614c1` (#11) | Linux CI (pgserver PG16 + Redis 7) | Installer upgrade/rollback rehearsal + backup→mutate→dry-run→restore rehearsal (`recovery_epoch`, fence, audit chain) | 0 | PR #10/#11 checks; `test_v1_resilience_dr_rehearsal.py` | `VERIFIED_LINUX_CI` (Linux); non-Linux matrix `EXTERNAL_GATE` |
| R-11 | `0ef10c4` (#9), head `1d3cdad` | Linux CI, Playwright Chromium (`@playwright/test` 1.65.2) | `pnpm --dir apps/web run test:e2e` (live-stack + journeys + website; Light/Dark, desktop/320px, zero critical/serious axe) | 0 | PR #9 `Browser E2E & WCAG 2.2 AA certification` check | `VERIFIED_LINUX_CI` (Chromium); Firefox/WebKit/physical-device certification `EXTERNAL_GATE` |
| R-12 | `94614c1` (#11), head `97eeef8` | Linux x86_64 local host (6 CPU, Python 3.12.16, PG 16.2 pgserver) | `uv run python scripts/benchmark_nfr.py --output-dir docs/evidence` | 0 | `docs/evidence/nfr-baseline-v1.0.0-linux.json` + `.md` (generated `2026-12-10T11:55:32Z`) | Measured Linux baseline `VERIFIED_LINUX_CI`; live provider latency (`NFR-06`) and 100 GiB restore (`NFR-08`) `EXTERNAL_GATE` |
| R-13 | `94614c1` (#11) | Linux CI | Maintenance fence, lease/queue, resource-limit and audit-chain suites; `--ci-smoke` benchmark wiring | 0 | PR #11 checks; `docs/37_NFR_AND_RECOVERY.md` measured-baseline section | Linux operation `VERIFIED_LINUX_CI`; 30-day uptime observation (`NFR-09`) `EXTERNAL_GATE — NOT RUN IN CI` |
| R-14 | `e5f716e` (#12), head `d61b8b3` | Linux CI (static contracts + local manifest validation) | `test_installer_contracts.py` release-workflow guards; `release-manifest.json` generation + `sign_release.py validate`; SBOM generation in `release.yml` | 0 | PR #12 checks; `docs/15_INSTALL_DEPLOY_ONBOARDING.md` verification/HSM sections; `SECURITY.md` | Wiring/runbook `VERIFIED_LINUX_CI`; on-tag Cosign signing + provenance publish only from the `v1.0.0` tag run; physical HSM ceremony and external `P5` audit `EXTERNAL_GATE — NOT RUN IN CI` |
| R-15 | Stage 6 PR head on `pand-27-v1-version-bump-ga-reconciliation` (base `e5f716e`) | Linux CI + local (Python 3.12.16, Node 22.22.1, pnpm 9.15.9) | Full Stage 6 matrix: `uv lock --check`, ruff, mypy strict, lint-imports, pytest, pnpm build/typecheck/lint/test, website lint/build, Playwright E2E/WCAG, installer dry-run + rehearsal | 0 (local + PR CI; observed values recorded on PAND-27) | This ledger; `docs/24_RELEASE_READINESS.md`; `CHANGELOG.md` `[1.0.0]`; `.github/release-notes/v1.0.0.md` | `VERIFIED_LINUX_CI` on Stage 6 PR evidence; owner acceptance on PAND-21 pending |

Each result must record `test_case_id`, `commit_sha`, `runner_version`, `environment`, `timestamp_UTC`, `command`, `actual_exit_code`, `artifact_uri_or_path`, `human_reviewer`, `status`, `exception_approval`. No generic “tests pass” statements. An `exception_approval` cannot bypass prohibited safety guarantees; scope-restricted releases must be labeled clearly as such, not unconditional 1.0.0.

## Final sign-off and release policy
- Release 1.0.0 tag publication is permitted only after owner sign-off on this ledger and `docs/24`, with every applicable gate passing on the published support matrix, all critical security risks closed, and known limitations acknowledged. Until then the tag stays unpushed and GHCR/GitHub Release artifacts stay unpublished.
- On failed tests: repair within approved scope, rerun affected suites and independent regression; no new roadmap invented in lieu of fixing defects. If blocked by external credentials/hardware/permissions, record exact blocker and required human action; **never produce a fabricated “ready for production” conclusion**.
- Production readiness is a factual conclusion supported by evidence, not a tone/style preference of final answer.

## P2 trace and exception record
Use [38](38_REQUIREMENTS_TRACEABILITY.md) for forward/reverse mapping and [37](37_NFR_AND_RECOVERY.md) for measured-target records. External gates above remain `EXTERNAL_GATE — NOT RUN IN CI`. Document lint/link/coverage checks are **not R-01 PASS**, which additionally requires implementation and tests.
High exception fields: finding ID, original severity/reachability, affected build digest/scope, business rationale, compensating control and its test proof, remediation owner, expiry, security reviewer, release owner, retest trigger. Critical/invariant exception rejected. Proposed maximum30days requires ADR-036 approval; expiry automatically blocks next release/renewal until explicitly re-reviewed. Runtime vulnerability alerts require containment/revoke guidance even after release.


[← Specification index](00_INDEX.md) · [Decisions](20_DECISIONS_ADR.md) · [Traceability](38_REQUIREMENTS_TRACEABILITY.md)
