# Release readiness and production support policy

## Ship labels
- `DEVELOPMENT`: some features implemented, may use mock fixtures.
- `ALPHA`: real end-to-end supported path, limited QA, no external production claim.
- `BETA`: feature complete for declared support matrix, security/ops tests ongoing. **Historical status for the `v0.1.0` early-adopter scope:** units `U01`–`U30` were implemented and locally verified, `v0.1.0-beta.1` was published as a pre-release, and stable `v0.1.0` shipped from `main` @ `8e59baa` (GitHub Actions run `48496905624`, conclusion `success`).
- `PRODUCTION_READY for <scope>`: all gates for that scope and owner sign-off pass; support exclusions explicit. **Current `v1.1.0` status (`PAND-28` S8 RC, `ADR-055`–`ADR-058`):** distribution version `1.1.0` is the release candidate with every Linux/Docker/CI/Playwright-verifiable gate below checked and `verify_release_readiness.py --mode rc` passing for the declared RC scope; the `v1.1.0` tag and GHCR/release publication remain held pending final independent acceptance (`S9`) and owner sign-off, and external enterprise gates remain `EXTERNAL_GATE — NOT RUN IN CI` under time-boxed exceptions in `docs/33`. This is not `PRODUCTION_READY` for the external scopes.

## `v0.1.0` early-adopter exit gates
Stable `v0.1.0` is an early-adopter release on the locally verified `U01`–`U30` base. It does not claim Wave 6 certification. Check an item only after its proof exists.
- [x] Lockfile parity, quickstart check/smoke, full Python test suite, `ruff`, strict `mypy` and import boundaries green locally and in PR CI (Slices 1–3 and 5).
- [x] No false-green for test-skipping/deleting/weakening patches in local verification; baseline and remote status never conflated.
- [x] Sandbox trust boundaries tested locally (worker cannot read host secrets/control-plane DB, enforces resources and egress); Compose worker holds no control-plane database secret (Slice 4).
- [x] Control-plane `8443` TLS 1.3 mTLS listener wired; `/internal/v1` not exposed over plaintext HTTP when mTLS is active (Slice 4).
- [x] UI on pinned React 19 + TypeScript + Vite + Astryx `0.7.4` passes build/typecheck/lint/unit tests locally (browser certification is a `v1.0.0` gate below).
- [x] Governance/status docs reconciled to shipped code; `AGENTS.md` updated under `ADR-053` with SHA-256 guards refreshed (Slice 6).
- [x] Deterministic lock-based container builds, SBOM / `SHA256SUMS.txt`, and verified GHCR `:0.1.0` publication from `release.yml` (Slice 7; `main` @ `8e59baa`, `Release & Packages` run `48496905624` completed `success`, tag `v0.1.0`). The signed offline installer and HSM ceremony were deferred to `v1.0.0` and are not part of this gate.
- [x] Owner sign-off on the stable `v0.1.0` release record (version, `git_sha`, test results, known limitations) before the `v0.1.0` tag (tag `v0.1.0` published from `8e59baa`).

## `v1.1.0` certification gates — `PAND-28` (`S2A`–`S9`)

### Verified on Linux/Docker/CI/Playwright (`VERIFIED_LINUX_CI`)
Each item names the merged slice PR and merge commit with GitHub Actions jobs observed green on that PR. Local RC evidence for S8 is recorded on PAND-44 and in the S8 PR checks; per-gate machine evidence is consolidated in `docs/33_RELEASE_EVIDENCE_LEDGER.md`.

- [x] Core security, retention, and contract parity (S2A PR [#14](https://github.com/nguywnben/red2pr/pull/14) merge `9790ce6`; S2B PR [#15](https://github.com/nguywnben/red2pr/pull/15) merge `5746859`; S2C PR [#16](https://github.com/nguywnben/red2pr/pull/16) merge `6fb65fc`): CSRF/egress/KEK/IAM fixes proven by negative tests on real PostgreSQL 16, additive `0026`/`0027` migrations with dynamic rollback lineage, single OpenAPI SSOT at `1.1.0` with zero-drift typed clients.
- [x] Production runtime wiring (S3A PR [#17](https://github.com/nguywnben/red2pr/pull/17) merge `208d4be`; S3B PR [#19](https://github.com/nguywnben/red2pr/pull/19) merge `8fda3fc`; S3C PR [#20](https://github.com/nguywnben/red2pr/pull/20) merge `2ca90aa`): Redis + Dramatiq with PostgreSQL fallback, live audit checkpoints, Telegram/S3 wiring, background loops, all `S-20` tools, nine deadlock fixes, real two-sandbox verification, provider pagination, expanded `doctor`, completed 11-command CLI (`ADR-045` preserved).
- [x] Real containerized sandbox (S4 PR [#22](https://github.com/nguywnben/red2pr/pull/22) merge `61ebaaf`, head `e4dd944`): four real digest-pinned runner Dockerfiles, default-DENY seccomp/AppArmor/network confinement, real telemetry and confined self-tests, Docker Sandbox A/B red→green for pytest/Jest/Vitest with signed `ResultV1` (`ADR-057` worker slice).
- [x] Web console and website completion (S5A-1 PR [#18](https://github.com/nguywnben/red2pr/pull/18) merge `05837cd`; S5A-2 PR [#21](https://github.com/nguywnben/red2pr/pull/21) merge `83ee2bd`; S5B PR [#23](https://github.com/nguywnben/red2pr/pull/23) merge `f29b511`): notifications activation fixed, missing core flows wired, Astryx token/dark-mode hygiene, truthful website copy with portable screenshot tooling.
- [x] Deployment platform (S6A PR [#24](https://github.com/nguywnben/red2pr/pull/24) merge `224e67a`; S6B PR [#25](https://github.com/nguywnben/red2pr/pull/25) merge `15752fb`): PostgreSQL `16-bookworm` (`999:999`), dual `red2pr_admin`/`red2pr_app` roles fail-closed, persistent volumes, Redis secret files, `8443` mTLS publication, corrected manifest generator, dual-mode installer verification, full Linux rehearsal (`ADR-056`–`ADR-058`).
- [x] Certification evidence and supply chain (S7A PR [#26](https://github.com/nguywnben/red2pr/pull/26) merge `4d1ace3`; S7B PR [#27](https://github.com/nguywnben/red2pr/pull/27) merge `feaba91`): 24-case hermetic `benchmarks/` with zero false greens, `SEC-001`–`SEC-040` plus sandbox-escape suites, approval-gated live/cert harnesses, `R-01` auditor in CI and RC modes, sharded CI on real Redis 7, dependency/secret/SBOM/vulnerability/license gates, hardened multi-arch `release.yml` with Cosign/SLSA wiring. Actual signing/publishing executes only on the owner-approved `v1.1.0` tag run (human gate below).
- [x] Three-browser E2E, chaos, load, and timed DR (S7C PR [#28](https://github.com/nguywnben/red2pr/pull/28) merge `2648a54`): all 21 screens on Chromium/Firefox/WebKit with WCAG 2.2 AA axe coverage, `NFR-12` virtualization budgets, `SIGKILL`/Redis-wipe chaos, concurrent TCP load, and timed backup/restore drills on Linux.
- [x] Version promotion `1.0.0` → `1.1.0` and governance reconciliation (S8 / PAND-44, `ADR-055`): all nine Python/JS manifests, `uv.lock`, runtime `importlib.metadata` derivation (including MCP `serverInfo`), and OpenAPI `info.version` report `1.1.0`; `AGENTS.md` SHA-256 guards refreshed once; this file / `docs/33` / `docs/38` / `CHANGELOG.md` / `README.md` / `.github/release-notes/v1.1.0.md` / `website/` reconciled without external claims. Evidence: S8 PR (`Closes PAND-44`) full local + GitHub Actions matrix, recorded on PAND-44 and in `docs/23_PROGRESS.md`.
- [x] Frozen migration lineage preserved: Alembic `0001`–`0025` untouched (`compatible_min_app_version='0.1.0'`); additive `0026`/`0027` keep the `v1.0.0` → `v1.1.0` upgrade path and schema-guarded rollback valid.

### `EXTERNAL_GATE — NOT RUN IN CI`
None of the following is satisfied by Linux/CI verification. Each requires live certified evidence and owner sign-off; no item may be silently treated as resolved.
- [ ] Critical findings in release scope are closed; High findings only with named owner, mitigation, expiry and signed exception (ADR-032). Secret leakage, authorization bypass, cross-workspace leakage, sandbox escape or false-green never qualify for exception. (Independent external `P5` audit: `R-14`.)
- [ ] GitHub provider E2E passes webhook and polling, failure→repro→patch→verified→draft PR→remote check, against live accounts (`R-02`).
- [ ] GitLab provider E2E passes pipeline→job trace→repro→patch→verified→draft MR→remote check, against live accounts (`R-03`).
- [ ] Model adapter measured with a real Meta key: structured output/tool calling, limits, failures, costs, budget/cancel behavior on the live account (`R-04`).
- [ ] Notification redaction, delivery retry, dedup, and callback web confirmation pass with real test destinations (Telegram/email/Slack/Discord/outgoing webhook), including consent, opt-out and retry/replay safety (`R-08`).
- [ ] Installer and sandbox certification on physical macOS 15+ and Windows 11 WSL2 lab hosts (`R-09`); production-class dedicated worker host/VM certification beyond Linux CI containers.
- [ ] Observability in production-like operation over time, including the 30-day uptime observation (`NFR-09` / `R-13`) and live provider latency calibration (`NFR-06`).
- [ ] Physical offline HSM signing ceremony and trust-root rotation rehearsal on operator hardware (runbook verified as documentation in Stage 5; ceremony itself not run).
- [ ] Owner signed dated `PRODUCTION_READY` checklist with links to test/attack/recovery evidence, final independent acceptance on the exact merged RC SHA (`S9`/PAND-45), and the `v1.1.0` git tag push (human gate; `v1.1.0` tag held by S8 — only immutable `v1.0.0` @ `cc05ded` exists).

## Release record template
`version`, `git_sha`, `build_provenance`, `supported_os`, `runtime_profiles`, `provider_versions`, `test_suite_results`, `attack_fixture_results`, `backup_restore_drill`, `SLO_measurements`, `known_limitations`, `owner_signoff`. No blanket production claims outside tested matrix.

## Change and vulnerability management
Every release has changelog, migration plan, vulnerability response channel, rollback safety notes and updated release signature/digest. The `v1.1.0` RC gates above do not by themselves imply production certification for the external scopes; production status requires the external gates, `S9` acceptance, and owner sign-off above.


[← Specification index](00_INDEX.md) · [Decisions](20_DECISIONS_ADR.md) · [Traceability](38_REQUIREMENTS_TRACEABILITY.md)
