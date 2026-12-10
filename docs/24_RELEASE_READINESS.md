# Release readiness and production support policy

## Ship labels
- `DEVELOPMENT`: some features implemented, may use mock fixtures.
- `ALPHA`: real end-to-end supported path, limited QA, no external production claim.
- `BETA`: feature complete for declared support matrix, security/ops tests ongoing. **Historical status for the `v0.1.0` early-adopter scope:** units `U01`–`U30` were implemented and locally verified, `v0.1.0-beta.1` was published as a pre-release, and stable `v0.1.0` shipped from `main` @ `8e59baa` (GitHub Actions run `48496905624`, conclusion `success`).
- `PRODUCTION_READY for <scope>`: all gates for that scope and owner sign-off pass; support exclusions explicit. **Current `v1.0.0` status (Stage 6, `ADR-054`):** distribution version `1.0.0` is on the GA track with every Linux/Docker/CI/Playwright-verifiable gate below checked; the `v1.0.0` tag and GHCR/release publication remain pending owner sign-off, and external enterprise gates remain `EXTERNAL_GATE — NOT RUN IN CI`. This is not yet `PRODUCTION_READY` for the external scopes.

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

## `v1.0.0` certification gates — Wave 6 (`U31`–`U36`)

### Verified on Linux/Docker/CI/Playwright (`VERIFIED_LINUX_CI`)
Each item names the merged stage PR, its head/merge commit, and the GitHub Actions jobs observed green on that PR. Local evidence for Stage 6 is recorded on PAND-27 and in the Stage 6 PR checks.

- [x] Residual `v0.1.0` security hardening and CI hygiene (Stage 1 / PAND-22): worker enrollment fails closed without a pinned `RED2PR_WORKER_CA`, Compose workers receive zero database/master-key secrets, website lint runs in CI, actions/toolchain patches are pinned. PR [#8](https://github.com/nguywnben/red2pr/pull/8), head `4ded33d`, merge `83548a8`; jobs `Python gates`, `Frontend gates`, `Website lint & build`, `Quickstart smoke test` all `SUCCESS`.
- [x] Browser E2E and WCAG 2.2 AA certification on Linux Chromium (Stage 2 / PAND-23): live single-origin stack (real `pgserver` PostgreSQL 16 + Alembic head + FastAPI serving the built SPA), core journeys plus the marketing website, Light/Dark at desktop and 320px, zero critical/serious axe violations. PR [#9](https://github.com/nguywnben/red2pr/pull/9), head `1d3cdad`, merge `0ef10c4`; job `Browser E2E & WCAG 2.2 AA certification` `SUCCESS` (plus all Stage 1 jobs).
- [x] One-command installer lifecycle on Linux (Stage 3 / PAND-24): explicit Ed25519-default/Cosign-opt-in verification with no silent fallback, `--upgrade` `v0.1.0` → `v1.0.0` with data/secret preservation, schema-guarded `--rollback`, data-preserving `--uninstall` and confined `--purge`, containerized rehearsal job. PR [#10](https://github.com/nguywnben/red2pr/pull/10), head `e892cf8`, merge `0c28193`; job `Installer rehearsal (install, upgrade, rollback, purge)` `SUCCESS` (plus all prior jobs).
- [x] Resilience, DR rehearsal, sandbox regressions, and measured NFR baseline on Linux (Stage 4 / PAND-25): backup → mutate → dry-run → restore with recovery-epoch/maintenance fence/audit-chain verification, crash/Redis-wipe/lease fencing, SSRF/mTLS-revocation/Docker-confinement regressions, reproducible benchmark harness. PR [#11](https://github.com/nguywnben/red2pr/pull/11), head `97eeef8`, merge `94614c1`; all six CI jobs `SUCCESS`. Evidence artifact: `docs/evidence/nfr-baseline-v1.0.0-linux.json` / `.md` (Linux x86_64, Python `3.12.16`, PostgreSQL `16.2` via `pgserver`, generated `2026-12-10T11:55:32Z`).
- [x] Release pipeline hardening and keyless signing wiring (Stage 5 / PAND-26): job-scoped OIDC/attestation permissions, full `verify` + `verify-frontend` gates and pre-push container smoke before any GHCR push, keyless Cosign container/blob signing, `release-manifest.json` generation validated by `sign_release.py`, SLSA provenance, offline Ed25519/HSM ceremony runbook in `docs/15` and `SECURITY.md`. PR [#12](https://github.com/nguywnben/red2pr/pull/12), head `d61b8b3`, merge `e5f716e`; all six CI jobs `SUCCESS`. Actual signing/publishing executes only on the owner-approved `v1.0.0` tag run (human gate below).
- [x] Version promotion `0.1.0` → `1.0.0` and governance reconciliation (Stage 6 / PAND-27, `ADR-054`, `U36`): all nine Python/JS manifests and runtime version derivation report `1.0.0`, `uv.lock` and both `pnpm` lockfiles pass frozen checks, OpenAPI spec remains `1.0.0`, `AGENTS.md` SHA-256 pins refreshed in both guard suites, this file / `docs/33` / `docs/21` / `docs/23` / `docs/27` / `CHANGELOG.md` / `README.md` / `.github/release-notes/v1.0.0.md` / `website/` reconciled without external claims. Evidence: Stage 6 PR (`Closes PAND-27`, branch `pand-27-v1-version-bump-ga-reconciliation` from `e5f716e`) full local + GitHub Actions matrix, recorded on PAND-27.
- [x] Frozen migration lineage preserved: Alembic `0001`–`0025` untouched (`compatible_min_app_version='0.1.0'`), so the `v0.1.0` → `v1.0.0` upgrade path and schema-guarded rollback floor remain valid.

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
- [ ] Owner signed dated `PRODUCTION_READY` checklist with links to test/attack/recovery evidence, and the `v1.0.0` git tag push (human gate; verified not pushed by Stage 6: `git tag -l` shows no `v1.0.0`).

## Release record template
`version`, `git_sha`, `build_provenance`, `supported_os`, `runtime_profiles`, `provider_versions`, `test_suite_results`, `attack_fixture_results`, `backup_restore_drill`, `SLO_measurements`, `known_limitations`, `owner_signoff`. No blanket production claims outside tested matrix.

## Change and vulnerability management
Every release has changelog, migration plan, vulnerability response channel, rollback safety notes and updated release signature/digest. The `v1.0.0` Linux/CI gates above do not by themselves imply production certification for the external scopes; production status requires the external gates and owner sign-off above.


[← Specification index](00_INDEX.md) · [Decisions](20_DECISIONS_ADR.md) · [Traceability](38_REQUIREMENTS_TRACEABILITY.md)
