# Release readiness and production support policy

## Ship labels
- `DEVELOPMENT`: some features implemented, may use mock fixtures.
- `ALPHA`: real end-to-end supported path, limited QA, no external production claim.
- `BETA`: feature complete for declared support matrix, security/ops tests ongoing. **Current status for the `v0.1.0` early-adopter scope:** units `U01`–`U30` are implemented and locally verified, `v0.1.0-beta.1` is published as a pre-release, and stable `v0.1.0` is pending the Slice 7 release cut. This is not `PRODUCTION_READY`.
- `PRODUCTION_READY for <scope>`: all gates for that scope and owner sign-off pass; support exclusions explicit.

## `v0.1.0` early-adopter exit gates
Stable `v0.1.0` is an early-adopter release on the locally verified `U01`–`U30` base. It does not claim Wave 6 certification. Check an item only after its proof exists.
- [x] Lockfile parity, quickstart check/smoke, full Python test suite, `ruff`, strict `mypy` and import boundaries green locally and in PR CI (Slices 1–3 and 5).
- [x] No false-green for test-skipping/deleting/weakening patches in local verification; baseline and remote status never conflated.
- [x] Sandbox trust boundaries tested locally (worker cannot read host secrets/control-plane DB, enforces resources and egress); Compose worker holds no control-plane database secret (Slice 4).
- [x] Control-plane `8443` TLS 1.3 mTLS listener wired; `/internal/v1` not exposed over plaintext HTTP when mTLS is active (Slice 4).
- [x] UI on pinned React 19 + TypeScript + Vite + Astryx `0.7.4` passes build/typecheck/lint/unit tests locally (browser certification remains a `v1.0.0` gate below).
- [x] Governance/status docs reconciled to shipped code; `AGENTS.md` updated under `ADR-053` with SHA-256 guards refreshed (Slice 6).
- [ ] Deterministic lock-based container builds, SBOM / `SHA256SUMS.txt`, and verified GHCR `:0.1.0` publication from `release.yml` (Slice 7). The signed offline installer and HSM ceremony are deferred to `v1.0.0`, not part of this gate.
- [ ] Owner sign-off on the stable `v0.1.0` release record (version, `git_sha`, test results, known limitations) before any `v0.1.0` tag.

## `v1.0.0` certification gates — Wave 6 (`U31`–`U36`), NOT RUN
None of the following is satisfied by `v0.1.0` local verification. Each requires live certified evidence and owner sign-off.
- [ ] Critical findings in release scope are closed; High findings only with named owner, mitigation, expiry and signed exception (ADR-032). Secret leakage, authorization bypass, cross-workspace leakage, sandbox escape or false-green never qualify for exception.
- [ ] GitHub provider E2E passes webhook and polling, failure->repro->patch->verified->draft PR->remote check, against live accounts.
- [ ] GitLab provider E2E passes pipeline->job trace->repro->patch->verified->draft MR->remote check, against live accounts.
- [ ] Supported Python and Node profiles pass positive/negative tests on certified isolated workers across the advertised OS matrix.
- [ ] Sandbox trust boundaries certified on production-class hosts (dedicated worker VM/host, resource and egress enforcement).
- [ ] Model adapter works with real Meta key, structured output/tool calling and budget/cancel behavior, measured on the live account.
- [ ] GitHub/GitLab token management, signed webhook verification, provider rate/revocation tests pass live.
- [ ] Auth, admin bootstrap, MFA posture and cross-repo RBAC including Telegram pass security tests on the certified deployment.
- [ ] Notification redaction, delivery retry, dedup, callback web confirmation pass with real test destinations (Telegram/email/Slack/Discord/outgoing webhook), including consent, opt-out and retry/replay safety.
- [ ] Queue crash recovery, outbox, leases, lost callbacks, duplicate publisher reconcile and upgrades verified on the certified topology, including backup/restore drills.
- [ ] One-command signed install, upgrade, rollback, doctor, backup + restore tested on each **advertised** OS profile, with the HSM signing ceremony (`U34`/`U36`).
- [ ] UI passes browser/visual/accessibility certification on the published support matrix; state/error/permissions and safe artifact display validated per browser.
- [ ] Every P0 feature has requirement→API/UI→test→evidence trace on certified builds; optional integrations have explicit enable/disable behavior and support declarations.
- [ ] Observability: correlation, metrics, alerts, SLO measurements and on-call runbook tested in production-like operation.
- [ ] SBOM, dependency/container scanning, pinned images, signed release (HSM), secret-leak checks and independent audit (`P5`) completed.
- [ ] User docs/CLI/support matrix/known limitations and data transfer disclosures published for the certified scope.
- [ ] Owner signed dated `PRODUCTION_READY` checklist with links to test/attack/recovery evidence.

## Release record template
`version`, `git_sha`, `build_provenance`, `supported_os`, `runtime_profiles`, `provider_versions`, `test_suite_results`, `attack_fixture_results`, `backup_restore_drill`, `SLO_measurements`, `known_limitations`, `owner_signoff`. No blanket production claims outside tested matrix.

## Change and vulnerability management
Every release has changelog, migration plan, vulnerability response channel, rollback safety notes and updated release signature/digest. `BETA` status for `v0.1.0` does not imply `v1.0.0` production certification; production status requires the Wave 6 gates above.


[← Specification index](00_INDEX.md) · [Decisions](20_DECISIONS_ADR.md) · [Traceability](38_REQUIREMENTS_TRACEABILITY.md)
