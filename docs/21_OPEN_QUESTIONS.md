# Open questions, assumed defaults, vendor constraints

> **v1.1.0 Standard Release reconciliation (ADR-062, PAND-149):** Open external items (live accounts, physical hosts, long-duration observation, HSM ceremony, external audit) remain `EXTERNAL_GATE — NOT RUN IN CI` as Enterprise gates in `docs/33` with no recorded exceptions; all Linux-verifiable items are verified for the Standard tier. Current verified state is consolidated in [33](33_RELEASE_EVIDENCE_LEDGER.md), [24](24_RELEASE_READINESS.md), and [38](38_REQUIREMENTS_TRACEABILITY.md); historical design text below is preserved except where S8 corrected stale version or status claims.

| ID | Open issue | Safe interim assumption | How to resolve before implementation/release |
|---|---|---|---|
| OQ-01 | Meta API account has Muse Spark/Wonder availability, tool/JSON support and limits? | Spark primary; feature probe, no Wonder guarantee | live access check + official docs; record model IDs |
| OQ-02 | GitHub App permissions to edit workflow YAML, forks and visibility? | workflow file edits protected, reviewed only | GitHub permission reference + integration test |
| OQ-03 | GitLab signing token, project/group-level API version differences? | verify per supported GitLab version | supported GitLab test matrix and API doc |
| OQ-04 | Docker Desktop licensing/WSL2/reboot requirement? | installer warns and guides | OS/enterprise policy evaluation and tests |
| OQ-05 | Final Linux/macOS/Windows versions and RAM footprint? | do not advertise broad matrix | performance benchmark, QA hardware |
| OQ-06 | Default isolation for remote multi-tenant customer repos? | **DESIGN RESOLVED by ADR-039/ADR-034:** untrusted jobs require an eligible isolated worker and exact trust-domain match; U33 still owns host certification and support claims | deterministic scheduler/attestation tests in U30; independent runtime certification in U33 |
| OQ-07 | Required GDPR/privacy region and Meta inference retention? | explicit owner consent per repo | provider terms, privacy counsel if selling B2B |
| OQ-08 | Telegram bot per instance vs shared SaaS bot? | per-instance operator-managed bot | licensing/support/secure identity design |
| OQ-09 | Public relay availability/business model? | **RESOLVED by ADR-049:** optional customer-operated relay only; disabled by default; no Red2PR-operated multi-tenant relay in v1.0.0 | Accepted by Owner on 2026-11-01 under CR-007 |
| OQ-10 | Formal SLO/support contract? | none until benchmark | production measurement and owner decisions |
| OQ-11 | Product license, third-party obligations, use of pre-existing code? | **LICENSE RESOLVED by ADR-052 (`Apache-2.0`):** root `LICENSE` added; `.agents/agent-skills.LICENSE` MIT attribution preserved | Adopted under explicit owner delegation on 2026-11-04; custom domain/trademark tracked for `v1.0.0` |
| OQ-12 | Hackathon rules/eligibility/new code requirements? | do not assume prior work allowed or all features required | read current Official Rules, record accepted terms |
| OQ-13 | Multi-workspace/OIDC/SAML product tiering? | **RESOLVED:** multi-workspace per instance (ADR-030); OIDC Authorization Code + PKCE `[P1]` (ADR-046..048); local auth remains `P0`; SAML is not in `v0.1.0` scope | Owner approvals 2026-10-27/31; live IdP certification remains Wave 6 |
| OQ-14 | Require public accessibility for judge demo vs video? | prepare safely accessible demo test repo | submission portal and participant guide official text |
| OQ-15 | Fixed default repair budget/file/line limits? | bounded configurable defaults, not calibrated | trial corpus and stress metrics |
| OQ-16 | Model fallback policy for outage and non-Meta providers? | no silent cross-provider fallback | explicit tenant opt-in/security consent |
| OQ-17 | Worker host provisioning UX across three OS? | local trusted + server isolated profile | QA lab and security docs |
| OQ-18 | Retention/backup and artifact quotas? | safe bounded defaults, user policy | cost/security/business needs |
| OQ-19 | Astryx Beta compatibility, React 19 peer deps and TS imports? | pin tested Astryx release and wrapper API | run official Vite example + a11y/browser suites; record version |
| OQ-20 | Does Astryx CLI init alter root AGENTS.md? | never permit overwrite without merge-review | test in disposable working tree, preserve operating contract |
| OQ-21 | Candidate production v1.0.0 scope and support tiers after product audit? | P0 release required, P1 implemented only if verified; explicit gating | owner signs revised catalog and release matrix |
| OQ-22 | Exact public U30 MCP transport, tool schemas, scopes, and migration revision after the planned `0016` collision? | **RESOLVED by ADR-050 (`CR-008`):** MCP `2025-11-25`, five named scoped tools, disabled-by-default W-10, and Alembic `0025` after `0024` | Owner approved 2026-11-01; enablement remains explicit W-10 configuration |

## Risk register (initial priority)
| Severity | Risk | Mitigation design | Status |
|---|---|---|---|
| Critical | Untrusted repo escapes sandbox | dedicated worker VM, deny sensitive network/creds, adversarial tests | locally verified (adversarial/boundary suites); live host certification in `U33` pending |
| Critical | False verified patch / test tampering | deterministic verifier, immutable evidence, negative tests | locally verified (verifier + negative tests, `IG-06`) |
| Critical | Provider write tokens leak to agent/worker | broker+publisher boundary, secrets canary | locally verified (secret-broker canaries; Compose worker secret isolation, Slice 4) |
| High | webhook duplicates create duplicate PRs | intents, stable branch marker, reconcile after timeout | locally verified (idempotency/publisher suites) |
| High | API/regulatory changes break integrations | adapter contracts + official references + compatibility tests | partially verified (contract/fixtures); live provider E2E pending Wave 6 |
| High | self-host installer modifies host unexpectedly | dry-run, signatures, consent, upgrade/restore drills | locally verified dry-runs; signed live install deferred to `v1.0.0` (`U34`/`U36`) |
| High | huge model/worker costs | budget per repo/session, rate limit, alert | locally verified (atomic budget ledger + rate limits) |
| Medium | Telegram command impersonation | short-lived web approval with RBAC | locally verified (web-confirmed intents); live bot certification pending |
| Medium | Dashboard misreports successful repairs | separated local/remote statuses and denominators | locally verified (status separation in UI/API tests) |

Mitigations above are implemented and locally verified for `U01`–`U30` unless noted. Live/multi-OS certification remains Wave 6 (`U31`–`U36`) work and is not claimed by `v0.1.0`.

## P2 disposition — 2026-10-27
Original table is historical question inventory. Status below resolves it; unknown vendor facts are not owner-choice questions.

| Item | Current disposition | Resolution owner / evidence |
|---|---|---|
| OQ-13 tenancy/SSO | **RESOLVED:** multi-workspace1.0.0, ADR-030; OIDC Authorization Code + PKCE (`S256`) as `IAM-03` `[P1]`, ADR-046 | explicit owner approval on 2026-10-31; local authentication and invitations remain `P0` |
| Baseline publication | **RESOLVED:** no publication if no confirmed baseline, ADR-031 | explicit owner answer; no policy/human override |
| Security severity | **RESOLVED:** Critical closed, High exception time-bound+mitigation, ADR-032 | explicit owner answer; proposed maximum30days not yet accepted |
| OQ-01/02/03/19/20 | **VERIFIABLE, PARTIAL:** official public sources read; Astryx pinned props inspected | exact account/version/runtime/export/CLI effect requires later authorized tests; [22](22_OFFICIAL_REFERENCES.md) |
| OQ-04/05/17 | **VERIFIABLE:** candidate matrix and prerequisites documented, no machine certifications | OS lab, performance+runtime/license checks; R-05/R-09 |
| OQ-06 | **RESOLVED (design) / LOCALLY VERIFIED:** hostile worker separation mandatory (ADR-034, promoted by ADR-039); scheduler/attestation verified in `U30` | live host certification remains `U33` (Wave 6) |
| OQ-07/11 | **RESOLVED (license) / OWNER CONTEXT (privacy):** license is `Apache-2.0` (ADR-052, root `LICENSE`); per-repo outbound inference consent implemented | customer regions/data classes and B2B privacy terms remain owner/legal decisions for commercial release |
| OQ-08 | **PROPOSED:** per-instance operator bot; no shared SaaS bot assumed | owner approve contract; Telegram docs do not decide commercial tenancy |
| OQ-09 | **RESOLVED:** customer-operated relay only; disabled by default; no Red2PR-operated multi-tenant relay (ADR-049) | owner approval 2026-11-01 (CR-007); implemented in `U29` |
| OQ-10/15/18 | **OWNER REVIEW + MEASUREMENT:** numerical defaults proposed in doc37 | calibrate benchmark; contractual SLA never inferred |
| OQ-12/14 | **OWNER CONTEXT:** exact hackathon/event unspecified; outside B2B readiness gates | identify event only if submission still wanted; cannot search unnamed rules |
| OQ-16 | **PROPOSED:** no silent vendor switch; optional verified model profile | source/cost/consent tests; no new vendor without owner scope |
| OQ-21 | **RESOLVED:** specification and master plan approved (ADR-039); `U01`–`U30` implemented and locally verified; `U31`–`U36` deferred to `v1.0.0` | stable `v0.1.0` sign-off pending Slice 7; Wave 6 scope unchanged |

### Resolved since P2
ADR-034 (identity/isolation), ADR-035 (durable control plane/evidence trust) and ADR-036 (operating envelope) were promoted to the accepted baseline by ADR-039 on 2026-10-27 and implemented in `U01`–`U30` under continuous verification. ADR-024 relay was resolved by ADR-049 (customer-operated only) and the ADR-021 software license by ADR-052 (`Apache-2.0`). ADR-037 (private integration endpoints and outbound consent) is implemented via the DNS-pinning egress client and step-up endpoint registrations, and ADR-051 (LiteLLM pricing catalog) is implemented in the model/budget slice; both are locally verified, with live certification deferred to Wave 6. No silent substitution occurred; each resolution is recorded in [20_DECISIONS_ADR.md](20_DECISIONS_ADR.md).

### Decisions and measurements genuinely remaining
1. **Measured minima and calibration (ADR-022, OQ-05/10/15/18):** exact RAM/CPU/OS minima, SLOs, budget/file/line defaults and retention quotas stay targets until benchmarked on QA hardware. Contractual SLAs are never inferred from targets.
2. **Live account verification (OQ-01/02/03):** Meta model availability/limits, GitHub App workflow-edit permissions and GitLab version differences require authorized live checks; fixture verification in `v0.1.0` does not replace them.
3. **`v1.0.0` release identity (ADR-021 remainder):** custom domain, trademark clearance and the production HSM release-signing ceremony remain Wave 6 (`U34`/`U36`) work. `v0.1.0` ships Source Quickstart + GHCR Compose with the signed installer explicitly deferred.
4. **Commercial context (OQ-07/08/12/14):** target customer regions/data classes, bot tenancy/commercial model and any event-submission terms still need owner/legal input where the owner chooses to pursue them.

### `v1.0.0` reconciliation — 2026-12-10 (Stage 6, `ADR-054`)
Linux/CI-verifiable rows are promoted to `VERIFIED_LINUX_CI` with exact patches; everything requiring live accounts or physical hardware stays `EXTERNAL_GATE — NOT RUN IN CI` (see [24](24_RELEASE_READINESS.md) and [33](33_RELEASE_EVIDENCE_LEDGER.md)):

| Row | v1.0.0 disposition | Exact tested versions / evidence |
|---|---|---|
| Linux x86_64 + Docker/Compose (OQ-04/05/17, CERT-LINUX) | `VERIFIED_LINUX_CI` | GitHub Actions `ubuntu-latest`; installer rehearsal + six CI jobs green, Stages 1–6 (PRs #8–#12, merge commits in docs/24) |
| Python profile (CERT-PYTHON) | `VERIFIED_LINUX_CI` | CPython `3.12.16`, `uv 0.13.13`, frozen `uv.lock` |
| Node profile (CERT-NODE) | `VERIFIED_LINUX_CI` | Node `22.22.1`, pnpm `9.15.9`, frozen lockfiles (root + website) |
| Chromium browser/WCAG (OQ-19, CERT-UI) | `VERIFIED_LINUX_CI` (Chromium scope) | Playwright `@playwright/test` `1.66.0`, axe-core `4.14.0`; Light/Dark, desktop + 320px, zero critical/serious violations (PR #9) |
| Sandbox/host + DR/NFR (OQ-06/10/15/18) | `VERIFIED_LINUX_CI` (Linux scope) | Docker confinement + DR rehearsal (PR #11); measured baseline `docs/evidence/nfr-baseline-v1.0.0-linux.json` (PG `16.2`, generated 2026-12-10) |
| Live GitHub/GitLab/Meta accounts (OQ-01/02/03) | `EXTERNAL_GATE — NOT RUN IN CI` | Fixture/adapter paths verified only; live runs remain R-02/R-03/R-04 |
| Live notification sinks (OQ-08) | `EXTERNAL_GATE — NOT RUN IN CI` | Fixture destinations only; live run remains R-08 |
| Physical macOS/Windows (OQ-04/05) | `EXTERNAL_GATE — NOT RUN IN CI` | No lab hosts used; remains R-09 |
| 30-day uptime, physical HSM ceremony, external P5 audit | `EXTERNAL_GATE — NOT RUN IN CI` | Runbooks verified as documentation (Stage 5); ceremonies/audit not run |

These items block only their affected `v1.0.0` certification claims. They do not block the `v0.1.0` early-adopter scope defined in [24_RELEASE_READINESS.md](24_RELEASE_READINESS.md), and no item may be silently treated as resolved.

### `v1.1.0` reconciliation — 2026-12-11 (S9 corrective track, `PAND-45`/`PAND-49`)

The `v1.1.0` Standard Release (`PAND-28` through `G4`) carries the same OQ dispositions forward, re-verified adversarially at final acceptance (`S9`): Linux/Docker/CI/Playwright-verifiable rows are `VERIFIED_LINUX_CI` on the exact merged RC SHA; every remainder requiring live accounts, physical hardware, long-duration observation, or ceremonies stays `EXTERNAL_GATE — NOT RUN IN CI` as Enterprise gates in [33](33_RELEASE_EVIDENCE_LEDGER.md) under ADR-062 (R-02/R-03/R-04/R-05/R-06/R-08/R-09/R-10/R-11/R-12/R-14 `EXTERNAL_GATE`, R-13 `FAIL`; zero recorded exceptions — the auditor's 30-day exception enforcement is preserved by synthetic-fixture tests). The `v1.1.0` Standard Release tag remains held for the Owner tag action; no OQ above is silently treated as resolved by the Standard Release, and the commercial/context items (OQ-07/08/12/14) remain owner/legal decisions unchanged from the `v1.0.0` reconciliation.


[← Specification index](00_INDEX.md) · [Decisions](20_DECISIONS_ADR.md) · [Traceability](38_REQUIREMENTS_TRACEABILITY.md)
