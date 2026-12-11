# Supported, limited and unsupported execution profiles

**v1.1.0 RC reconciliation (S8, PAND-44; supersedes the Stage 6 `ADR-054` banner):** rows promoted to `VERIFIED_LINUX_CI` below carry exact tested patch versions and stage-PR evidence through `S7C` (including three-browser Playwright certification). Every other row remains target support or `EXTERNAL_GATE — NOT RUN IN CI`. Actual shipped matrix is established through test evidence in [33](33_RELEASE_EVIDENCE_LEDGER.md).

| Dimension | Target supported in first production scope | Limitations |
|---|---|---|
| Source provider | GitHub.com Actions, GitLab.com CI, selected certified self-managed GitLab | enterprise self-hosted versions require explicit testing |
| Repository visibility | public/private when integration permitted | private source outbound to Meta requires explicit consent |
| Runner platform | Linux x86_64 and certified ARM64 as verified | macOS/Windows CI runner fidelity not guaranteed |
| Python | pinned supported Python + pytest | arbitrary pyenv/Poetry/plugin version must be tested |
| Node.js | pinned Node + Jest/Vitest with lockfile | browser/Playwright-heavy suites may need declared profile |
| CI configuration | standard GitHub/GitLab YAML metadata | actions relying on privileged cloud/physical hardware unsupported |
| Sandbox | signed/tested OCI runtime, dedicated host/VM for untrusted repos | desktop single-host trusted-use only with warning |
| Installer | tested Linux distributions, macOS versions, Windows/WSL2 versions | exact version/hardware list based on QA; Docker installation may require permission/restart |
| Frontend | React 19 + Vite + TypeScript + pinned Astryx version, evergreen browsers tested | desktop first; browser versions certified through release tests |
| Agent backend | Meta Model API Muse Spark by capability check; Wonder optional | model access/limits must be verified per account |
| Event delivery | polling on local, webhooks on public HTTPS server, reconcile | no true realtime local without relay/public ingress |
| External integrations | GitHub/GitLab + in-app/Telegram; email/Slack/Discord/webhook adapters | each additional channel declared supported after contract tests |
| Multi-user | workspace/repo RBAC | SSO/enterprise directory optional based on test |

## Unsupported explicit examples
- macOS/Windows-specific compiled runners, GPUs, privileged Docker-in-Docker, Kubernetes cluster mutation, secret-backed production deployments, hardware-in-the-loop, auto-merge, arbitrary legacy CI systems. These may be future adapters only and must return an intelligible `unsupported` or `needs_human` status.

## Capability declaration mechanism
Installer scans OS prerequisites; provider integration uses live permissions/capability check; CI run maps to exact runner profile. UI displays `supported`, `partial`, `unsupported` with reasons and remediation. Production claims MUST be scoped by actual tests and signed release notes.

## P2 candidate certification rows (ADR-036 PROPOSED)
Rows are **CERTIFIED only where marked `VERIFIED_LINUX_CI`** with exact tested patch versions/digests and dates; all other rows remain CANDIDATE / NOT RUN or `EXTERNAL_GATE`. Rows select a bounded initial QA envelope, not permission to omit Windows/macOS installer or GitLab support. An unresolved required row blocks that profile's support claim.

| Profile ID | Candidate envelope | Topology / execution | Must pass |
|---|---|---|---|
| CERT-LINUX | `VERIFIED_LINUX_CI`: GitHub Actions `ubuntu-24.04` x86_64 (`PAND-28` slices S2A–S8, PRs #14–#29; Python `3.12.16`, Node `22.22.1`, PostgreSQL `16-bookworm`, real Redis 7, Docker installer rehearsal) | local trusted-use or server control + separate hostile worker VM | R-05,R-09,R-10,R-13 (Linux scope) |
| CERT-WINDOWS | Windows11 x86_64 with supported WSL2/virtualization + Linux runtime; exact OS build/runtime TBD | local control in Linux environment; isolated/remote worker; reboot/admin may be needed | R-05,R-09,R-10 |
| CERT-MACOS | macOS15+ Apple Silicon candidate; exact OS/runtime TBD | local VM-based Linux environment; ARM64 jobs only with certified image/profile; remote x86 worker otherwise | R-05,R-09,R-10 |
| CERT-DISTRIBUTED | `VERIFIED_LINUX_CI` (Linux topology scope): TLS 1.3 mTLS workers with pinned CA fail-closed enrollment, PostgreSQL `16-bookworm` with dual `red2pr_admin`/`red2pr_app` roles (S6A), real Redis 7 via secret files, local encrypted artifact store + SigV4 S3 test server | worker topology only; no implied multi-node HA database | R-05,R-07,R-10,R-13 (Linux scope) |
| CERT-PYTHON | `VERIFIED_LINUX_CI`: CPython `3.12.16` + `uv 0.13.13`, frozen `uv.lock`, sharded pytest green in CI on real Redis 7 (S7B; 737 passed locally in S8) | no arbitrary secret-backed services or privileged hooks | R-05,R-12 |
| CERT-NODE | `VERIFIED_LINUX_CI`: Node `22.22.1` + pnpm `9.15.9`, frozen lockfiles; Vitest `4.1.12` suites green in CI (product backend remains Python) | Node frontend build minimum per Vite; product backend remains Python | R-05,R-11,R-12 |
| CERT-GITHUB | GitHub.com Actions, App API candidate2026-03-10 | webhook + polling; GHES unclaimed unless separate certificate | R-02 |
| CERT-GITLAB | GitLab.com plus self-managed candidate19.1 signed mode; selected legacy17.4+ row only after explicit compatibility tests | exact server release/edition/token-role recorded; no blanket>= support | R-03 |
| CERT-UI | `VERIFIED_LINUX_CI`: React 19 + Astryx `0.7.4` (ADR-040), Playwright `@playwright/test` `1.65.2` on Chromium/Firefox/WebKit, Light/Dark at 1280px/768px/320px + 200% zoom, zero critical/serious WCAG 2.2 AA violations (S7C, PR #28; all 21 screens). Physical-device certification remains `EXTERNAL_GATE` | desktop and mobile viewport; keyboard/screen reader/dark-light | R-11 |
| CERT-META | Spark1.3 public-doc candidate; Wonder1.0 optional capability | actual region/account/limits/terms must be verified with authorized key | R-04,R-12 |
| CERT-NOTIFY | Telegram Bot API10.3 docs; SMTP server,Slack webhook,Discord webhook API versions captured during test; Red2PR webhookv1 | each adapter real consented test destination | R-08 |

Browser/runtime latest release is not automatically certified. Unsupported major upgrades show unsupported/degraded until regression tests; dependency compatibility checked before install. Candidate macOS15+ and GitLab17.4+ are evaluation ranges, not a promise every later version works. Hardware targets are [37](37_NFR_AND_RECOVERY.md); exact minima remain ADR-022 verification tasks.


[← Specification index](00_INDEX.md) · [Decisions](20_DECISIONS_ADR.md) · [Traceability](38_REQUIREMENTS_TRACEABILITY.md)
