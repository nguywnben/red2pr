# Changelog

All notable changes to Red2PR are documented in this file.

This project follows [Semantic Versioning 2.0.0](https://semver.org/):
- **`v0.1.0-beta.x`**: Early-access beta releases (implemented `U01`–`U30` core platform, UI/UX console, and local/fixture verification; Wave 6 production certification deferred).
- **`v0.1.0`**: Initial stable early-adopter milestone.
- **`v1.0.0`**: GA-track release on the Wave 6 (`U31`–`U36`) base (`ADR-054`); Linux/Docker/CI/Playwright gates verified, external enterprise gates labeled `EXTERNAL_GATE` in `docs/24`/`docs/33`, tag pending owner sign-off.

> *Note:* Canonical REST API and JSON Schema contracts (`contracts/openapi/openapi.v1.json`) carry specification version `1.0.0`, now aligned with the `1.0.0` package distribution version.

---

## [1.0.0] - 2026-12-10 *(GA Track — Tag Pending Owner Sign-Off)*

Distribution version promoted from `0.1.0` to `1.0.0` (`ADR-054`, Stage 6 / PAND-27) on the
Wave 6 base delivered by Stages 1–5. This entry is prepared before the human-gated
`v1.0.0` tag push: no `1.0.0` GHCR images or GitHub Release assets exist until the owner
approves the tag and `release.yml` publishes from it. Frozen Alembic migrations
`0001`–`0025` are unchanged (`compatible_min_app_version='0.1.0'`).

### Added
- **Worker mTLS enrollment hardening (Stage 1):** enrollment fails closed without a pinned `RED2PR_WORKER_CA` (system-root fallback removed), Compose workers mount the CA read-only with a persistent state volume and zero database/master-key secrets, and website lint plus exact toolchain pins run in CI.
- **Browser E2E & WCAG 2.2 AA certification (Stage 2):** Playwright live-stack and journey suites over real Chromium in Light/Dark at desktop and 320px with zero critical/serious axe violations, wired in as a mandatory CI job.
- **Installer lifecycle (Stage 3):** explicit Ed25519-default / Cosign-opt-in verification (no silent fallback), `--upgrade` from `v0.1.0` with data preservation, schema-guarded `--rollback`, data-preserving `--uninstall` with confined `--purge`, and a containerized rehearsal job.
- **Resilience & NFR calibration (Stage 4):** backup/restore DR rehearsal with recovery-epoch and maintenance fencing, crash/Redis-wipe/lease-expiry recovery, sandbox/egress/mTLS regression suites, and a reproducible benchmark harness with a measured Linux baseline (`docs/evidence/nfr-baseline-v1.0.0-linux.json`).
- **Signed release pipeline (Stage 5):** job-scoped OIDC/attestation permissions, pre-push container smoke, keyless Cosign container/blob signing, `release-manifest.json` generation, SLSA provenance, and the offline Ed25519/HSM ceremony runbook.

### Changed
- **Version promotion (Stage 6):** all Python/JS workspace manifests and runtime version derivation (`importlib.metadata.version` with `1.0.0` fallback) report `1.0.0`; governance docs (`docs/24`, `docs/33`, `docs/21`, `docs/23`, `docs/27`), `README.md`, release notes, and `website/` reconciled (`ADR-054`).

### Known Limitations in `1.0.0` (pre-tag)
- **Tag-gated publication:** `v1.0.0` tag, GHCR `:1.0.0` images, signed release artifacts, and Cosign signatures publish only when the owner pushes the tag; until then install from source (`main`) or the published `v0.1.0` images.
- **External gates not run:** live GitHub/GitLab accounts (`R-02`/`R-03`), live Meta Muse spend (`R-04`), live notification sinks (`R-08`), physical macOS/Windows hosts (`R-09`), 30-day uptime (`NFR-09`), physical HSM ceremony, and the external `P5` audit (`R-14`) remain `EXTERNAL_GATE — NOT RUN IN CI` (see `docs/24`/`docs/33`).

---

## [0.1.0] - 2026-12-10 *(Initial Stable Early-Adopter Release)*

The first stable early-adopter release. It carries the same implemented
`U01`–`U30` core platform, 21-screen console, and provider integrations as
`0.1.0-beta.1`, stabilized through the `v0.1.0` track (Slices 1–7) without
renumbering any frozen unit. Wave 6 (`U31`–`U36`) and `v1.0.0` production
certification remain deferred; see *Known Limitations* below.

### Added
- **Mandatory PR/`main` CI quality gate** (`.github/workflows/ci.yml`): lock check, ruff, strict mypy, import-linter contracts, pytest, frontend build/typecheck/lint/test, OpenAPI parity, quickstart smoke, and website build on every change.
- **Control-plane mTLS worker listener on port `8443`** (TLS 1.3, `MtlsH11Protocol` + `WorkerCertificateAuthority`): `/internal/v1` is no longer reachable over plaintext HTTP `8080` when the listener is active, and the Compose `worker` (Z3) no longer receives control-plane database credentials.
- **Pre-publish release verification gate** (`.github/workflows/release.yml`): lock check, lint, and the full test suite must pass before any GHCR image or GitHub Release asset is published.
- **CycloneDX SBOMs** (`sbom-red2pr-control-<version>.cdx.json`, `sbom-red2pr-worker-<version>.cdx.json`) generated from the frozen `uv.lock`, attached to the release and covered by `SHA256SUMS.txt`; GHCR pushes carry buildx SBOM attestations.

### Changed
- **Deterministic container builds:** `deploy/docker/control-plane.Dockerfile` and `deploy/docker/worker-supervisor.Dockerfile` now install exact versions and hashes from the committed `uv.lock` (`uv sync --frozen --no-dev --no-editable` with pinned uv `0.13.13`). The previous unpinned `pip install -e` editable installs are gone.
- **Repository hygiene:** repaired `uv.lock`, restored executable bits on operator scripts, fixed clock-injection and Unix-socket test bugs (full Python suite green), cleared formatting/strict-typing debt, aligned the Astryx doctor invocation, and reconciled governance/status docs with shipped code (`ADR-053`).

### Known Limitations in `0.1.0`
- **Signed offline installer deferred:** `deploy/install/install.sh` and offline HSM release signing are **not** part of `v0.1.0`. No signed `release-manifest.json` is published for this release; both are deferred to `v1.0.0` (`U34`/`U36`). Install `v0.1.0` via the Source Quickstart or the GHCR Docker Compose images.
- **Not `v1.0.0` production-certified:** Wave 6 (`U31`–`U36`: benchmark calibration, Chaos/DR drills, live multi-OS isolation host certification, HSM key ceremony, and `P5` independent audit) remains deferred to the `v1.0.0` track.

---

## [0.1.0-beta.1] - 2026-11-04 *(Early-Access Beta Pre-Release)*

### Added
- **Foundations, Identity & Multi-Tenant Governance (`U01`–`U09`):**
  - Canonical Pydantic v2 contracts (`packages/py-contracts`, `S-01`–`S-22`), OpenAPI 3.1 export (`openapi.v1.json`), and generated TypeScript client (`@red2pr/ts-client`).
  - PostgreSQL 16 schema (`0001`–`0025`) with `FORCE ROW LEVEL SECURITY` (`red2pr_app` role), transactional outbox, idempotency tombstones (`ADR-044`), and SHA-256 hash-chained audit logs.
  - Local authentication, TOTP MFA + recovery codes, fresh step-up verification, workspace RBAC (`admin`, `maintainer`, `reviewer`, `viewer`, `auditor`), break-glass owner grants, and PKCE (`S256`) OIDC federation (`ADR-046`–`ADR-048`).
  - `Z2` `SecretBroker` (`AES-256-GCM` envelope encryption with key rotation) and `ADR-037` SSRF-hardened outbound egress policy engine.
- **Source Integrations, Triage & Isolated Reproduction (`U10`–`U15`):**
  - GitHub App and GitLab (`16.11+`) adapters supporting webhook signature verification, resumable 60-second local polling, missed-event reconciliation, and optional customer-operated webhook relays (`ADR-049`).
  - Repository catalog with `Monitor`, `Approval`, and `Auto-Repair` modes, immutable policy revisions, dry-run policy simulator, and `SEC-031` CI workflow hazard scanning.
  - Encrypted artifact store (`LocalEncryptedArtifactStore` and SigV4 `S3CompatibleArtifactStore`, `ADR-041`), redacted CI job log chunking (`redaction-v1`), and flaky-history tracking.
  - Zero-control-import `Z3` `red2pr-worker` supervisor (`oci_rootless`, `gvisor`, `microvm` profiles) with mTLS lease fencing and Sandbox A/B baseline reproduction.
- **Meta Muse Reasoning, Deterministic Proof & Draft PR Publishing (`U16`–`U21`):**
  - Multi-stage diagnosis and bounded patch synthesis integrating allowlisted Meta chat models (`meta/muse-spark-1.3`, `meta/muse-wonder-1.0`) with outbound repository consent, optional consented model fallback, atomic session + daily USD token budgets, and LiteLLM model-price catalog caching (`ADR-051`).
  - Deterministic verifier (`V-01`–`V-07`) enforcing baseline red reproduction, patched green target + broader suite runs, static checks, protected-path/diff limits, anti-test-weakening guards, and Ed25519-signed `EvidenceManifestV1` (`ADR-043`).
  - Human-in-the-loop approval service, idempotent Draft PR/MR publisher saga (never auto-merging), and exact-SHA remote CI check reconciliation (`V-08`, `ADR-042`).
- **Web Console, Multi-Channel Operations & Quick Start (`U22`–`U30` + UX Rebuild & Polish):**
  - Complete 21-screen React 19 + TypeScript + Vite + Meta Astryx (`0.7.4`) Neutral-theme web console (`UI-S01`–`UI-S21`) with SSE live updates, responsive layouts, Light/Dark themes, and `axe-core` accessibility verification.
  - Optional Telegram bot notifications with web-confirmed approval links, outbound signed webhooks, and read/intent-scoped MCP `2025-11-25` Streamable HTTP adapter (`ADR-050`).
  - Unified `red2pr` operator CLI (`status`, `doctor`, `setup --bootstrap-link`, `logs`, `worker`, `config`, `repair`, `backup`, `restore`, `update`, `uninstall`), signed release manifest validator (`deploy/security/sign_release.py`), Compose stacks, and one-command local source quickstart (`scripts/quickstart.ps1`, `scripts/quickstart.sh`, `scripts/dev_stack.py`).
  - Adopted **Apache License, Version 2.0 (`Apache-2.0`)** (`LICENSE`, `ADR-052`), standalone `red2pr-worker` CLI composition root, hardened non-root (`10001:10001`) multi-stage containerfiles (`deploy/docker/`), and automated GitHub Release + GHCR container publishing (`.github/workflows/release.yml`).

### Fixed
- Stabilized single-origin SPA + FastAPI runtime serving (`red2pr-control`), Windows `SelectorEventLoop` async PostgreSQL compatibility, `ci_run.triage` durable intake, `policy_gate` → `publishing` / `rejected` / `cancelled` state transitions, dedicated per-session budget isolation on retries, and Setup Wizard Phase 6/7 synchronization.

### Known Limitations in `0.1.0-beta.1`
- Wave 6 (`U31`–`U36`: benchmark calibration, Chaos/DR drills, live multi-OS isolation host certification, offline HSM signing key replacement, and `P5` independent audit) is deferred to the `v1.0.0` release track.
