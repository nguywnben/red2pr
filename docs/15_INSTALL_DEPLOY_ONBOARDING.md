# One-command install, local/server deployment, first-run setup

> **v1.1.0 RC reconciliation (S8, PAND-44):** Installer lifecycle, dual-mode verification, and manifest generation are Linux-rehearsal-verified (`S6B`); the published `v1.0.0` manifest defects are corrected here, while the physical HSM ceremony remains `EXTERNAL_GATE`. Current verified state is consolidated in [33](33_RELEASE_EVIDENCE_LEDGER.md), [24](24_RELEASE_READINESS.md), and [38](38_REQUIREMENTS_TRACEABILITY.md); historical design text below is preserved except where S8 corrected stale version or status claims.

## Experience contract
User starts **one command** for Linux/macOS or **one command** for Windows; after automated verified setup, installer prints/open URL (e.g. `http://127.0.0.1:4280`) and one-time bootstrap token. UI wizard configures credentials, integration, repo and worker readiness. The one-command promise means a single entrypoint that can request necessary interaction/admin consent/reboot, **not** unconditionally zero-click on unsupported machines.

## Future command shape (DESIGN, not functional URL)
```bash
curl -fsSL https://<red2pr-official-domain>/install.sh | sh
```
```powershell
irm https://<red2pr-official-domain>/install.ps1 | iex
```
**These are illustrative only.** Provide safer downloadable signed installer + pinned version/checksum option; before deployment avoid encouraging executing unknown remote scripts blindly. Installer must verify publisher signature, digest, TLS, version and supply-chain provenance.

## OS-specific prereqs
| OS/profile | Prerequisites and behavior |
|---|---|
| Linux | architecture/OS detection, rootless Docker/Podman if certified, systemd service profile, permissions, disk/net and port preflight |
| macOS | certified Docker/VM runtime; permission and startup checks; GUI browser open; worker trust limitation |
| Windows | PowerShell, WSL2/virtualization/container runtime prereq, possible elevation/restart, resume-capable installer; browser open |
| Headless Linux server | public HTTPS domain + reverse proxy, firewall, webhook host check; print reachable setup URL |
| Distributed | separate worker provisioning, identity/certificates, worker enrollment and network policy |

Auto-installing Docker Desktop or changing virtualization/kernel settings **requires explicit consent and obeys vendor license**. Installer may guide/manual dependency install and resume; no silent admin policy changes. If prereqs unavailable: clear error/report, no half-configured success.

## Install orchestration contract
1. Preflight supported OS/CPU/disk/memory/network/ports/runtime/time and existing instance; show intended changes and license caveats.
2. Download pinned/signed release manifest, verify binaries/images (digest/signature), select deployment mode and paths.
3. Create restricted system identity/volumes, generate crypto-random bootstrap secret, master key workflow and secure storage. No secrets in command output except one-time token with warning.
4. Provision API, UI, PostgreSQL, queue, artifact store, publisher, workers depending on mode.
5. Apply DB migrations transactionally/with backup and readiness checks; if failure return actionable state and repair/uninstall behavior.
6. Health checks, print local/service URL, bootstrap expiration and command `red2pr doctor`; open browser if interactive desktop.
7. Record deployment manifest, version and system service registration; installer can rerun idempotently without overwriting data.

## Setup Wizard state machine
`UNINITIALIZED -> OWNER_CREATED -> DEPLOYMENT_SET -> MODEL_CONFIGURED_OR_SKIPPED -> SOURCE_INTEGRATED_OR_SKIPPED -> REPO_CONFIGURED -> WORKER_READY_OR_DEGRADED -> READY_FOR_MONITORING -> READY_FOR_REPAIR (only if full checks pass)`.
- Wizard first stage uses expiring bootstrap token and local binding or explicit secure remote restricted setup; prevents takeover if interface accidentally public.
- HTTPS server configuration + cert validation where possible; no plaintext admin credentials over remote HTTP.
- AI model keys via secure UI and a minimal connectivity request with budget notice; metadata from verified provider capabilities.
- GitHub App registration/installation or GitLab project integration and permissions verification, repo selection and policy defaults.
- Telegram setup is optional, bot can use long polling or webhook based on deployment profile.
- Worker security self-test and isolated test repo; `auto_repair` cannot activate unless worker passes.
- Final readiness dashboard highlights skipped or failed components and exact remedial actions.

## Deployment/network constraints
Local browser `localhost` is accessible only on installing machine. Remote server URL needs DNS/reverse proxy/TLS and firewall; public GitHub webhooks cannot target localhost. Local default provider **polling**; server **webhook plus reconciliation**; optional opt-in relay, never secret implicit cloud dependency.

## Installer idempotency/upgrade/uninstall
- Existing DB/volumes preserved by default; show diff and safe reconfigure.
- Update: verify release → backup & preflight → drain queue → schema compatibility → replace images → ready checks → rollback when compatible.
- Uninstall: stop services; separately choose data retention/purge; revoke external connections only with confirmation, clear list of remaining resources.
- `doctor`: fix recommendations, no silent destruction.

## Installer acceptance
Fresh + upgrade + rerun + interrupted + disk-full + insufficient memory + no Docker/WSL + occupied port + expired bootstrap + HTTPS misconfiguration + restore on each certified OS. Release cannot claim one-command support for an untested OS/configuration.

## OS certification lab: self-driving lifecycle (PAND-60)

`deploy/cert_lab/run_os_cert_suite.py` certifies a clean lab host/VM per profile (`ubuntu2404`, `win11-wsl2`, `macos15-arm64`, `distributed-linux`). `--dry-run` is the harness self-test and reports the planned lifecycle without executing it. Live runs require the owner approval ticket in `RED2PR_CERT_LAB_APPROVAL_ID` (the value is never written to the report; only `approval_present` is) plus `--execute-install`, which runs the C2 published-upgrade lifecycle driver (`apps/cli/tests/published_upgrade_rehearsal.sh`, ADR-060) on the target host itself — no operator-supplied install command:

- Linux profiles run the driver directly under `bash` (a prebuilt candidate bundle may be forwarded with `--candidate-dir`).
- The Windows variant runs the same driver inside WSL2 (`wsl.exe --exec bash`, driver path mapped with `wslpath`) and requires a Windows host.
- The macOS variant runs the same driver under `bash` on a macOS host after probing its prerequisites (`bash`, `docker`, `cosign`, `uv`, `curl`, `sha256sum`).

Physical-host runs remain owner-gated: a profile/host mismatch or a missing prerequisite is `BLOCKED`, a nonzero driver exit is `FAIL`, and `overall=PASS` requires every step to pass. CI proves the dry-run plan, the approval gate, the physical fail-closed behaviour, and a Linux-container execution against the clearly labelled plumbing fixture driver (`deploy/cert_lab/fixtures/lifecycle-driver-fixture.sh`, recorded as `install_source=explicit-lifecycle-driver`); the real C2 rehearsal itself is proven by the `published-upgrade-rehearsal` CI job. No physical Windows/macOS host result is claimed without an approved run on that host.

## Release verification: Ed25519 default, keyless Cosign opt-in (PAND-26)
Every release ships `release-manifest.json` (schema_version 1: pushed control/worker digests, digest-pinned database/redis/caddy, artifact SHA-256s, minimums). Two independent verification modes exist; there is **no silent fallback between them** — a failed check in one mode never retries the other.

**Default — offline Ed25519** (the mode used when an enterprise operator signs the manifest offline; see the ceremony below). Before any mutation the installer requires the detached signature, pins `deploy/install/trust-root.pub`, rejects revoked keys in `deploy/install/trust-root.revoked`, and validates the strict schema:
```bash
python3 deploy/security/sign_release.py verify \
  --input release-manifest.json --signature release-manifest.sig \
  --trust-root deploy/install/trust-root.pub \
  --revoked-keys deploy/install/trust-root.revoked
./deploy/install/install.sh --verify-only   # default --verify-mode ed25519
```

**Opt-in — keyless Cosign/Sigstore** (the mode the tagged `release.yml` publish job signs with; `id-token: write` exists only on that job). Fulcio binds certificates to the ref the workflow ran from, so a manual `workflow_dispatch` must be started **from the tag ref** — the publish job asserts `github.ref == refs/tags/<tag>` and fails otherwise, because branch-dispatched signatures (`@refs/heads/...`) would be rejected by the identity pin below. Verify manually, or let the installer do it:
```bash
# Manifest blob (bundle shipped next to the release assets)
cosign verify-blob --bundle release-manifest.cosign.bundle.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/nguywnben/red2pr/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$' \
  release-manifest.json
# Container images by immutable digest from the manifest (never a tag)
cosign verify ghcr.io/nguywnben/red2pr-control@sha256:<digest-from-manifest> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/nguywnben/red2pr/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$'
# SLSA provenance recorded by the publish job
gh attestation verify release-manifest.json --repo nguywnben/red2pr
gh attestation verify ghcr.io/nguywnben/red2pr-control@sha256:<digest-from-manifest> --repo nguywnben/red2pr
# Installer, explicit opt-in (requires --cosign-bundle; refuses to fall back to Ed25519)
./deploy/install/install.sh --verify-mode cosign --cosign-bundle release-manifest.cosign.bundle.json --verify-only
```
`key_id` on a keyless manifest is the SHA-256 of the domain-separated string `red2pr-keyless-cosign-v1\0` + the pinned workflow identity above (`deploy/security/sign_release.py:keyless_key_id`), **not** a trust-root hash: Ed25519 mode therefore fails closed on keyless manifests, and Cosign mode takes its authority from the bundle + issuer/identity pin. The same bundle form exists for `SHA256SUMS.txt` (`SHA256SUMS.cosign.bundle.json`).

## Offline Ed25519/HSM signing ceremony and trust-root rotation
For enterprise/air-gapped operators who sign releases themselves instead of using keyless Cosign. The physical ceremony itself is operator-side (an `EXTERNAL_GATE`): CI proves the Ed25519 path with disposable test keys (`apps/cli/tests/test_installer_dry_run.sh`), never with a production key or hardware token.
1. **Generate the key offline** on an air-gapped machine (ideally inside an HSM/PKCS#11 token; export a PKCS#8 PEM only under dual control if the HSM cannot sign directly — `sign_release.py` loads an unencrypted Ed25519 PKCS#8 PEM). Keep the private key offline, `0600`, never in git/CI:
   ```bash
   openssl genpkey -algorithm ED25519 -out release-signing-private.pem
   openssl pkey -in release-signing-private.pem -pubout -out trust-root.pub
   chmod 600 release-signing-private.pem
   ```
2. **Assemble the draft manifest** (same fields `generate_release_manifest.py` emits, without `key_id`), then sign and validate:
   ```bash
   python3 deploy/security/sign_release.py sign \
     --input draft-manifest.json --key release-signing-private.pem \
     --output release-manifest.json --signature release-manifest.sig
   python3 deploy/security/sign_release.py verify \
     --input release-manifest.json --signature release-manifest.sig \
     --trust-root trust-root.pub
   ```
   `sign` stamps `key_id = SHA-256(trust-root.pub bytes)`; canonical JSON output means the signed bytes are exactly what installers verify.
3. **Distribute the trust root with the installer**: commit the new public PEM as `deploy/install/trust-root.pub` in the release that first uses it, and ship `release-manifest.json` + `release-manifest.sig` as release assets. Installers verify against the trust root they were shipped with — a manifest signed by a newer key cannot verify under an older installer until the installer itself is updated through an already-verified channel.
4. **Rotation (planned)**: generate a fresh key pair (step 1), sign the next release with it, ship the new `trust-root.pub` in that release's installer, and only then retire the old key.
5. **Revocation (compromise or retirement, immediate)**: append the old key's `key_id` (SHA-256 of its public PEM) as one hex line to `deploy/install/trust-root.revoked`, ship a new trust root per steps 1–4, and treat every manifest signed by the revoked key as untrusted — already-deployed installers fail closed on it, which is the intended outcome. Rehearse rotation/revocation with disposable keys before using either in production.

## P2 installer and wizard acceptance
“One command” means one verified entrypoint into guided installation, **not** automatic prerequisite installation without privileges/restart. Existing commands are non-executable product sketches; real distribution URL/publisher/license remain ADR-021 OPEN. Before running downloaded installer, released bootstrap must verify signed release manifest using independently shipped trust root, digest, platform/arch and anti-downgrade policy; checksum from same compromised server alone is insufficient.
Linux checks supported distro/arch, systemd or documented user service, cgroups/resource enforcement, virtualization/isolated runtime, storage/network/ports. Windows checks supported build/arch, WSL2/virtualization and Docker Desktop or approved remote worker profile; missing prerequisites lead needs_admin/needs_restart with explicit instructions/checkpoint. macOS checks arch/supported version and Linux VM-backed runtime; native macOS jobs are not implied. Runtime licensing/operator responsibility disclosed. No container/runtime installer run silently; user may choose remote certified worker instead.
Wizard: (1) bootstrap one-use owner, (2) topology/base URL/TLS, (3) storage/backup/recovery key custody, (4) workspace/admin membership, (5) provider connection+selected repo permissions, (6) inference region/data consent/model capability, (7) isolated worker profile and safe validation, (8) repository mode/policy + downstream CI review, (9) notification destinations/consent/test, (10) readiness checklist. Each phase has input validation, durable checkpoint, back/retry, safe draft redaction, explicit not_configured/blocked/unsupported; skip optional channels records disabled. No secret in URL/clipboard logs; bootstrap exposed only loopback or trusted admin HTTPS channel, expires15min TARGET.
Readiness splits ready_monitor (identity/provider ingestion) and ready_repair (consent,model,budget,worker,profile,policy/proof checks). A failed Meta quota probe cannot be presented as installed repair-ready. Reboot/resume validates saved config digest and reauth, never reuses expired bootstrap. Enrollment/bot/model test incurs external action only after operator confirms scope/cost/recipient.


[← Specification index](00_INDEX.md) · [Decisions](20_DECISIONS_ADR.md) · [Traceability](38_REQUIREMENTS_TRACEABILITY.md)
