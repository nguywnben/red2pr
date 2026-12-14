# Security Policy

## Supported Versions

Red2PR distribution version is **`1.1.0`** (Standard Release under `ADR-062`, `ADR-055`); Linux/Docker/CI gates are verified, while multi-OS sandbox host certification, the physical HSM ceremony, and `P5` independent security certification remain `EXTERNAL_GATE — NOT RUN IN CI` (see `docs/24`/`docs/33`). The immutable `v1.0.0` tag is published from `cc05ded`; the `v1.1.0` tag is held pending owner sign-off after final acceptance.

| Version | Security Updates | Notes |
|---|---|---|
| `1.1.0` Standard Release (`main`) | Yes | Standard Release code; GHCR/tag publication held for the Owner tag action. Linux/CI-verified Standard scope only (see `docs/24`); Enterprise gates stay `EXTERNAL_GATE`. |
| `1.0.0` (published `cc05ded`) | Yes | Immutable published release; its manifest defects (`404` artifact URL, no detached signature) are corrected in `1.1.0` — upgrade recommended. |
| `0.1.0` | Security fixes only | Published early-adopter release (`8e59baa`); upgrade to `1.1.0` recommended. |
| `0.1.0-beta.x` | No | Superseded pre-release track. |

## Reporting a Vulnerability

**Do not open public GitHub issues or pull requests containing exploit details, unredacted logs, credentials, or tenant data.**

Please report suspected security vulnerabilities privately via **[GitHub Private Vulnerability Reporting](https://github.com/nguywnben/red2pr/security/advisories/new)** on this repository.

Include, when possible:
- Affected component (`apps/control-plane`, `apps/worker-supervisor`, `apps/web`, `apps/cli`, `packages/py-contracts`, or `deploy/`).
- Trust boundary impacted (`Z1` Control Plane, `Z2` Secret/Inference/Publisher Brokers, or `Z3` Sandbox Worker).
- Exact commit SHA and minimal reproduction steps using synthetic/non-sensitive fixtures.
- Impact assessment (e.g., cross-tenant RLS bypass, secret redaction bypass, SSRF/egress bypass, approval/step-up bypass, or sandbox escape).

## Core Security Invariants

Red2PR enforces the following non-negotiable architectural invariants (detailed in [docs/14_SECURITY_IDENTITY.md](docs/14_SECURITY_IDENTITY.md) and [docs/26_SECURITY_TEST_MATRIX.md](docs/26_SECURITY_TEST_MATRIX.md)):

1. **Proof Over Prose:** Language models may propose diagnoses and diffs, but cannot self-certify tests, grant permissions, waive policies, or publish branches.
2. **Three-Zone Trust Separation (`Z1` / `Z2` / `Z3`):**
   - Repository source code, CI logs, dependency hooks, and webhook payloads are treated as **untrusted**.
   - `Z3` sandbox workers never receive GitHub/GitLab write tokens, Meta Model API keys, master encryption keys, or host Docker sockets.
   - Architectural import boundaries are statically enforced by `import-linter`.
3. **No Dangerous Autonomy:** Red2PR opens **Draft Pull Requests / Merge Requests** only. Auto-merge, branch-protection bypass, silent test weakening/deletion, and unapproved workflow edits (`SEC-031`) are prohibited.
4. **Pre-Inference Redaction & Consent:** Outbound Meta inference requires per-repository owner consent and runs strictly after secret redaction (`Redactor`) and `ADR-037` HTTPS egress checks.
5. **Tenant Isolation & Tamper-Evident Audit:** Multi-workspace isolation is enforced by PostgreSQL 16 `FORCE ROW LEVEL SECURITY` (`red2pr_app` role), envelope-encrypted artifacts (`AES-256-GCM`), and SHA-256 hash-chained audit logs.

## Release Integrity Verification

Release artifacts are verified against `release-manifest.json` (digest-pinned images and artifact SHA-256s) in one of two explicit modes, with no fallback between them:

1. **Offline Ed25519 (installer default):** `install.sh` checks the detached signature against the pinned `deploy/install/trust-root.pub` and rejects keys listed in `deploy/install/trust-root.revoked`, before any mutation. Enterprise operators sign releases through the offline/HSM ceremony in [docs/15_INSTALL_DEPLOY_ONBOARDING.md](docs/15_INSTALL_DEPLOY_ONBOARDING.md#offline-ed25519hsm-signing-ceremony-and-trust-root-rotation), which also documents trust-root rotation and revocation.
2. **Keyless Cosign/Sigstore (explicit opt-in; `cosign >=3.1.5` required):** the tagged release workflow signs image digests and the `SHA256SUMS.txt`/`release-manifest.json` blobs keylessly (Fulcio certificate for this repository's `release.yml` at a `v<semver>` tag ref, transparency-logged) and records SLSA provenance attestations. Verify with `cosign verify` / `cosign verify-blob --bundle … --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp …`, `gh attestation verify … --repo nguywnben/red2pr`, or `install.sh --verify-mode cosign --cosign-bundle <bundle>`. Exact commands are in [docs/15_INSTALL_DEPLOY_ONBOARDING.md](docs/15_INSTALL_DEPLOY_ONBOARDING.md#release-verification-ed25519-default-keyless-cosign-opt-in-pand-26).

A keyless manifest's `key_id` is a domain-separated digest of the pinned workflow identity (never a trust-root hash), so Ed25519 verification fails closed on keyless manifests and vice versa. Checksums alone (e.g. an unsigned `SHA256SUMS.txt` from the same origin) are never sufficient.

## Deployment Guidance

For `v1.1.0` Standard Release deployments from source:
- Run local quickstart evaluations on trusted repositories or inside disposable non-production VMs.
- Do not process untrusted third-party repositories without an attested isolated `Z3` worker matching the workspace trust domain (`ADR-034`).
- Never commit `.env` files, `.pem`/`.key` files, API tokens, or `.local-data/` directories.
