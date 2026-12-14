from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import tomllib
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[3]
SIGNER = ROOT / "deploy" / "security" / "sign_release.py"
SCHEMA_PATH = ROOT / "deploy" / "install" / "release-manifest.schema.json"
SIGNER_SPEC = importlib.util.spec_from_file_location("red2pr_release_signer", SIGNER)
assert SIGNER_SPEC is not None and SIGNER_SPEC.loader is not None
SIGNER_MODULE = importlib.util.module_from_spec(SIGNER_SPEC)
SIGNER_SPEC.loader.exec_module(SIGNER_MODULE)


def _manifest() -> dict[str, object]:
    return {
        "schema_version": 1,
        "version": "1.0.0-rc.1",
        "artifacts": [
            {
                "name": "red2pr-cli-linux-x86_64.tar.gz",
                "kind": "cli",
                "url": "https://releases.example.invalid/red2pr-cli.tar.gz",
                "sha256": "a" * 64,
            }
        ],
        "images": [
            {
                "name": "control",
                "reference": "registry.example.invalid/red2pr/control@sha256:" + "b" * 64,
            },
            {
                "name": "worker",
                "reference": "registry.example.invalid/red2pr/worker@sha256:" + "c" * 64,
            },
            {
                "name": "database",
                "reference": "registry.example.invalid/postgres@sha256:" + "d" * 64,
            },
            {
                "name": "redis",
                "reference": "registry.example.invalid/redis@sha256:" + "e" * 64,
            },
            {
                "name": "caddy",
                "reference": "registry.example.invalid/caddy@sha256:" + "f" * 64,
            },
        ],
        "minimums": {
            "linux": {
                "architectures": ["x86_64"],
                "cpus": 2,
                "ram_bytes": 4294967296,
                "disk_bytes": 21474836480,
            },
            "macos": {
                "architectures": ["arm64"],
                "major_version": 15,
                "cpus": 4,
                "ram_bytes": 8589934592,
                "disk_bytes": 42949672960,
            },
            "windows": {
                "architectures": ["x86_64"],
                "build": 22000,
                "cpus": 4,
                "ram_bytes": 8589934592,
                "disk_bytes": 42949672960,
            },
        },
    }


def _key_pair(tmp_path: Path, name: str = "release") -> tuple[Path, Path]:
    key = Ed25519PrivateKey.generate()
    private_path = tmp_path / f"{name}-private.pem"
    public_path = tmp_path / f"{name}-public.pem"
    private_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return private_path, public_path


def _run_signer(*args: str) -> int:
    return int(SIGNER_MODULE.main(list(args)))


def _signed_manifest(tmp_path: Path) -> tuple[Path, Path, Path]:
    private_key, public_key = _key_pair(tmp_path)
    draft = tmp_path / "draft.json"
    final_manifest = tmp_path / "release-manifest.json"
    signature = tmp_path / "release-manifest.sig"
    draft.write_text(json.dumps(_manifest()), encoding="utf-8")
    signed = _run_signer(
        "sign",
        "--input",
        str(draft),
        "--key",
        str(private_key),
        "--output",
        str(final_manifest),
        "--signature",
        str(signature),
    )
    assert signed == 0
    return final_manifest, signature, public_key


def test_release_manifest_schema_is_strict_and_pins_supported_profiles() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    assert schema["additionalProperties"] is False
    assert {"schema_version", "version", "key_id", "artifacts", "images", "minimums"} <= set(
        schema["required"]
    )
    assert set(schema["properties"]["minimums"]["properties"]) == {"linux", "macos", "windows"}
    assert "@sha256:" in schema["$defs"]["image"]["properties"]["reference"]["pattern"]


def test_release_manifest_sign_and_verify_are_canonical_and_offline(tmp_path: Path) -> None:
    manifest, signature, public_key = _signed_manifest(tmp_path)
    raw = manifest.read_bytes()

    verified = _run_signer(
        "verify",
        "--input",
        str(manifest),
        "--signature",
        str(signature),
        "--trust-root",
        str(public_key),
    )

    assert verified == 0
    assert raw.endswith(b"\n")
    assert json.loads(raw)["key_id"]


def test_tampered_manifest_and_signature_are_rejected(tmp_path: Path) -> None:
    """
    @covers T-INS-01-N
    """
    manifest, signature, public_key = _signed_manifest(tmp_path)
    manifest.write_bytes(manifest.read_bytes().replace(b"1.0.0-rc.1", b"1.0.0-rc.2"))

    verified = _run_signer(
        "verify",
        "--input",
        str(manifest),
        "--signature",
        str(signature),
        "--trust-root",
        str(public_key),
    )

    assert verified != 0


def test_revoked_or_unpinned_signing_key_is_rejected(tmp_path: Path) -> None:
    manifest, signature, public_key = _signed_manifest(tmp_path)
    doc = json.loads(manifest.read_text(encoding="utf-8"))
    revoked = tmp_path / "revoked.txt"
    revoked.write_text(doc["key_id"] + "\n", encoding="ascii")

    denied = _run_signer(
        "verify",
        "--input",
        str(manifest),
        "--signature",
        str(signature),
        "--trust-root",
        str(public_key),
        "--revoked-keys",
        str(revoked),
    )
    wrong_key = _key_pair(tmp_path, "wrong")[1]
    unpinned = _run_signer(
        "verify",
        "--input",
        str(manifest),
        "--signature",
        str(signature),
        "--trust-root",
        str(wrong_key),
    )

    assert denied != 0
    assert unpinned != 0


@pytest.mark.parametrize(
    "mutation",
    [
        lambda doc: doc.update(extra="forbidden"),
        lambda doc: doc["images"][0].update(reference="registry.invalid/red2pr/control:latest"),
        lambda doc: doc["artifacts"][0].update(url="http://releases.invalid/a.tar.gz"),
        lambda doc: doc["artifacts"][0].update(sha256="not-a-digest"),
        lambda doc: doc["artifacts"][0].update(kind="support"),
        lambda doc: doc.update(schema_version=True),
        lambda doc: doc["minimums"]["windows"].update(architectures=["arm64"]),
        lambda doc: doc["artifacts"].append(dict(doc["artifacts"][0])),
    ],
)
def test_signer_rejects_invalid_release_manifest(tmp_path: Path, mutation) -> None:
    private_key, _ = _key_pair(tmp_path)
    doc = _manifest()
    mutation(doc)
    draft = tmp_path / "invalid.json"
    draft.write_text(json.dumps(doc), encoding="utf-8")

    result = _run_signer(
        "sign",
        "--input",
        str(draft),
        "--key",
        str(private_key),
        "--output",
        str(tmp_path / "manifest.json"),
        "--signature",
        str(tmp_path / "manifest.sig"),
    )

    assert result != 0
    assert not (tmp_path / "manifest.json").exists()


def test_compose_topologies_keep_state_private_and_images_digest_pinned() -> None:
    local = yaml.safe_load((ROOT / "deploy/compose/compose.local.yml").read_text(encoding="utf-8"))
    server = yaml.safe_load(
        (ROOT / "deploy/compose/compose.server.yml").read_text(encoding="utf-8")
    )
    distributed = yaml.safe_load(
        (ROOT / "deploy/compose/compose.distributed-worker.yml").read_text(encoding="utf-8")
    )

    assert local["services"]["control"]["ports"][0].startswith("127.0.0.1:")
    assert local["services"]["database"]["networks"]["data"]["aliases"]
    assert local["networks"]["data"]["internal"] is True
    assert server["services"]["caddy"]["ports"] == [
        "${RED2PR_HTTP_PORT:-80}:80",
        "${RED2PR_HTTPS_PORT:-443}:443",
        "${RED2PR_HTTPS_PORT:-443}:443/udp",
    ]
    assert set(distributed["services"]) == {"worker"}

    for document in (local, server, distributed):
        for service in document["services"].values():
            assert service.get("privileged") is not True
            assert "/var/run/docker.sock" not in json.dumps(service)
            assert service.get("cap_drop") == ["ALL"]
            assert service.get("security_opt") == ["no-new-privileges:true"]
            assert "@sha256:" in service["image"]


def test_compose_workers_never_receive_database_or_master_key_secrets() -> None:
    """Z3 worker must never hold control-plane DB/master-key credentials (Principle 2)."""
    # ADR-057 (S6A): local/server topologies carry NO worker service at all —
    # the worker is a host/VM process and never joins the data network.
    for path in (
        ROOT / "deploy/compose/compose.local.yml",
        ROOT / "deploy/compose/compose.server.yml",
    ):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert "worker" not in document["services"], path
        assert document["services"]["control"]["expose"] == [8080, 8443], path

    forbidden_tokens = (
        "RED2PR_DATABASE_URL",
        "RED2PR_ADMIN_DATABASE_URL",
        "RED2PR_MASTER_KEY",
        "RED2PR_BOOTSTRAP_ISSUER_SECRET",
        "database_url",
        "master_key",
        "postgres_password",
    )
    path = ROOT / "deploy/compose/compose.distributed-worker.yml"
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    worker = document["services"]["worker"]
    environment = worker.get("environment") or {}
    assert "RED2PR_DATABASE_URL_FILE" not in environment, path
    assert "RED2PR_DATABASE_URL" not in environment, path
    assert "RED2PR_MASTER_KEY_FILE" not in environment, path
    blob = json.dumps(worker)
    for token in forbidden_tokens:
        assert token not in blob, (path, token)
    depends_on = worker.get("depends_on") or {}
    assert "database" not in depends_on, path
    assert "data" not in (worker.get("networks") or {}), path


def test_systemd_units_run_unprivileged_without_host_container_socket() -> None:
    control = (ROOT / "deploy/systemd/red2pr-control.service").read_text(encoding="utf-8")
    worker = (ROOT / "deploy/systemd/red2pr-worker.service").read_text(encoding="utf-8")

    for unit in (control, worker):
        assert "User=red2pr" in unit
        # ADR-057 (S6A): system units delegate the cgroup subtree for
        # rootless Podman nested containers; NoNewPrivileges /
        # RestrictSUIDSGID stay unset because they break rootless
        # Podman's setuid uid-mapping helpers (containers stay hardened
        # via Compose/OCI flags instead).
        assert "Delegate=yes" in unit
        assert "NoNewPrivileges=true" not in unit
        assert "RestrictSUIDSGID=true" not in unit
        assert "WantedBy=multi-user.target" in unit
        assert "ProtectSystem=strict" in unit
        assert "docker.sock" not in unit
    # Control unit supervises the Compose stack (docker or podman);
    # worker unit is the host-process supervisor binary, not a container.
    assert "compose" in control
    assert "Red2PR control plane" in control
    # PAND-49: ExecStart matches the installer-provisioned host worker
    # venv; ReadWritePaths covers rootless Podman storage under HOME.
    assert "ExecStart=/var/lib/red2pr/worker-venv/bin/red2pr-worker" in worker
    assert "ReadWritePaths=/var/lib/red2pr -/run/user" in worker
    assert (
        "Environment=RED2PR_RELEASE_MANIFEST=/var/lib/red2pr/releases/"
        "current-release-manifest.json" in worker
    )


def test_release_manifest_wiring_and_server_caddy_contracts() -> None:
    """PAND-49: RED2PR_RELEASE_MANIFEST end-to-end (ADR-057), server-mode
    Caddy non-root bind, and the ${RED2PR_FQDN} mTLS SAN."""
    posix = (ROOT / "deploy/install/install.sh").read_text(encoding="utf-8")
    # Installer persists the verified manifest per release and activates
    # it through the current-release symlink the systemd unit reads.
    assert "persist_release_manifest" in posix
    assert "releases/$RELEASE_VERSION/release-manifest.json" in posix
    assert "current-release-manifest.json" in posix
    assert "RED2PR_RELEASE_MANIFEST_FILE" in posix
    # Version-tracked host venvs refresh on upgrade AND rollback.
    assert "install_worker_venv" in posix and "worker-venv" in posix
    assert ".red2pr-version" in posix
    rollback_body = posix[posix.index("do_rollback() {") : posix.index("do_uninstall() {")]
    assert "install_worker_venv" in rollback_body
    assert "install_cli_venv" in rollback_body
    assert "persist_release_manifest" in rollback_body
    # Worker upgrades must not require the control-plane database secret:
    # the check lives inside the non-worker branch of do_upgrade.
    upgrade_body = posix[posix.index("do_upgrade() {") : posix.index("do_rollback() {")]
    assert upgrade_body.index("RED2PR_DATABASE_URL_FILE") > upgrade_body.index(
        'if [[ "$MODE" != worker ]]'
    )
    # Standalone flat GitHub Release layout (no ../compose, ../security).
    assert '[[ -d "$SCRIPT_DIR/compose" && -f "$SCRIPT_DIR/sign_release.py" ]]' in posix
    assert "red2pr-contracts-" in posix
    # PAND-51: flat payload discovery binds to the exact artifact name
    # signed into the manifest, never a first-glob match.
    assert "manifest_contracts_name" in posix
    assert 'for candidate in "$SCRIPT_DIR"/red2pr-contracts-*.tar.gz' not in posix
    # Review HIGH-1: the contracts archive is authenticated against the
    # signed manifest and confinement-checked only AFTER verification,
    # never extracted on a raw prefix test before it.
    assert posix.index('sign_release.py" validate') < posix.index(
        "contracts archive digest mismatch"
    )
    assert '".." in normalized.parts' in posix
    assert "is_relative_to(root)" in posix
    assert "non-regular member in contracts archive" in posix
    # LOW-1: hyphenated pre-tag wording cannot evade either marker guard.
    verifier = (ROOT / "deploy/security/verify_release_readiness.py").read_text(encoding="utf-8")
    assert '"release-candidate"' in verifier
    assert "release-candidate" in (ROOT / ".github/workflows/release.yml").read_text(
        encoding="utf-8"
    )
    # PA C-1: persist must never create releases/$VERSION before
    # staging completes (staging treats an existing dir as staged).
    install_body = posix[posix.index("do_install() {") : posix.index("do_upgrade() {")]
    assert install_body.index("\n  stage_release_artifacts\n") < install_body.index(
        "persist_release_manifest\n"
    )
    upgrade_body = posix[posix.index("do_upgrade() {") : posix.index("do_rollback() {")]
    assert upgrade_body.index("stage_release_artifacts") < upgrade_body.index(
        "persist_release_manifest hold"
    )
    assert upgrade_body.index("use_probe_manifest") < upgrade_body.index("stage_release_artifacts")
    assert "restore_probe_manifest_env" in upgrade_body
    rollback_body = posix[posix.index("do_rollback() {") : posix.index("do_uninstall() {")]
    assert rollback_body.index("use_probe_manifest") < rollback_body.index("check_rollback_compat")
    assert rollback_body.index("check_rollback_compat") < rollback_body.index(
        "persist_release_manifest hold"
    )
    # PAND-51: rollback persists HELD before starting control and
    # activates the active-release symlink only after the rolled-back
    # stack is up — compose up in worker mode, health checks otherwise
    # (last activation follows the final wait_for_health).
    assert rollback_body.index("persist_release_manifest hold") < rollback_body.index(
        "persist_release_manifest\n"
    )
    assert rollback_body.index("wait_for_health") < rollback_body.rindex(
        "persist_release_manifest\n"
    )
    # PAND-51: staged artifact digests are re-verified before any host
    # venv refresh from cached wheels on rollback.
    assert rollback_body.index("check_rollback_compat") < rollback_body.index(
        "stage_release_artifacts"
    )
    assert rollback_body.index("stage_release_artifacts") < rollback_body.index("install_cli_venv")
    # PAND-51: the canonical Caddyfile copy is deferred out of the
    # early export block; each mutating path persists it only after
    # its preflight succeeds (staging for install/upgrade, compat for
    # rollback) so rejected operations mutate no persisted config.
    assert "persist_server_caddyfile() {" in posix
    assert install_body.index("stage_release_artifacts") < install_body.index(
        "persist_server_caddyfile"
    )
    assert upgrade_body.index("stage_release_artifacts") < upgrade_body.index(
        "persist_server_caddyfile"
    )
    assert rollback_body.index("check_rollback_compat") < rollback_body.index(
        "persist_server_caddyfile"
    )
    # PA round-3: cleanup is defined beside fail() before any trap
    # registration (a late definition clobbered contracts_stage_dir and
    # leaked staging), and server mode persists the Caddyfile out of
    # ephemeral staging before exporting RED2PR_CADDYFILE.
    assert posix.index("cleanup_installer_temps() {") < posix.index(
        "trap cleanup_installer_temps EXIT"
    )
    assert 'export RED2PR_CADDYFILE="$CANONICAL_DATA_DIR/config/Caddyfile"' in posix
    assert '"$MODE" == server && "$DRY_RUN" != 1' in posix
    # PA optional: FQDN validation precedes any Caddyfile write.
    assert posix.index("valid RED2PR_FQDN") < posix.index("config/Caddyfile.tmp")
    powershell = (ROOT / "deploy/install/install.ps1").read_text(encoding="utf-8")
    assert "Join-Path $PSScriptRoot 'sign_release.py'" in powershell

    for rel, container_path in (
        ("deploy/compose/compose.local.yml", "/run/red2pr/release-manifest.json"),
        ("deploy/compose/compose.server.yml", "/run/red2pr/release-manifest.json"),
        # PA C-2: the distributed worker manifest must NOT nest inside
        # the read-only /run/red2pr cert-dir mount (runc create fails).
        ("deploy/compose/compose.distributed-worker.yml", "/etc/red2pr/release-manifest.json"),
    ):
        document = yaml.safe_load((ROOT / rel).read_text(encoding="utf-8"))
        service_name = "worker" if "worker" in rel else "control"
        service = document["services"][service_name]
        environment = service["environment"]
        assert environment["RED2PR_RELEASE_MANIFEST"] == container_path, rel
        volumes = [str(v) for v in service["volumes"]]
        assert any(v.endswith(f":{container_path}:ro") for v in volumes), rel
        if service_name == "worker":
            assert not any(":/run/red2pr/release-manifest.json" in v for v in volumes), rel

    server = yaml.safe_load(
        (ROOT / "deploy/compose/compose.server.yml").read_text(encoding="utf-8")
    )
    control_env = server["services"]["control"]["environment"]
    assert "${RED2PR_FQDN" in control_env["RED2PR_MTLS_HOSTNAMES"]
    caddy = server["services"]["caddy"]
    assert caddy["user"] == "10001:10001"
    assert caddy["cap_drop"] == ["ALL"]
    assert caddy["read_only"] is True
    sysctls = caddy["sysctls"]
    rendered = sysctls if isinstance(sysctls, list) else [f"{k}={v}" for k, v in sysctls.items()]
    assert "net.ipv4.ip_unprivileged_port_start=0" in rendered


def test_installers_expose_non_destructive_modes_and_signed_manifest_gate() -> None:
    """
    @covers T-INS-01-P
    """
    posix = (ROOT / "deploy/install/install.sh").read_text(encoding="utf-8")
    powershell = (ROOT / "deploy/install/install.ps1").read_text(encoding="utf-8")

    for option in (
        "local",
        "server",
        "worker",
        "--data-dir",
        "--dry-run",
        "--verify-only",
        "--resume",
    ):
        assert option in posix
    for option in ("local", "server", "worker", "DataDir", "DryRun", "VerifyOnly", "Resume"):
        assert option in powershell
    assert "install-state.json" in posix
    assert "install-state.json" in powershell
    assert "container runtime is installed but not ready" in posix
    assert "one or more required host ports are already in use" in posix
    assert "sha256sum" not in posix
    assert "OpenSSL 3 is required" in posix
    assert "sys.version_info >= (3, 12)" in posix
    assert "ConvertFrom-Json -AsHashtable" not in powershell
    assert "unrelated installer checkpoint already exists" in powershell
    assert posix.index("verify") < posix.index("podman")
    assert powershell.index("Verify-Release") < powershell.index("& wsl.exe @arguments")


def test_protected_agent_contract_hash_is_present_in_release_checks() -> None:
    digest = hashlib.sha256((ROOT / "AGENTS.md").read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    assert digest == "6df4c073d4fd70ac762972a04575317320ac112e3ec75cafbad8758b6ea7e9d9"


def test_container_builds_are_lock_based_and_hash_verified() -> None:
    # PAND-9 supply-chain guard: image builds must stay on the hashed
    # two-phase path (locked third-party deps + hash-pinned build backend).
    # Reintroducing bare pip / editable installs here must fail CI.
    for name in ("control-plane.Dockerfile", "worker-supervisor.Dockerfile"):
        text = (ROOT / "deploy" / "docker" / name).read_text(encoding="utf-8")
        assert "uv build" in text
        assert "--build-constraints" in text
        assert "--require-hashes" in text
        assert "build-constraints.txt" in text
        assert "uv export --frozen" in text
        assert "uv:0.13.13@sha256:" in text
        assert "python:3.12-slim-bookworm@sha256:" in text
        # `uv pip install` is the locked installer; bare pip is forbidden.
        assert "pip install" not in text.replace("uv pip install", "")
        assert "pip install -e" not in text


def test_build_constraints_pin_hashed_backend() -> None:
    text = (ROOT / "deploy" / "docker" / "build-constraints.txt").read_text(encoding="utf-8")
    for package in (
        "hatchling==1.33.0",
        "packaging==",
        "pathspec==",
        "pluggy==",
        "tomlkit==",
        "trove-classifiers==",
    ):
        assert package in text
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            assert "--hash=sha256:" in stripped


def test_member_pyprojects_pin_hatchling_matching_build_constraints() -> None:
    # PAND-7/PAND-9 guard: every workspace member must pin the exact same
    # hatchling release that deploy/docker/build-constraints.txt hashes,
    # so `uv build --require-hashes` can never drift from member manifests.
    constraints = (ROOT / "deploy/docker/build-constraints.txt").read_text(encoding="utf-8")
    assert "hatchling==1.33.0" in constraints
    members = [
        ROOT / "packages/py-contracts/pyproject.toml",
        ROOT / "apps/control-plane/pyproject.toml",
        ROOT / "apps/worker-supervisor/pyproject.toml",
        ROOT / "apps/cli/pyproject.toml",
    ]
    for member in members:
        doc = tomllib.loads(member.read_text(encoding="utf-8"))
        assert doc["build-system"]["requires"] == ["hatchling==1.33.0"], member
        assert doc["build-system"]["build-backend"] == "hatchling.build", member


def test_no_src_test_files_collide_with_mypy_test_overrides() -> None:
    # PAND-7 guard: root pyproject relaxes strict def checks by test-module
    # basename. A `test_*.py` under src/ would silently inherit that
    # relaxation (or shadow a real test module), so src/ must stay clean.
    root_doc = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    override_modules: set[str] = set()
    for override in root_doc["tool"]["mypy"]["overrides"]:
        if override.get("disallow_untyped_defs") is False:
            override_modules.update(override["module"])
    src_roots = [
        ROOT / "packages/py-contracts/src",
        ROOT / "apps/control-plane/src",
        ROOT / "apps/worker-supervisor/src",
        ROOT / "apps/cli/src",
    ]
    offenders: list[str] = []
    for src_root in src_roots:
        for path in src_root.rglob("test_*.py"):
            offenders.append(str(path.relative_to(ROOT)))
        for path in src_root.rglob("*.py"):
            if path.stem in override_modules and path.name.startswith("test_"):
                offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []


def test_installers_expose_upgrade_rollback_uninstall_and_dual_verify() -> None:
    # PAND-24: both installers expose the same operation + verify surface.
    posix = (ROOT / "deploy/install/install.sh").read_text(encoding="utf-8")
    powershell = (ROOT / "deploy/install/install.ps1").read_text(encoding="utf-8")

    for option in (
        "--upgrade",
        "--rollback",
        "--uninstall",
        "--purge",
        "--confirm-purge",
        "--verify-mode",
        "--cosign-bundle",
        "ed25519",
        "cosign",
        "https://token.actions.githubusercontent.com",
        "nguywnben/red2pr",
        "release\\.yml@refs/tags/v",
        "previous-release.json",
        "current-release.json",
        "worker-certs",
        "ca.crt",
        "--print-schema-head",
        "RED2PR_ADMIN_DATABASE_URL_FILE=/run/secrets/admin_database_url",
        "RED2PR_APP_DB_PASSWORD_FILE=/run/secrets/red2pr_app_password",
        "ensure_database_roles",
        "stop control >/dev/null",
        "no silent",
    ):
        assert option in posix, option
    for option in (
        "VerifyMode",
        "CosignBundle",
        "CosignIdentityRegexp",
        "Upgrade",
        "Rollback",
        "Uninstall",
        "Purge",
        "ConfirmPurge",
        "https://token.actions.githubusercontent.com",
        "verify-blob",
        "--certificate-identity-regexp",
    ):
        assert option in powershell, option


def test_verification_and_confinement_precede_mutation_in_posix_installer() -> None:
    posix = (ROOT / "deploy/install/install.sh").read_text(encoding="utf-8")

    # Both verify modes run before any filesystem mutation or service start.
    mutation_at = posix.index('mkdir -p -- "$CANONICAL_DATA_DIR/secrets"')
    assert posix.index("cosign verify-blob") < mutation_at
    assert posix.index("release signature verification failed") < mutation_at
    # Purge confinement is enforced before the destructive rm.
    assert posix.index('check_purge_confinement "$DATA_DIR"') < posix.index(
        'rm -rf -- "$CANONICAL_DATA_DIR"'
    )
    # Schema compat check call site gates rollback before the control-plane
    # roll (assert the call inside do_rollback, not the definition order).
    # Probe prerequisites (database start + idempotent role provisioning,
    # PAND-39 review Critical) necessarily precede the probe that feeds this
    # check; the gate still precedes any control start or pointer change.
    rollback_body = posix[posix.index("do_rollback() {") : posix.index("do_uninstall() {")]
    assert 'check_rollback_compat "$live_head"' in rollback_body
    assert rollback_body.index('check_rollback_compat "$live_head"') < rollback_body.index(
        "up -d control"
    )
    # Migration runs before the control plane is started in do_install.
    install_body = posix[posix.index("do_install() {") :]
    assert install_body.index("run_control_migrate") < install_body.index("up -d control")
    # PAND-39 review Critical: the schema probe connects as red2pr_admin, so
    # legacy volumes must have roles provisioned BEFORE the first probe in
    # both do_upgrade and do_rollback (otherwise upgrade aborts fail-closed
    # before ever creating red2pr_admin).
    upgrade_body = posix[posix.index("do_upgrade() {") : posix.index("do_rollback() {")]
    assert upgrade_body.index("ensure_database_roles") < upgrade_body.index(
        'head_at="$(probe_schema_head)"'
    )
    assert upgrade_body.index("ensure_database_roles") < upgrade_body.index(
        'head_after="$(probe_schema_head)"'
    )
    assert rollback_body.index("ensure_database_roles") < rollback_body.index(
        'live_head="$(probe_schema_head)"'
    )
    # PAND-39 review Required: rollback recomputes the real config digest
    # before starting control (never stamps the dry-run zero placeholder).
    assert "compute_config_digest" in rollback_body
    assert rollback_body.index("compute_config_digest") < rollback_body.index("up -d control")


def test_pand57_adr059_database_image_policy() -> None:
    # ADR-060 (C2): the installer never swaps the database server image
    # in place across libc families or PG majors; family changes run a
    # guarded logical dump/restore, and rollback never changes the
    # database image. Regression guards for the published v1.0.0 defect
    # (alpine pin exported over live bookworm PGDATA and vice versa).
    posix = (ROOT / "deploy/install/install.sh").read_text(encoding="utf-8")
    for needle in (
        "db_image_family()",
        "db_image_major()",
        "db_image_user()",
        "RED2PR_DATABASE_USER",
        "migrate_database_image_dump_restore",
        "pg_dump -h 127.0.0.1",
        "pg_restore --list",
        "pg_restore -h 127.0.0.1",
        "--no-owner",
        "does not exist",
        "logical-dump-restore",
        "row counts differ after logical restore",
        "skipping legacy dotfile manifest artifact",
        "_RECORDED_DB_REF",
        "refusing blind database upgrade/rollback (ADR-060 fail closed)",
        "database image family change with unknown family",
        "ensure_existing_secrets_container_readable",
        "host red2pr-worker is running; stop it",
        ".dump-stage.XXXXXX",
        ".tar-stage.XXXXXX",
        "cannot pair recorded database image with postgres uid (ADR-060 fail closed)",
    ):
        assert needle in posix, needle
    # The ADR-060 decision runs before Alembic migration in do_upgrade.
    upgrade_body = posix[posix.index("do_upgrade() {") : posix.index("do_rollback() {")]
    assert upgrade_body.index("ADR-060 database-image decision") < upgrade_body.index(
        "run_control_migrate"
    )
    assert "migrate_database_image_dump_restore" in upgrade_body
    # Rollback: snapshot restore loop must NOT export the database image;
    # the pointer records the actual running reference instead.
    rollback_body = posix[posix.index("do_rollback() {") : posix.index("do_uninstall() {")]
    assert "database) export RED2PR_DATABASE" not in rollback_body
    assert (
        'write_release_pointer "$prev_version" "$prev_sha" '
        '"$CURRENT_RELEASE_FILE" "$current_db_ref"' in rollback_body
    )
    # ADR-060 compat exclusion (review Required): rollback compat must
    # not compare the database pin (post-rollback pointers diverge from
    # the target pin by design); strict equality holds for other images.
    assert 'if k != "database"' in posix
    compat_body = posix[posix.index("check_rollback_compat() {") : posix.index("\nMINIMUMS=")]
    assert "prev_images != want_images" in compat_body
    # db_migration is recorded BEFORE the volume wipe (verified flips
    # only after restore checks), so failure messages may cite it.
    assert '"verified": False,' in posix
    assert 'snapshot["db_migration"]["verified"] = True' in posix
    assert posix.index('"verified": False,') < posix.index("find /pgdata -mindepth 1 -delete")
    # Rehearsal: pre-existing volume guard + repeat rollback cycle.
    rehearsal = (ROOT / "apps/cli/tests/published_upgrade_rehearsal.sh").read_text(encoding="utf-8")
    assert "pre-existing red2pr-local_* volumes" in rehearsal
    assert "unsafe published asset name in SHA256SUMS.txt" in rehearsal
    assert rehearsal.count('published_rollback "') >= 2
    assert rehearsal.count('candidate_reupgrade "') >= 2
    # CI wires the published-artifact rehearsal as an executed job.
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "published_upgrade_rehearsal.sh" in ci
    assert "bash -n apps/cli/tests/published_upgrade_rehearsal.sh" in ci


def test_runtime_migrate_resolves_admin_url_file() -> None:
    runtime = (ROOT / "apps/control-plane/src/red2pr_control/runtime.py").read_text(
        encoding="utf-8"
    )
    assert "RED2PR_ADMIN_DATABASE_URL_FILE" in runtime
    assert "_resolve_admin_database_url" in runtime
    assert "app_role_password=_resolve_app_role_password()" in runtime
    assert "_resolve_redis_url" in runtime
    assert "RED2PR_REDIS_URL_FILE" in runtime
    assert "--print-schema-head" in runtime


def test_ci_wires_installer_dry_run_and_rehearsal_job() -> None:
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    # Wired as an executed step, not only a bash -n syntax check.
    assert ci.count("test_installer_dry_run.sh") >= 2
    assert "uv run bash apps/cli/tests/test_installer_dry_run.sh" in ci
    assert "installer-rehearsal:" in ci
    assert "uv run bash apps/cli/tests/installer_rehearsal.sh" in ci

    rehearsal = (ROOT / "apps/cli/tests/installer_rehearsal.sh").read_text(encoding="utf-8")
    for stage in ("--upgrade", "--rollback", "--purge --confirm-purge", "0.1.0", "1.0.0"):
        assert stage in rehearsal, stage


def test_s7b_ci_wiring_and_hashed_wheelhouse_contracts() -> None:
    # S7B (PAND-42): CI carries the Redis 7 service + hash-sharded pytest,
    # format/full-mypy gates, pwsh installer job, 3-browser E2E matrix,
    # digest-pinned supply-chain scanners, and the aggregate guard; the
    # installer consumes the staged hashed wheelhouse (M-1 closure).
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    for needle in (
        "redis:7-alpine@sha256:",
        "ci_pytest_shard.py",
        "ruff format --check .",
        "mypy --strict packages/ apps/ scripts/",
        "pwsh-installer:",
        "test_installer_powershell_dry_run.sh",
        "browser: [chromium, firefox, webkit]",
        "RED2PR_E2E_BROWSER",
        "ghcr.io/gitleaks/gitleaks@sha256:",
        "ghcr.io/anchore/syft@sha256:",
        "ghcr.io/anchore/grype@sha256:",
        "pip-audit@2.9.0",
        "pnpm audit --audit-level=high",
        "check_licenses.py",
        "ci-guard:",
    ):
        assert needle in ci, needle

    generator = _load_generator()
    assert "red2pr-cli-requirements.txt" in generator.INSTALLER_ARTIFACT_NAMES
    installer = (ROOT / "deploy/install/install.sh").read_text(encoding="utf-8")
    assert "red2pr-cli-requirements.txt" in installer
    assert "--no-index" in installer
    assert "--require-hashes" in installer
    rehearsal = (ROOT / "apps/cli/tests/installer_rehearsal.sh").read_text(encoding="utf-8")
    assert "red2pr-cli-requirements.txt" in rehearsal
    assert "pip==26.1.2" in rehearsal


def test_compose_tmpfs_entries_are_single_mounts() -> None:
    # PAND-24 regression guard: flow-style `[/tmp:rw,noexec,...]` YAML-parses
    # into bogus extra mounts ('noexec' as a path) and no container starts.
    # tmpfs must be one block-style string per service.
    for compose_path in (
        ROOT / "deploy/compose/compose.local.yml",
        ROOT / "deploy/compose/compose.server.yml",
        ROOT / "deploy/compose/compose.distributed-worker.yml",
    ):
        document = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
        # Redis must run as its image uid (999) or it cannot write the
        # redis_data volume ("Can't open or create appendonlydir").
        if "redis" in document["services"]:
            assert document["services"]["redis"]["user"] == "999:999", compose_path
        for service_name, service in document["services"].items():
            tmpfs = service.get("tmpfs")
            if tmpfs is None:
                continue
            assert isinstance(tmpfs, list) and 1 <= len(tmpfs) <= 2, (compose_path, tmpfs)
            tmp_root = "/" + "tmp"  # not a literal: avoids S108 false positive
            for entry in tmpfs:
                assert entry.split(":", 1)[0] in {tmp_root, "/var/run/postgresql"}, (
                    compose_path,
                    service_name,
                    entry,
                )
                assert "noexec" in entry and "nosuid" in entry, (compose_path, entry)
        # PostgreSQL needs a writable socket dir under its read-only rootfs.
        if "database" in document["services"]:
            assert any(
                entry.startswith("/var/run/postgresql:")
                for entry in document["services"]["database"]["tmpfs"]
            ), compose_path


def test_s6a_dual_role_postgres16_and_container_contracts() -> None:
    # ADR-056/057 (S6A): postgres:16-bookworm pin, dual DB roles via secret
    # files, persistent control volumes, Redis password-file config (never
    # argv/env), published mTLS port, control healthcheck, Caddy blocks.
    generator = _load_generator()
    database_pin = generator.PINNED_UPSTREAM_IMAGES["database"]
    assert database_pin.startswith(
        "docker.io/library/postgres:16-bookworm"
        "@sha256:cd0e9518bda5f2ea667ff84d22795d089720c883f288e215d97ce57437e8ef37"
    )

    for compose_path in (
        ROOT / "deploy/compose/compose.local.yml",
        ROOT / "deploy/compose/compose.server.yml",
    ):
        text = compose_path.read_text(encoding="utf-8")
        document = yaml.safe_load(text)
        control = document["services"]["control"]
        database = document["services"]["database"]
        redis = document["services"]["redis"]
        assert database["environment"]["POSTGRES_USER"] == "red2pr_admin", compose_path
        # ADR-060: installer pairs the recorded database image with its
        # native uid (musl/alpine 70:70 during a pre-upgrade dump).
        assert database["user"] == "${RED2PR_DATABASE_USER:-999:999}", compose_path
        control_env = control["environment"]
        assert control_env["RED2PR_ADMIN_DATABASE_URL_FILE"] == "/run/secrets/admin_database_url"
        assert control_env["RED2PR_APP_DB_PASSWORD_FILE"] == "/run/secrets/red2pr_app_password"
        assert control_env["RED2PR_REDIS_URL_FILE"] == "/run/secrets/redis_url"
        assert control_env["RED2PR_ENFORCE_NON_BYPASSRLS"] == "1"
        assert "RED2PR_CONTROL_DIGEST" in control_env["RED2PR_BUILD_DIGEST"]
        assert "RED2PR_CONFIG_DIGEST" in control_env["RED2PR_CONFIG_DIGEST"]
        volumes = [str(v) for v in control["volumes"]]
        for mount in (
            "control_data:/var/lib/red2pr/data",
            "control_backups:/var/lib/red2pr/backups",
            ":/run/secrets/admin_database_url:ro",
            ":/run/secrets/red2pr_app_password:ro",
            ":/run/secrets/redis_url:ro",
            ":/run/secrets/backup_signing_key:ro",
        ):
            assert any(mount in v for v in volumes), (compose_path, mount)
        assert "control_data" in document["volumes"] and "control_backups" in document["volumes"]
        assert control["healthcheck"]["test"][0] == "CMD", compose_path
        assert any("8443" in str(p) for p in control["ports"]), compose_path
        # Redis: password only via mounted file -> tmpfs config; the literal
        # env interpolation must never reappear in command or environment.
        assert "REDIS_PASSWORD" not in (redis.get("environment") or {}), compose_path
        redis_blob = json.dumps(redis)
        assert "${RED2PR_REDIS_PASSWORD}" not in redis_blob, compose_path
        assert "${RED2PR_REDIS_PASSWORD:?" not in redis_blob, compose_path
        assert "/run/secrets/redis_password" in redis_blob, compose_path
        assert "redis-server /tmp/redis.conf" in redis_blob, compose_path
        # Review fix: healthcheck must not expand the password into argv.
        assert "redis-cli -a" not in text, compose_path
        assert "REDISCLI_AUTH" in text, compose_path

    local = yaml.safe_load((ROOT / "deploy/compose/compose.local.yml").read_text(encoding="utf-8"))
    assert any(
        str(p).startswith("127.0.0.1:") and ":8443" in str(p)
        for p in local["services"]["control"]["ports"]
    )
    server = yaml.safe_load(
        (ROOT / "deploy/compose/compose.server.yml").read_text(encoding="utf-8")
    )
    assert any("RED2PR_MTLS_BIND_ADDRESS" in str(p) for p in server["services"]["control"]["ports"])

    caddyfile = (ROOT / "deploy/compose/Caddyfile").read_text(encoding="utf-8")
    assert "@internal path /internal /internal/*" in caddyfile
    assert "respond @internal 404" in caddyfile
    assert "/api/v1/setup/bootstrap-token*" in caddyfile

    dockerfile = (ROOT / "deploy/docker/control-plane.Dockerfile").read_text(encoding="utf-8")
    assert "postgresql-client-16" in dockerfile
    assert "B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8" in dockerfile
    assert (
        "PNPM_SHA256=cf86a7ad764406395d4286a6d09d730711720acc6d93e9dce9ac7ac4dc4a28a7" in dockerfile
    )
    assert "npm install -g pnpm@" not in dockerfile
    assert 'RED2PR_DATA_DIR="/var/lib/red2pr/data"' in dockerfile

    rehearsal = (ROOT / "apps/cli/tests/installer_rehearsal.sh").read_text(encoding="utf-8")
    assert "postgres:16-bookworm" in rehearsal
    assert "postgres:16-alpine" not in rehearsal
    assert "rolsuper" in rehearsal and "red2pr_app" in rehearsal


def test_installer_permission_hardening_and_pinned_cosign_identity() -> None:
    # Security Auditor gate (PAND-24 re-review): the worker-certs directory
    # may be world-writable only transiently (sticky 1777) around the CA
    # export and must end 0755; mounted secrets are relaxed to 0644 only
    # after a verified 0700 parent; the Cosign identity pin is hardcoded;
    # the rollback pointer digest is bound to the verified manifest bytes.
    posix = (ROOT / "deploy/install/install.sh").read_text(encoding="utf-8")
    powershell = (ROOT / "deploy/install/install.ps1").read_text(encoding="utf-8")

    assert 'chmod 777 "$worker_ca_dir"' not in posix
    assert 'chmod 1777 "$worker_ca_dir"' in posix
    export_at = posix.index("--export-worker-ca")
    assert posix.index('chmod 1777 "$worker_ca_dir"') < export_at
    assert posix.index('chmod 0755 "$worker_ca_dir"', export_at) > export_at
    assert "RED2PR_COSIGN_IDENTITY_REGEXP" not in posix
    assert "[string]$CosignIdentityRegexp" not in powershell
    assert "$CosignIdentityRegexp = " in powershell
    assert "ensure_container_readable_secret" in posix
    assert 'chmod 644 "$RED2PR_CONFIG_FILE" "$RED2PR_DATABASE_URL_FILE"' not in posix
    assert "does not match the verified manifest" in posix
    assert 'chmod 700 "$CANONICAL_DATA_DIR"' in posix


def test_compose_workers_provision_pinned_mtls_ca_and_state_volume() -> None:
    # PAND-6 Medium #1 guard, rescoped by ADR-057 (S6A): the distributed
    # worker enrolls against the pinned Worker CA mounted read-only, with
    # persistent state on a named volume (never on the read-only rootfs),
    # and zero DB/master secrets. Local/server have no worker service.
    compose_path = ROOT / "deploy/compose/compose.distributed-worker.yml"
    document = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    worker = document["services"]["worker"]
    assert worker["read_only"] is True, compose_path
    assert worker["cap_drop"] == ["ALL"], compose_path
    assert worker["user"] == "10001:10001", compose_path
    environment = worker["environment"]
    assert environment["RED2PR_WORKER_CA"] == "/run/red2pr/ca.crt", compose_path
    assert environment["RED2PR_WORKER_STATE_DIR"] == "/var/lib/red2pr-worker/state", compose_path
    volumes = [str(v) for v in worker["volumes"]]
    assert any(v.endswith(":/run/red2pr:ro") for v in volumes), compose_path
    assert "worker_state:/var/lib/red2pr-worker/state" in volumes, compose_path
    assert "worker_state" in document["volumes"], compose_path


RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
GENERATOR = ROOT / "deploy" / "security" / "generate_release_manifest.py"


def _load_generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location("red2pr_release_manifest_generator", GENERATOR)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _release_workflow() -> tuple[str, dict[str, Any]]:
    text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
    document = yaml.safe_load(text)
    assert isinstance(document, dict)
    return text, document


def test_release_workflow_is_least_privilege_and_sha_pinned() -> None:
    # PAND-26: OIDC/attestation write exists ONLY on publish; every action
    # is full-SHA pinned (version in comment); no ${{ }} interpolation ever
    # reaches a run block.
    text, document = _release_workflow()

    assert document["permissions"] == {}
    for job_name in ("resolve-tag", "verify", "verify-frontend"):
        assert document["jobs"][job_name]["permissions"] == {"contents": "read"}, job_name
    # S7B: the per-arch build matrix may only write packages (digest
    # pushes); it must never mint OIDC tokens or attestations.
    assert document["jobs"]["build"]["permissions"] == {
        "contents": "read",
        "packages": "write",
    }
    assert document["jobs"]["publish"]["permissions"] == {
        "contents": "write",
        "packages": "write",
        "id-token": "write",
        "attestations": "write",
    }
    # PAND-54: rehearsal jobs are read-only (no packages/id-token/
    # attestations writes); the loopback registry needs no credentials.
    for job_name in ("rehearsal-build", "rehearsal-assemble"):
        assert document["jobs"][job_name]["permissions"] == {"contents": "read"}, job_name
    assert set(document["jobs"]["rehearsal-assemble"]["needs"]) == {
        "resolve-tag",
        "rehearsal-build",
    }

    for line in text.splitlines():
        if "uses:" in line:
            assert re.search(r"@[0-9a-f]{40}\s+#\s*v", line), line

    for job_name, job in document["jobs"].items():
        for step in job.get("steps", []):
            assert "${{" not in str(step.get("run", "")), (job_name, step.get("name"))

    assert set(document["jobs"]["publish"]["needs"]) == {
        "resolve-tag",
        "verify",
        "verify-frontend",
        "build",
    }
    verify_runs = "\n".join(
        str(step.get("run", "")) for step in document["jobs"]["verify"]["steps"]
    )
    assert "uv run bash apps/cli/tests/test_installer_dry_run.sh" in verify_runs

    frontend_steps = document["jobs"]["verify-frontend"]["steps"]
    assert any(
        "needs.resolve-tag.outputs.sha" in str((step.get("with") or {}).get("ref", ""))
        for step in frontend_steps
    )
    frontend_runs = "\n".join(str(step.get("run", "")) for step in frontend_steps)
    for gate in (
        "pnpm install --frozen-lockfile",
        "pnpm build",
        "pnpm typecheck",
        "pnpm lint",
        "pnpm test",
        "pnpm --dir website run lint",
        "pnpm --dir website run build",
    ):
        assert gate in frontend_runs, gate


def test_release_workflow_smoke_precedes_push_and_signing_is_publish_only() -> None:
    # PAND-26/S7B ordering: in the per-arch build matrix, --load build +
    # pre-push smoke (configured USER + wiring/uid) happen BEFORE the
    # arch push; in publish, index assembly + smoke + grype happen
    # BEFORE Cosign signing, and mutable tags attach only after signing.
    # Cosign and provenance signing appear only in the publish job.
    text, document = _release_workflow()

    def step_index(job_name: str, step_name: str) -> int:
        steps = document["jobs"][job_name]["steps"]
        for index, step in enumerate(steps):
            if step.get("name") == step_name:
                return index
        raise AssertionError(f"missing step {step_name!r} in job {job_name!r}")

    build_names = [step.get("name") for step in document["jobs"]["build"]["steps"]]
    assert (
        build_names.index("Build image locally (pre-push smoke gate)")
        < build_names.index("Smoke local image before push")
        < build_names.index("Push arch image and capture digest")
    )
    assert "load: true" in text
    assert text.count("10001:10001") >= 4

    publish_order = [
        "Assemble multi-arch indexes from per-arch digests",
        "Smoke pushed multi-arch indexes by digest",
        "grype fail-on-critical over release indexes",
        "Generate and validate release-manifest.json",
        "Sign container indexes with Cosign (keyless)",
        "Attach mutable release tags LAST (post-signing)",
        "Publish GitHub Release",
    ]
    publish_indices = [step_index("publish", name) for name in publish_order]
    assert publish_indices == sorted(publish_indices), publish_order
    assert "imagetools create" in text
    assert "--runner-image" in text
    assert "verify_release_readiness.py --mode rc" in text

    for needle in (
        "sigstore/cosign-installer@",
        "cosign-release:",
        "cosign sign --yes",
        "cosign sign-blob --yes --bundle",
        "actions/attest-build-provenance@",
        "subject-digest:",
        "subject-path: dist-artifacts/*",
        "generate_release_manifest.py",
        "deploy/security/sign_release.py validate",
    ):
        assert needle in text, needle
    # No unpinned global installs inside the OIDC-bearing publish job.
    assert "npm install -g" not in text

    # Fulcio binds certificates to the run ref: publish must fail loudly
    # unless the workflow ran from the resolved tag ref (a branch dispatch
    # would otherwise ship bundles every pinned verifier rejects).
    guard_at = text.index("Assert workflow ref matches resolved tag")
    assert guard_at < text.index("Install Cosign (keyless signing)")
    assert guard_at < text.index("Assemble multi-arch indexes from per-arch digests")
    publish_steps = document["jobs"]["publish"]["steps"]
    guard = next(
        s for s in publish_steps if s.get("name") == "Assert workflow ref matches resolved tag"
    )
    assert "${{ github.ref }}" in str((guard.get("env") or {}).get("RUN_REF", ""))
    assert "refs/tags/" in str(guard.get("run", ""))

    for job_name, job in document["jobs"].items():
        if job_name == "publish":
            continue
        blob = json.dumps(job).lower()
        assert "attest-build-provenance" not in blob, job_name
        if job_name == "rehearsal-assemble":
            # PAND-54: ephemeral-local-key blob signing only, under a
            # signing-config with no transparency-log service (the
            # cosign v3.1.5 spelling of tlog disabled; the deprecated
            # tlog-upload flag is rejected with bundle output), and no
            # keyless (OIDC) signing; keyless container signing
            # remains publish-only.
            assert "cosign sign-blob --key" in blob, job_name
            assert "signing-config create" in blob, job_name
            assert "--signing-config" in blob, job_name
            assert "--tlog-upload" not in blob, job_name
            assert "cosign sign --yes" not in blob, job_name
            continue
        assert "cosign" not in blob, job_name


def test_release_workflow_rehearsal_is_non_publishing() -> None:
    # PAND-54: the rehearsal path (workflow_dispatch mode=rehearsal
    # plus PRs touching the release surface) must be structurally
    # incapable of external publication: read-only jobs, loopback
    # registry only, no GHCR/Rekor/Release surfaces, ephemeral keys
    # with tlog upload disabled, and publish jobs gated on
    # mode=publish.
    _text, document = _release_workflow()
    # PyYAML parses the bare `on:` key as boolean True (YAML 1.1).
    raw_document: dict[Any, Any] = document
    triggers = raw_document.get(True) or raw_document.get("on")
    assert isinstance(triggers, dict)

    pr_paths = triggers["pull_request"]["paths"]
    for expected_path in (
        "deploy/**",
        ".github/workflows/release.yml",
        "apps/worker-supervisor/profiles/**",
    ):
        assert expected_path in pr_paths, pr_paths

    dispatch_inputs = triggers["workflow_dispatch"]["inputs"]
    assert dispatch_inputs["mode"]["options"] == ["publish", "rehearsal"]
    assert dispatch_inputs["mode"]["default"] == "publish"
    assert dispatch_inputs["tag"]["required"] is False

    for job_name in ("verify", "verify-frontend", "build", "publish"):
        assert "mode == 'publish'" in str(document["jobs"][job_name].get("if", "")), job_name
    for job_name in ("rehearsal-build", "rehearsal-assemble"):
        job = document["jobs"][job_name]
        assert "mode == 'rehearsal'" in str(job.get("if", "")), job_name
        blob = json.dumps(job).lower()
        assert "127.0.0.1:5000" in blob, job_name
        assert "registry:2@sha256:" in blob, job_name
        # No external-registry login, release publication, keyless
        # signing, or provenance attestation surface. (Scanner image
        # pulls by digest and the word "attestation" in the bundle
        # README are not publication surfaces.)
        assert "docker/login-action" not in blob, job_name
        assert "gh release" not in blob, job_name
        assert "attest-build-provenance" not in blob, job_name
        assert "cosign sign --yes" not in blob, job_name

    assemble_blob = json.dumps(document["jobs"]["rehearsal-assemble"]).lower()
    for needle in (
        "candidate-bundle",
        "generate_release_manifest.py",
        "sign_release.py sign",
        "sign_release.py verify",
        "signing-config.json",
        "sbom",
        "sha256sums",
        "runner_images",
    ):
        assert needle in assemble_blob, needle

    matrix = document["jobs"]["rehearsal-build"]["strategy"]["matrix"]["include"]
    assert len(matrix) == 12
    assert {entry["arch"] for entry in matrix} == {"amd64", "arm64"}
    assert {entry["component"] for entry in matrix} == {
        "control",
        "worker",
        "runner-python-pytest-linux",
        "runner-node-jest-linux",
        "runner-node-vitest-linux",
        "runner-custom-linux-declared",
    }


RELEASE_TIER_SCRIPT = ROOT / "deploy" / "security" / "release_tier.py"
SHARD_SELECTOR = ROOT / "scripts" / "ci_pytest_shard.py"
CRITERION_NODEID = (
    "apps/control-plane/tests/perf/test_tcp_load_and_burst.py::test_nfr03_criterion_percentiles"
)
DIAGNOSTIC_NODEID = (
    "apps/control-plane/tests/perf/test_tcp_load_and_burst.py"
    "::test_nfr03_loops_off_diagnostic_percentiles"
)


def _load_release_tier() -> ModuleType:
    spec = importlib.util.spec_from_file_location("red2pr_release_tier", RELEASE_TIER_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_shard_selector() -> ModuleType:
    spec = importlib.util.spec_from_file_location("red2pr_ci_pytest_shard_ssot", SHARD_SELECTOR)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _workflow_step(document: dict[str, Any], job_name: str, step_name: str) -> dict[str, Any]:
    for step in document["jobs"][job_name]["steps"]:
        if step.get("name") == step_name:
            found: dict[str, Any] = step
            return found
    raise AssertionError(f"missing step {step_name!r} in job {job_name!r}")


def test_release_tier_resolution_is_fail_closed() -> None:
    # PAND-148 (D1=A, SA hardening) anti-downgrade: auditor --mode
    # standard is reachable only when the ledger declares standard
    # carrying the EXACT tag token AND the exact-tag release notes
    # declare standard (filename-scoped; untagged allowed there).
    # Untagged/fenced/commented/indented/glued/dual declarations and
    # partial or conflicting pairs refuse instead of downgrading.
    tier = _load_release_tier()
    ledger_std = "release_tier: standard for v1.1.0"
    ledger_rc = "release_tier: rc for v1.1.0"
    notes_std = "release_tier: standard"

    def resolve(ledger: str, notes: str | None) -> str:
        return str(tier.resolve_tier(ledger, notes, "v1.1.0"))

    assert resolve("", "") == "rc"
    assert resolve("", None) == "rc"
    assert resolve(ledger_std, notes_std) == "standard"
    assert resolve(ledger_std, "release_tier: standard (v1.1.0)") == "standard"
    assert resolve("- `release_tier: standard` for v1.1.0", notes_std) == "standard"
    assert resolve(ledger_rc, "release_tier: rc") == "rc"
    assert resolve(ledger_rc, "") == "rc"
    assert resolve("", "release_tier: rc") == "rc"
    # Other-tag ledger declarations are inapplicable: rc default.
    assert resolve("release_tier: rc for v9.9.9", "") == "rc"
    # Mid-sentence prose is not a declaration.
    assert resolve("see release_tier: standard for v1.1.0 in the docs", "") == "rc"

    for ledger, notes in (
        (notes_std, notes_std),  # untagged ledger declaration: partial
        (ledger_std, ""),
        ("", notes_std),
        (ledger_std, None),
        (ledger_std, "release_tier: rc"),
        (ledger_rc, notes_std),
        (ledger_std, "release_tier: standard for v9.9.9"),
        (f"```\n{ledger_std}\n```", notes_std),  # fenced example
        (f"<!--\n{ledger_std}\n-->", notes_std),  # HTML comment block
        (f"<!-- {ledger_std} -->", notes_std),  # inline HTML comment
        (f"    {ledger_std}", notes_std),  # indented code
        (f"\t{ledger_std}", notes_std),  # tab-indented code
        ("release_tier: standard for v1.1.0abc", notes_std),  # glued tag token
        ("release_tier: standard\u043a for v1.1.0", notes_std),  # glued value
        (f"{ledger_std} release_tier: rc", notes_std),  # two keys, one line
        ("release_tier: banana for v1.1.0", "release_tier: banana"),
        (f"{ledger_std}\n{ledger_rc}", notes_std),  # conflicting lines
        ("release_tier: Standard for v1.1.0", "release_tier: Standard"),
    ):
        with pytest.raises(tier.TierDeclarationError):
            resolve(ledger, notes)


def test_release_tier_cli_refusals_and_resolution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # PAND-148 (SA/CR): main() refuses cleanly (exit 1, no traceback)
    # on a bad tag, a missing ledger, invalid UTF-8, and symlinked
    # inputs; only canonical in-tree paths are read.
    tier = _load_release_tier()
    ledger = tmp_path / "docs" / "33_RELEASE_EVIDENCE_LEDGER.md"
    notes = tmp_path / ".github" / "release-notes" / "v1.1.0.md"
    ledger.parent.mkdir(parents=True)
    notes.parent.mkdir(parents=True)
    monkeypatch.chdir(tmp_path)

    assert tier.main(["--tag", "../evil"]) == 1
    assert tier.main(["--tag", "v1.1.0"]) == 1  # ledger missing
    ledger.write_bytes(b"\xff\xfe invalid utf-8")
    assert tier.main(["--tag", "v1.1.0"]) == 1  # invalid UTF-8 input
    ledger.write_text("release_tier: standard for v1.1.0\n", encoding="utf-8")
    assert tier.main(["--tag", "v1.1.0"]) == 1  # notes missing: partial
    notes.write_text("release_tier: standard\n", encoding="utf-8")
    assert tier.main(["--tag", "v1.1.0"]) == 0
    assert capsys.readouterr().out.strip() == "standard"
    # A symlinked notes file must not satisfy the two-source rule.
    target = tmp_path / "elsewhere.md"
    target.write_text("release_tier: standard\n", encoding="utf-8")
    notes.unlink()
    notes.symlink_to(target)
    assert tier.main(["--tag", "v1.1.0"]) == 1


def test_release_workflow_prebuild_gate_perf_exclusion_and_standard_title() -> None:
    # PAND-148 (G3): rehearsal skips verify/publish, so the publish-only
    # branches are pinned here — build is gated on both verify jobs
    # (pre-build tier auditor with fetch-depth: 0), the verify pytest
    # step excludes PERF_CERTIFICATION_NODEIDS unconditionally from
    # the ci_pytest_shard SSOT, and publish re-checks the tier and
    # labels Standard titles.
    _text, document = _release_workflow()

    build = document["jobs"]["build"]
    assert set(build["needs"]) == {"resolve-tag", "verify", "verify-frontend"}
    assert "mode == 'publish'" in str(build.get("if", ""))

    verify = document["jobs"]["verify"]
    assert "steps.tier-gate.outputs.release_tier" in str(verify["outputs"]["release_tier"])
    checkout = next(
        step
        for step in verify["steps"]
        if "needs.resolve-tag.outputs.sha" in str((step.get("with") or {}).get("ref", ""))
    )
    assert (checkout.get("with") or {}).get("fetch-depth") == 0

    gate = _workflow_step(document, "verify", "Release-tier auditor gate (pre-build)")
    assert gate.get("id") == "tier-gate"
    assert "needs.resolve-tag.outputs.tag" in str((gate.get("env") or {}).get("TAG", ""))
    gate_run = str(gate.get("run", ""))
    for needle in (
        "deploy/security/release_tier.py --tag",
        "verify_release_readiness.py --mode standard",
        "verify_release_readiness.py --mode rc",
        "release_tier<<RELEASE_TIER_EOF",
        'case "$TIER" in',
        "(exact-tag guard, pre-build)",
        "GITHUB_OUTPUT",
    ):
        assert needle in gate_run, needle

    verify_step_names = [step.get("name") for step in verify["steps"]]
    gate_at = verify_step_names.index("Release-tier auditor gate (pre-build)")
    uv_at = verify_step_names.index("Set up uv 0.13.13 and Python 3.12.16")
    assert gate_at < uv_at

    pytest_steps = [s for s in verify["steps"] if "pytest" in str(s.get("run", ""))]
    assert len(pytest_steps) == 1
    pytest_run = str(pytest_steps[0].get("run", ""))
    for needle in (
        "from ci_pytest_shard import PERF_CERTIFICATION_NODEIDS",
        "--deselect",
        "uv run pytest -q",
        "-ne 1",
        "malformed perf-certification nodeid",
    ):
        assert needle in pytest_run, needle
    assert verify_step_names.index("Pytest (full suite minus perf-certification nodeids)") > (
        verify_step_names.index("Sync Python workspace (frozen)")
    )

    # SSOT drift guard: the excluded tuple is exactly the criterion,
    # the loops-off diagnostic stays functional, and both test
    # functions still exist at the pinned nodeids.
    selector = _load_shard_selector()
    assert selector.PERF_CERTIFICATION_NODEIDS == (CRITERION_NODEID,)
    assert DIAGNOSTIC_NODEID not in selector.PERF_CERTIFICATION_NODEIDS
    criterion_source = (
        ROOT / "apps/control-plane/tests/perf/test_tcp_load_and_burst.py"
    ).read_text(encoding="utf-8")
    assert "def test_nfr03_criterion_percentiles" in criterion_source
    assert "def test_nfr03_loops_off_diagnostic_percentiles" in criterion_source

    publish_gate = _workflow_step(
        document, "publish", "Tier gate (release-notes marker guard + readiness audit)"
    )
    assert "needs.verify.outputs.release_tier" in str(
        (publish_gate.get("env") or {}).get("EXPECTED_TIER", "")
    )
    publish_gate_run = str(publish_gate.get("run", ""))
    for needle in (
        "deploy/security/release_tier.py --tag",
        "verify_release_readiness.py --mode standard",
        "verify_release_readiness.py --mode rc",
        "pre-build gate tier",
        'case "$RESOLVED_TIER" in',
    ):
        assert needle in publish_gate_run, needle

    publish_release = _workflow_step(document, "publish", "Publish GitHub Release")
    assert "needs.verify.outputs.release_tier" in str(
        (publish_release.get("env") or {}).get("RELEASE_TIER", "")
    )
    title_run = str(publish_release.get("run", ""))
    assert '"$RELEASE_TIER" == "standard"' in title_run
    assert "(Standard Release)" in title_run


def test_perf_certification_workflow_dispatch_only_and_ssot_nodeid() -> None:
    # PAND-148 (D4=A): perf certification is workflow_dispatch-only
    # until a reference 8-vCPU runner exists (no v* tag trigger
    # spawning queued runs), and its criterion nodeid is resolved
    # from the ci_pytest_shard SSOT rather than a literal copy.
    # Thresholds/workload/3-of-3 and the <8-CPU refusal are unchanged.
    path = ROOT / ".github" / "workflows" / "perf-certification.yml"
    text = path.read_text(encoding="utf-8")
    document = yaml.safe_load(text)
    assert isinstance(document, dict)
    triggers = document.get(True) or document.get("on")
    assert isinstance(triggers, dict)
    assert set(triggers) == {"workflow_dispatch"}
    assert CRITERION_NODEID not in text
    assert "from ci_pytest_shard import PERF_CERTIFICATION_NODEIDS" in text
    assert "CRITERION_NODEID_EOF" in text
    assert "malformed criterion nodeid" in text
    assert "for sample in 1 2 3" in text
    assert "reference-8vcpu" in text
    assert "-lt 8" in text
    job = document["jobs"]["nfr03-criterion"]
    assert job["runs-on"] == ["self-hosted", "linux", "reference-8vcpu"]
    run_step = _workflow_step(
        document,
        "nfr03-criterion",
        "Run NFR-03 criterion three samples (loops-enabled)",
    )
    assert "steps.criterion.outputs.nodeid" in str(
        (run_step.get("env") or {}).get("CRITERION_NODEID", "")
    )


def test_keyless_manifest_key_id_is_deterministic_and_domain_separated(tmp_path: Path) -> None:
    # PAND-26 key_id resolution: a generated keyless manifest passes the
    # strict validator, its key_id is the deterministic domain-separated
    # digest of the pinned workflow identity, and Ed25519 verification
    # against the pinned trust root fails closed.
    generator = _load_generator()
    dist_dir = tmp_path / "dist-artifacts"
    dist_dir.mkdir()
    (dist_dir / "red2pr_cli-1.0.0-py3-none-any.whl").write_bytes(b"cli-bytes")
    (dist_dir / "red2pr-web-dist-v1.0.0.tar.gz").write_bytes(b"web-bytes")
    (dist_dir / "container-images.txt").write_text("furniture\n", encoding="utf-8")

    kwargs = {
        "version": "1.0.0",
        "tag": "v1.0.0",
        "repo": "nguywnben/red2pr",
        "dist_dir": dist_dir,
        "control_image": "ghcr.io/nguywnben/red2pr-control@sha256:" + "a" * 64,
        "worker_image": "ghcr.io/nguywnben/red2pr-worker@sha256:" + "b" * 64,
    }
    manifest = generator.build_manifest(**kwargs)
    assert manifest == generator.build_manifest(**kwargs)

    identity = "https://github.com/nguywnben/red2pr/.github/workflows/release.yml@refs/tags/v1.0.0"
    assert manifest["key_id"] == SIGNER_MODULE.keyless_key_id(identity)
    trust_root_pem = (ROOT / "deploy/install/trust-root.pub").read_bytes()
    assert manifest["key_id"] != SIGNER_MODULE.key_id_from_pem(trust_root_pem)

    SIGNER_MODULE.validate_manifest(manifest, require_key_id=True)
    assert {artifact["kind"] for artifact in manifest["artifacts"]} == {"cli", "support"}
    assert all(artifact["name"] != "container-images.txt" for artifact in manifest["artifacts"])
    images = {image["name"]: image["reference"] for image in manifest["images"]}
    for upstream in ("database", "redis", "caddy"):
        assert images[upstream] == generator.PINNED_UPSTREAM_IMAGES[upstream]
        assert SIGNER_MODULE.OCI_DIGEST.fullmatch(images[upstream]), upstream

    output = tmp_path / "release-manifest.json"
    generator.write_manifest(manifest, output)
    assert output.read_bytes().endswith(b"\n")
    assert _run_signer("validate", "--input", str(output)) == 0
    assert (
        _run_signer(
            "verify",
            "--input",
            str(output),
            "--signature",
            str(output),
            "--trust-root",
            str(ROOT / "deploy/install/trust-root.pub"),
        )
        != 0
    )


def test_cosign_identity_regexp_tail_is_tightened_in_both_installers() -> None:
    # PAND-26: the Fulcio identity pin accepts an exact v<semver> tag with
    # an optional -prerelease suffix only; the old open `.*` tail is gone.
    posix = (ROOT / "deploy/install/install.sh").read_text(encoding="utf-8")
    powershell = (ROOT / "deploy/install/install.ps1").read_text(encoding="utf-8")
    for text in (posix, powershell):
        assert "(?:-[0-9A-Za-z.-]+)?$" in text
        assert "+.*$'" not in text

    # Behavioral accept/reject cases against the exact pinned regexp
    # (Python re accepts the RE2 subset used here: anchors, classes,
    # non-capturing groups).
    match = re.search(r"COSIGN_IDENTITY_REGEXP='([^']+)'", posix)
    assert match is not None
    pattern = re.compile(match.group(1))
    base = "https://github.com/nguywnben/red2pr/.github/workflows/release.yml"
    for accepted in ("v1.0.0", "v1.0.0-beta.1", "v10.20.30-rc.2"):
        assert pattern.fullmatch(f"{base}@refs/tags/{accepted}"), accepted
    for rejected in ("v1.0", "v1.0.0junk", "v1.0.0;evil"):
        assert not pattern.fullmatch(f"{base}@refs/tags/{rejected}"), rejected
    assert not pattern.fullmatch(f"{base}@refs/heads/main")
    assert not pattern.fullmatch(
        "https://github.com/evil/repo/.github/workflows/release.yml@refs/tags/v1.0.0"
    )
    assert not pattern.fullmatch(f"{base}@refs/tags/v1.0.0/extra")


def test_s6b_manifest_generator_dotfiles_installer_kind_and_runner_pins(
    tmp_path: Path,
) -> None:
    # ADR-058: dotfiles never become artifacts (the v1.0.0 .gitignore 404),
    # installer payloads carry kind "installer", and runner pins travel in
    # the signed runner_images map as bare sha256 digests.
    generator = _load_generator()
    dist_dir = tmp_path / "dist-artifacts"
    dist_dir.mkdir()
    (dist_dir / ".gitignore").write_text("*.pyc\n", encoding="utf-8")
    (dist_dir / ".hidden").write_bytes(b"hidden")
    (dist_dir / "red2pr_cli-1.1.0-py3-none-any.whl").write_bytes(b"cli-bytes")
    (dist_dir / "install.sh").write_bytes(b"#!/bin/sh\n")
    (dist_dir / "install.ps1").write_bytes(b"ps1-bytes")
    (dist_dir / "sign_release.py").write_bytes(b"py-bytes")
    (dist_dir / "container-images.txt").write_text("furniture\n", encoding="utf-8")
    (dist_dir / "trust-root.pub").write_bytes(b"dev-trust-root")
    (dist_dir / "release-manifest.sig").write_bytes(b"detached-sig")

    manifest = generator.build_manifest(
        version="1.1.0",
        tag="v1.1.0",
        repo="nguywnben/red2pr",
        dist_dir=dist_dir,
        control_image="ghcr.io/nguywnben/red2pr-control@sha256:" + "a" * 64,
        worker_image="ghcr.io/nguywnben/red2pr-worker@sha256:" + "b" * 64,
        runner_images={
            "python-pytest-linux": "ghcr.io/nguywnben/red2pr-runner-python-pytest-linux@sha256:"
            + "c" * 64,
            "node-jest-linux": "sha256:" + "d" * 64,
        },
    )
    kinds = {artifact["name"]: artifact["kind"] for artifact in manifest["artifacts"]}
    assert ".gitignore" not in kinds and ".hidden" not in kinds
    assert "trust-root.pub" not in kinds and "release-manifest.sig" not in kinds
    assert kinds["install.sh"] == "installer"
    assert kinds["install.ps1"] == "installer"
    assert kinds["sign_release.py"] == "installer"
    assert kinds["red2pr_cli-1.1.0-py3-none-any.whl"] == "cli"
    assert manifest["runner_images"] == {
        "node-jest-linux": "sha256:" + "d" * 64,
        "python-pytest-linux": "sha256:" + "c" * 64,
    }
    SIGNER_MODULE.validate_manifest(manifest, require_key_id=True)

    # Legacy manifests without runner_images stay valid (schema_version 1).
    legacy = _manifest()
    legacy["key_id"] = "e" * 64
    SIGNER_MODULE.validate_manifest(legacy, require_key_id=True)
    # Strict shape when present: empty map, bad slug, and non-digest fail.
    for bad in (
        {},
        {"Python_Pytest": "sha256:" + "c" * 64},
        {"python-pytest-linux": "ghcr.io/x/runner@sha256:" + "c" * 64},
        {"python-pytest-linux": "latest"},
    ):
        broken = dict(legacy, runner_images=bad)
        with pytest.raises(SIGNER_MODULE.ManifestError):
            SIGNER_MODULE.validate_manifest(broken, require_key_id=True)

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert "runner_images" in schema["properties"]
    pattern = schema["properties"]["runner_images"]["additionalProperties"]["pattern"]
    assert re.fullmatch(pattern, "sha256:" + "c" * 64)


def test_s6b_manifest_sha256sums_cross_check_is_one_to_one(tmp_path: Path) -> None:
    # ADR-058: SHA256SUMS.txt must match the artifact set 1:1 (names and
    # digests); drift in either direction or any digest mismatch fails.
    generator = _load_generator()
    dist_dir = tmp_path / "dist-artifacts"
    dist_dir.mkdir()
    for name, payload in (
        ("red2pr_cli-1.1.0-py3-none-any.whl", b"cli-bytes"),
        ("install.sh", b"#!/bin/sh\n"),
    ):
        (dist_dir / name).write_bytes(payload)
    kwargs = {
        "version": "1.1.0",
        "tag": "v1.1.0",
        "repo": "nguywnben/red2pr",
        "dist_dir": dist_dir,
        "control_image": "ghcr.io/nguywnben/red2pr-control@sha256:" + "a" * 64,
        "worker_image": "ghcr.io/nguywnben/red2pr-worker@sha256:" + "b" * 64,
    }
    manifest = generator.build_manifest(**kwargs)
    lines = [f"{a['sha256']}  {a['name']}" for a in manifest["artifacts"]]
    sums = dist_dir / "SHA256SUMS.txt"
    sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
    generator.build_manifest(**kwargs)  # exact parity passes (auto-detected)

    # The generator loads its own signer module instance; its ManifestError
    # is the type raised by build_manifest cross-checks.
    generator_error = generator.SIGNER.ManifestError
    sums.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")  # missing entry
    with pytest.raises(generator_error):
        generator.build_manifest(**kwargs)

    sums.write_text("\n".join(lines) + f"\n{'0' * 64}  stray-extra.bin\n", encoding="utf-8")
    with pytest.raises(generator_error):
        generator.build_manifest(**kwargs)

    wrong = "0" * 64 + lines[0][64:]
    sums.write_text("\n".join([wrong, *lines[1:]]) + "\n", encoding="utf-8")
    with pytest.raises(generator_error):
        generator.build_manifest(**kwargs)


def test_s6b_installer_hardening_contracts() -> None:
    # ADR-058: persisted secrets load before any Compose call (placeholder
    # only under --dry-run), upgrade stages artifacts before stopping
    # services, worker mode writes no control secrets/config, the 1777
    # window has a cleanup trap, and the CLI venv is installed on PATH.
    posix = (ROOT / "deploy/install/install.sh").read_text(encoding="utf-8")
    powershell = (ROOT / "deploy/install/install.ps1").read_text(encoding="utf-8")

    assert "RED2PR_REDIS_PASSWORD:-dry-run-only" not in posix
    assert "RED2PR_BOOTSTRAP_ISSUER_SECRET:-dry-run-only" not in posix
    assert 'RED2PR_REDIS_PASSWORD="$(tr -d' in posix  # persisted load before Compose
    assert "_ISSUER_SECRET_FILE" in posix
    # Every placeholder assignment is directly guarded by a --dry-run check.
    posix_lines = posix.splitlines()
    placeholder_at = [i for i, line in enumerate(posix_lines) if "=dry-run-only" in line]
    assert len(placeholder_at) == 2
    for line_at in placeholder_at:
        window = "\n".join(posix_lines[max(0, line_at - 3) : line_at])
        assert '"$DRY_RUN" == 1' in window

    upgrade_body = posix[posix.index("do_upgrade() {") : posix.index("do_rollback() {")]
    assert upgrade_body.index("stage_release_artifacts") < upgrade_body.index("stop control")
    install_body = posix[posix.index("do_install() {") : posix.index("do_upgrade() {")]
    assert install_body.index('"$MODE" == worker') < install_body.index(
        'if [[ ! -e "$RED2PR_MASTER_KEY_FILE" ]]'
    )
    assert "worker-only mode; no local control plane" in install_body

    assert "trap _worker_ca_cleanup EXIT" in posix
    assert "_worker_ca_cleanup()" in posix
    assert "install_cli_venv" in posix and "cli-venv" in posix and "ln -sfn" in posix
    # Best-effort contract (review Required): bin-dir creation and symlink
    # are guarded like venv creation and pip install; no sdist ever builds.
    assert 'if ! mkdir -p -- "$bin_dir"' in posix
    assert "if ! ln -sfn" in posix
    assert "--only-binary :all:" in posix
    assert "LINUX_HOME_DATA_DIR" in posix
    assert "$HOME/.local/share/red2pr" in posix

    # install.ps1: Windows precheck precedes any checkpoint write; the
    # -VerifyOnly branch inside the WSL-unavailable path precedes it too;
    # ProgramData checkpoint dir is decoupled from the WSL data dir.
    assert powershell.index("Test-WindowsPrecheck\n$wslUnavailableReason") < powershell.index(
        "Save-Checkpoint 'needs_restart'"
    )
    verify_only_at = powershell.index(
        "if ($VerifyOnly) {", powershell.index("Get-WslUnavailableReason")
    )
    assert verify_only_at < powershell.index("Save-Checkpoint 'needs_restart'")
    assert "[string]$WslDataDir" in powershell
    assert "WSLENV" in powershell
    assert "cannot determine free space on drive" in powershell


def test_s6b_node_floor_quickstart_and_dev_stack_contracts() -> None:
    # ADR-058: Node floor >=22.22.1 everywhere; quickstart uses frozen sync
    # with no uv-cache PYTHONPATH scraping; dev_stack brackets IPv6 hosts.
    for package_path in (ROOT / "package.json", ROOT / "website/package.json"):
        document = json.loads(package_path.read_text(encoding="utf-8"))
        assert document["engines"]["node"] == ">=22.22.1", package_path
    assert (ROOT / "package.json").read_text(encoding="utf-8").count("22.22.1") >= 1

    quickstart_sh = (ROOT / "scripts/quickstart.sh").read_text(encoding="utf-8")
    assert "22.22.1" in quickstart_sh
    assert "uv sync --frozen" in quickstart_sh

    quickstart_ps1 = (ROOT / "scripts/quickstart.ps1").read_text(encoding="utf-8")
    assert "22.22.1" in quickstart_ps1
    assert "uv sync --frozen" in quickstart_ps1
    assert "LOCALAPPDATA" not in quickstart_ps1
    assert "archive-v0" not in quickstart_ps1

    dev_stack = (ROOT / "scripts/dev_stack.py").read_text(encoding="utf-8")
    assert "_format_url_host" in dev_stack
    assert 'f"http://{_format_url_host(host)}:{port}"' in dev_stack
