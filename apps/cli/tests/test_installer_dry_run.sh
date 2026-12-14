#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
TEST_DIR="$(mktemp -d /tmp/red2pr-installer-test.XXXXXX)"
cleanup() {
  case "$TEST_DIR" in
    /tmp/red2pr-installer-test.*) rm -rf -- "$TEST_DIR" ;;
    *) printf 'refusing to remove unexpected test path: %s\n' "$TEST_DIR" >&2; return 1 ;;
  esac
}
trap cleanup EXIT

mkdir -p -- "$TEST_DIR/deploy"
cp -R -- "$ROOT/deploy/install" "$ROOT/deploy/security" "$ROOT/deploy/compose" "$TEST_DIR/deploy/"
python3 - "$TEST_DIR" <<'PY'
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

root = Path(sys.argv[1])
key = Ed25519PrivateKey.generate()
(root / "test-private.pem").write_bytes(
    key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
)
(root / "test-public.pem").write_bytes(
    key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
)
images = {
    name: f"registry.example.invalid/red2pr/{name}@sha256:{character * 64}"
    for name, character in (
        ("control", "a"),
        ("worker", "b"),
        ("database", "c"),
        ("redis", "d"),
        ("caddy", "e"),
    )
}
# ADR-060: the installer pairs the database image with its postgres uid
# by libc family and fails closed on unknown families, so the fixture
# database reference carries a glibc (bookworm) tag.
images["database"] = f"registry.example.invalid/red2pr/database:16-bookworm@sha256:{'c' * 64}"
# PAND-49 review fix: the contracts tarball is a signed manifest
# artifact; build it first so its digest can be bound into the manifest
# the flat-tarball installer cases authenticate against.
import hashlib
import tarfile

contracts_path = root / "red2pr-contracts-v1.0.0-rc.1.tar.gz"
with tarfile.open(contracts_path, "w:gz") as tf:
    tf.add(root / "deploy" / "compose", arcname="deploy/compose")
contracts_sha = hashlib.sha256(contracts_path.read_bytes()).hexdigest()
manifest = {
    "schema_version": 1,
    "version": "1.0.0-rc.1",
    "artifacts": [
        {
            "name": "red2pr-cli-test",
            "kind": "cli",
            "url": "https://releases.example.invalid/red2pr-cli-test",
            "sha256": "f" * 64,
        },
        {
            "name": "red2pr-contracts-v1.0.0-rc.1.tar.gz",
            "kind": "support",
            "url": "https://releases.example.invalid/red2pr-contracts-v1.0.0-rc.1.tar.gz",
            "sha256": contracts_sha,
        },
    ],
    "images": [{"name": name, "reference": reference} for name, reference in images.items()],
    "minimums": {
        "linux": {"architectures": ["x86_64"], "cpus": 1, "ram_bytes": 536870912, "disk_bytes": 1073741824},
        "macos": {"architectures": ["arm64"], "major_version": 15, "cpus": 1, "ram_bytes": 536870912, "disk_bytes": 1073741824},
        "windows": {"architectures": ["x86_64"], "build": 22000, "cpus": 1, "ram_bytes": 536870912, "disk_bytes": 1073741824},
    },
}
(root / "draft.json").write_text(json.dumps(manifest), encoding="utf-8")
test_install = root / "deploy" / "install"
(test_install / "trust-root.pub").write_bytes((root / "test-public.pem").read_bytes())
(test_install / "trust-root.revoked").write_text("", encoding="ascii")
PY

INSTALLER="$TEST_DIR/deploy/install/install.sh"
MANIFEST="$TEST_DIR/release-manifest.json"
SIGNATURE="$TEST_DIR/release-manifest.sig"
SIGNER="$TEST_DIR/deploy/security/sign_release.py"
chmod 700 "$INSTALLER"
python3 "$SIGNER" sign --input "$TEST_DIR/draft.json" --key "$TEST_DIR/test-private.pem" --output "$MANIFEST" --signature "$SIGNATURE"
"$INSTALLER" --manifest "$MANIFEST" --signature "$SIGNATURE" --verify-only

# Second signed manifest at the rollback target version (PAND-24 rehearsal
# shape: installed 0.1.0, upgrade target 1.0.0-rc.1 in the first manifest).
python3 - "$TEST_DIR" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
draft = json.loads((root / "draft.json").read_text(encoding="utf-8"))
draft["version"] = "0.1.0"
(root / "draft-0.1.0.json").write_text(json.dumps(draft), encoding="utf-8")
PY
MANIFEST_010="$TEST_DIR/release-manifest-0.1.0.json"
SIGNATURE_010="$TEST_DIR/release-manifest-0.1.0.sig"
python3 "$SIGNER" sign --input "$TEST_DIR/draft-0.1.0.json" --key "$TEST_DIR/test-private.pem" --output "$MANIFEST_010" --signature "$SIGNATURE_010"

mkdir -p -- "$TEST_DIR/test-bin" "$TEST_DIR/cosign-bin"
cat >"$TEST_DIR/test-bin/podman" <<'SH'
#!/bin/sh
printf '%s\n' "podman $*" >>"${PODMAN_LOG:-/dev/null}"
case "${1:-}" in
  info) [ "${RED2PR_TEST_RUNTIME_FAIL:-0}" != 1 ] ;;
  compose) exit 0 ;;
  --version) printf 'podman version 4.9.3\n' ;;
  *) exit 0 ;;
esac
SH
cat >"$TEST_DIR/test-bin/docker" <<'SH'
#!/bin/sh
printf '%s\n' "docker $*" >>"${PODMAN_LOG:-/dev/null}"
case "${1:-}" in
  compose)
    case "${2:-}" in
      version) printf 'Docker Compose version v2.32.0\n' ;;
      *) : ;;
    esac
    exit 0
    ;;
  info) [ "${RED2PR_TEST_RUNTIME_FAIL:-0}" != 1 ] ;;
  --version) printf 'Docker version 27.0.0\n' ;;
  *) exit 0 ;;
esac
SH
cat >"$TEST_DIR/cosign-bin/cosign" <<'SH'
#!/bin/sh
# Fake cosign (PAND-24): verify-blob succeeds only with the pinned GitHub
# Actions OIDC issuer, a this-repository release-workflow identity regexp,
# and a bundle whose manifest_sha256 matches the blob being verified.
case "${1:-}" in
  verify-blob) ;;
  version) printf 'GitVersion:    v%s\n' "${RED2PR_TEST_COSIGN_VERSION:-3.1.5}"; exit 0 ;;
  --version) printf 'cosign fake\n'; exit 0 ;;
  *) exit 2 ;;
esac
shift
bundle="" issuer="" identity="" manifest=""
prev=""
for arg in "$@"; do
  if [ "$prev" = --bundle ]; then bundle="$arg"; fi
  case "$arg" in
    *token.actions.githubusercontent.com*) issuer=1 ;;
    *nguywnben/red2pr*release*yml*) identity=1 ;;
  esac
  prev="$arg"
  manifest="$arg"
done
[ -n "${issuer:-}" ] && [ -n "${identity:-}" ] && [ -n "$bundle" ] && [ -f "$bundle" ] && [ -f "$manifest" ] || exit 1
grep -Fq '"identity":"ok"' "$bundle" || exit 1
want="$(grep -o '[0-9a-f]\{64\}' "$bundle" | head -n 1)"
[ -n "$want" ] || exit 1
actual="$(openssl dgst -sha256 -r "$manifest" | cut -d' ' -f1)"
[ "$actual" = "$want" ] || exit 1
exit 0
SH
chmod 700 "$TEST_DIR/test-bin/podman" "$TEST_DIR/test-bin/docker" "$TEST_DIR/cosign-bin/cosign"
export PODMAN_LOG="$TEST_DIR/compose.log"
: >"$PODMAN_LOG"
export PATH="$TEST_DIR/test-bin:$TEST_DIR/cosign-bin:/tmp/testdeps/bin:$PATH"
export PYTHONPATH="/tmp/testdeps${PYTHONPATH:+:$PYTHONPATH}"

read -r http_port https_port <<<"$(python3 - <<'PY'
import socket
ports = []
for _ in range(2):
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    ports.append(probe.getsockname()[1])
    probe.close()
print(*ports)
PY
)"

for mode in local worker; do
  data_dir="/var/lib/red2pr/installer-dryrun-${mode}-$$"
  [[ ! -e "$data_dir" ]] || { printf 'test data path already exists: %s\n' "$data_dir" >&2; exit 1; }
  RED2PR_HTTP_PORT="$http_port" "$INSTALLER" --mode "$mode" --data-dir "$data_dir" --manifest "$MANIFEST" --signature "$SIGNATURE" --dry-run
  [[ ! -e "$data_dir" ]] || { printf 'dry-run created data: %s\n' "$data_dir" >&2; exit 1; }
done
server_data_dir="/var/lib/red2pr/installer-dryrun-server-$$"
RED2PR_HTTP_PORT="$http_port" RED2PR_HTTPS_PORT="$https_port" \
  "$INSTALLER" --mode server --data-dir "$server_data_dir" --manifest "$MANIFEST" --signature "$SIGNATURE" --dry-run
[[ ! -e "$server_data_dir" ]] || { printf 'server dry-run created data: %s\n' "$server_data_dir" >&2; exit 1; }

mac_data_dir="$TEST_DIR/mac-data"
RED2PR_INSTALL_TESTING=1 RED2PR_INSTALL_TEST_OS=macos \
  RED2PR_INSTALL_TEST_ARCH=arm64 RED2PR_INSTALL_TEST_OS_VERSION=15 \
  RED2PR_INSTALL_TEST_CPUS=4 RED2PR_INSTALL_TEST_RAM_BYTES=8589934592 \
  RED2PR_INSTALL_TEST_DISK_BYTES=21474836480 RED2PR_HTTP_PORT="$http_port" \
  "$INSTALLER" --mode local --data-dir "$mac_data_dir" --manifest "$MANIFEST" --signature "$SIGNATURE" --dry-run
[[ ! -e "$mac_data_dir" ]] || { printf 'macOS dry-run created data: %s\n' "$mac_data_dir" >&2; exit 1; }

RED2PR_TEST_RUNTIME_FAIL=1 \
  "$INSTALLER" --mode local --data-dir "/var/lib/red2pr/installer-runtime-failure-$$" --manifest "$MANIFEST" --signature "$SIGNATURE" --dry-run && {
    printf 'unready container runtime was accepted\n' >&2
    exit 1
  }

port=48173
python3 -c 'import socket,sys,time; s=socket.socket(); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(); time.sleep(30)' "$port" &
listener_pid=$!
trap 'kill "$listener_pid" 2>/dev/null || true; cleanup' EXIT
sleep 0.2
if RED2PR_HTTP_PORT="$port" \
  "$INSTALLER" --mode local --data-dir "/var/lib/red2pr/installer-port-failure-$$" --manifest "$MANIFEST" --signature "$SIGNATURE" --dry-run; then
  printf 'conflicting host port was accepted\n' >&2
  exit 1
fi
kill "$listener_pid" 2>/dev/null || true

cp -- "$MANIFEST" "$TEST_DIR/signed-manifest.backup"
python3 - "$MANIFEST" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
document = json.loads(path.read_text(encoding="utf-8"))
document["version"] = "1.0.0-rc.2"
path.write_text(json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
PY
if "$INSTALLER" --manifest "$MANIFEST" --signature "$SIGNATURE" --verify-only; then
  printf 'tampered release manifest was accepted\n' >&2
  exit 1
fi
mv -- "$TEST_DIR/signed-manifest.backup" "$MANIFEST"

key_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["key_id"])' "$MANIFEST")"
printf '%s\n' "$key_id" >"$TEST_DIR/deploy/install/trust-root.revoked"
if "$INSTALLER" --manifest "$MANIFEST" --signature "$SIGNATURE" --verify-only; then
  printf 'revoked release key was accepted\n' >&2
  exit 1
fi
: >"$TEST_DIR/deploy/install/trust-root.revoked"

if "$INSTALLER" --mode local --data-dir / --manifest "$MANIFEST" --signature "$SIGNATURE" --dry-run; then
  printf 'protected root data directory was accepted\n' >&2
  exit 1
fi

# --- PAND-24: Cosign dual-verify (anti-downgrade, fail closed) ---
manifest_sha="$(python3 -c 'import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$MANIFEST")"
printf '{"identity":"ok","manifest_sha256":"%s"}\n' "$manifest_sha" >"$TEST_DIR/cosign-good.json"
printf '{"identity":"https://github.com/evil/repo/.github/workflows/release.yml@refs/tags/v1.0.0","manifest_sha256":"%s"}\n' "$manifest_sha" >"$TEST_DIR/cosign-bad.json"

# Good bundle: pinned issuer + pinned workflow identity + matching blob.
"$INSTALLER" --manifest "$MANIFEST" --verify-mode cosign --cosign-bundle "$TEST_DIR/cosign-good.json" --verify-only

# Wrong signing identity: fake cosign rejects, and the installer must not
# fall back to Ed25519 by retrying with the (here invalid) detach signature.
if "$INSTALLER" --manifest "$MANIFEST" --verify-mode cosign --cosign-bundle "$TEST_DIR/cosign-bad.json" --verify-only; then
  printf 'wrong-identity Cosign bundle was accepted\n' >&2
  exit 1
fi

# Tampered manifest under Cosign: bundle digest no longer matches the blob.
cp -- "$MANIFEST" "$TEST_DIR/cosigned-manifest.backup"
python3 - "$MANIFEST" <<'PY'
import json, sys
from pathlib import Path
path = Path(sys.argv[1])
document = json.loads(path.read_text(encoding="utf-8"))
document["version"] = "9.9.9"
path.write_text(json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
PY
if "$INSTALLER" --manifest "$MANIFEST" --verify-mode cosign --cosign-bundle "$TEST_DIR/cosign-good.json" --verify-only; then
  printf 'tampered manifest was accepted under Cosign mode\n' >&2
  exit 1
fi
mv -- "$TEST_DIR/cosigned-manifest.backup" "$MANIFEST"

# Mode-confusion negatives: bundle in Ed25519 mode, missing bundle, missing binary.
if "$INSTALLER" --manifest "$MANIFEST" --signature "$SIGNATURE" --cosign-bundle "$TEST_DIR/cosign-good.json" --verify-only; then
  printf 'cosign bundle silently accepted in ed25519 mode\n' >&2
  exit 1
fi
if "$INSTALLER" --manifest "$MANIFEST" --verify-mode cosign --verify-only; then
  printf 'cosign mode without a bundle was accepted\n' >&2
  exit 1
fi
if env PATH="$TEST_DIR/test-bin:/usr/bin:/bin" "$INSTALLER" --manifest "$MANIFEST" --verify-mode cosign --cosign-bundle "$TEST_DIR/cosign-good.json" --verify-only; then
  printf 'cosign mode without the cosign binary was accepted (silent fallback)\n' >&2
  exit 1
fi

# Old cosign fails closed at the version precheck (D5(i-A), PAND-147),
# even with an otherwise-valid bundle; refusal names the requirement.
if env RED2PR_TEST_COSIGN_VERSION=2.2.0 "$INSTALLER" --manifest "$MANIFEST" --verify-mode cosign --cosign-bundle "$TEST_DIR/cosign-good.json" --verify-only >"$TEST_DIR/cosign-old.log" 2>&1; then
  printf 'cosign 2.2.0 was accepted (version precheck missing)\n' >&2
  exit 1
fi
grep -Fq 'requires cosign >=3.1.5' "$TEST_DIR/cosign-old.log" || {
  printf 'old-cosign refusal does not name the >=3.1.5 requirement\n' >&2
  cat "$TEST_DIR/cosign-old.log" >&2
  exit 1
}

# --- PAND-24: upgrade / rollback / uninstall dry-runs (macOS mock probes) ---
mac_install() {
  env RED2PR_INSTALL_TESTING=1 RED2PR_INSTALL_TEST_OS=macos \
    RED2PR_INSTALL_TEST_ARCH=arm64 RED2PR_INSTALL_TEST_OS_VERSION=15 \
    RED2PR_INSTALL_TEST_CPUS=4 RED2PR_INSTALL_TEST_RAM_BYTES=8589934592 \
    RED2PR_INSTALL_TEST_DISK_BYTES=21474836480 \
    HOME="$TEST_DIR/home" "$INSTALLER" "$@"
}
snapshot_dir() {
  (cd "$1" && find . -type f | sort | xargs -r sha256sum | sha256sum)
}
mkdir -p -- "$TEST_DIR/home/Library/Application Support/Red2PR/ops-data/secrets"
OPS_DATA="$TEST_DIR/home/Library/Application Support/Red2PR/ops-data"
python3 - "$OPS_DATA" "$MANIFEST_010" <<'PY'
import hashlib, json, pathlib, sys
data = pathlib.Path(sys.argv[1])
manifest010 = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
images = {img["name"]: img["reference"] for img in manifest010["images"]}
pointer = {
    "schema_version": 1,
    "version": "0.1.0",
    "manifest_sha256": hashlib.sha256(pathlib.Path(sys.argv[2]).read_bytes()).hexdigest(),
    "mode": "local",
    "images": images,
    "recorded_at_utc": "2026-01-01T00:00:00+00:00",
}
(data / "current-release.json").write_text(json.dumps(pointer, sort_keys=True, indent=2) + "\n", encoding="utf-8")
previous = dict(pointer, head_at_snapshot="0030_record_run_trigger_function", head_after_upgrade="0030_record_run_trigger_function",
                snapshot_at_utc="2026-01-01T00:00:00+00:00")
(data / "previous-release.json").write_text(json.dumps(previous, sort_keys=True, indent=2) + "\n", encoding="utf-8")
(data / "secrets" / "database_url").write_text("postgresql+psycopg://red2pr:fixture@database:5432/red2pr\n", encoding="utf-8")
PY

ops_before="$(snapshot_dir "$OPS_DATA")"
upgrade_out="$(mac_install --mode local --data-dir "$OPS_DATA" --manifest "$MANIFEST" --signature "$SIGNATURE" --upgrade --dry-run)"
grep -Fq "upgrade 0.1.0 -> 1.0.0-rc.1" <<<"$upgrade_out" || { printf 'upgrade dry-run plan missing version transition\n' >&2; exit 1; }
[[ "$(snapshot_dir "$OPS_DATA")" == "$ops_before" ]] || { printf 'upgrade dry-run mutated the installation fixture\n' >&2; exit 1; }

rollback_out="$(mac_install --mode local --data-dir "$OPS_DATA" --manifest "$MANIFEST_010" --signature "$SIGNATURE_010" --rollback --dry-run)"
grep -Fq "rollback to 0.1.0" <<<"$rollback_out" || { printf 'rollback dry-run plan missing target\n' >&2; exit 1; }
[[ "$(snapshot_dir "$OPS_DATA")" == "$ops_before" ]] || { printf 'rollback dry-run mutated the installation fixture\n' >&2; exit 1; }

# Negative: upgrade to a non-newer version must fail closed.
if mac_install --mode local --data-dir "$OPS_DATA" --manifest "$MANIFEST_010" --signature "$SIGNATURE_010" --upgrade --dry-run; then
  printf 'non-newer upgrade target was accepted\n' >&2
  exit 1
fi
# Negative: upgrade/rollback without pointers must fail closed.
mkdir -p -- "$TEST_DIR/home/Library/Application Support/Red2PR/empty-data"
EMPTY_DATA="$TEST_DIR/home/Library/Application Support/Red2PR/empty-data"
if mac_install --mode local --data-dir "$EMPTY_DATA" --manifest "$MANIFEST" --signature "$SIGNATURE" --upgrade --dry-run; then
  printf 'upgrade without an existing installation was accepted\n' >&2
  exit 1
fi
if mac_install --mode local --data-dir "$EMPTY_DATA" --manifest "$MANIFEST_010" --signature "$SIGNATURE_010" --rollback --dry-run; then
  printf 'rollback without previous-release.json was accepted\n' >&2
  exit 1
fi
# Negative: rollback pointer that disagrees with the verified manifest.
cp -R -- "$OPS_DATA" "$TEST_DIR/home/Library/Application Support/Red2PR/mismatch-data"
python3 - "$TEST_DIR/home/Library/Application Support/Red2PR/mismatch-data/previous-release.json" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
doc = json.loads(path.read_text(encoding="utf-8"))
doc["version"] = "0.2.0"
path.write_text(json.dumps(doc, sort_keys=True, indent=2) + "\n", encoding="utf-8")
PY
if mac_install --mode local --data-dir "$TEST_DIR/home/Library/Application Support/Red2PR/mismatch-data" --manifest "$MANIFEST_010" --signature "$SIGNATURE_010" --rollback --dry-run; then
  printf 'rollback with mismatched previous-release pointer was accepted\n' >&2
  exit 1
fi

# Negative (Code Reviewer Required, NFR-10): differing recorded schema
# heads with no live probe (dry-run) must fail closed.
cp -R -- "$OPS_DATA" "$TEST_DIR/home/Library/Application Support/Red2PR/diffheads-data"
python3 - "$TEST_DIR/home/Library/Application Support/Red2PR/diffheads-data/previous-release.json" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
doc = json.loads(path.read_text(encoding="utf-8"))
doc["head_after_upgrade"] = "0099_future_head"
path.write_text(json.dumps(doc, sort_keys=True, indent=2) + "\n", encoding="utf-8")
PY
if mac_install --mode local --data-dir "$TEST_DIR/home/Library/Application Support/Red2PR/diffheads-data" --manifest "$MANIFEST_010" --signature "$SIGNATURE_010" --rollback --dry-run; then
  printf 'rollback with differing recorded schema heads was accepted in dry-run\n' >&2
  exit 1
fi

# Negative (Security Auditor Low): well-formed but wrong pointer digest.
cp -R -- "$OPS_DATA" "$TEST_DIR/home/Library/Application Support/Red2PR/bogusdigest-data"
python3 - "$TEST_DIR/home/Library/Application Support/Red2PR/bogusdigest-data/previous-release.json" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
doc = json.loads(path.read_text(encoding="utf-8"))
doc["manifest_sha256"] = "f" * 64
path.write_text(json.dumps(doc, sort_keys=True, indent=2) + "\n", encoding="utf-8")
PY
if mac_install --mode local --data-dir "$TEST_DIR/home/Library/Application Support/Red2PR/bogusdigest-data" --manifest "$MANIFEST_010" --signature "$SIGNATURE_010" --rollback --dry-run; then
  printf 'rollback with bogus pointer manifest digest was accepted\n' >&2
  exit 1
fi

uninstall_out="$(mac_install --mode local --data-dir "$OPS_DATA" --manifest "$MANIFEST" --signature "$SIGNATURE" --uninstall --dry-run)"
grep -Fq "preserve data under" <<<"$uninstall_out" || { printf 'uninstall dry-run is not data-preserving by default\n' >&2; exit 1; }
purge_out="$(mac_install --mode local --data-dir "$OPS_DATA" --manifest "$MANIFEST" --signature "$SIGNATURE" --uninstall --purge --confirm-purge --dry-run)"
grep -Fq "is confined and would be removed" <<<"$purge_out" || { printf 'purge dry-run did not confirm confinement\n' >&2; exit 1; }
[[ -d "$OPS_DATA" && "$(snapshot_dir "$OPS_DATA")" == "$ops_before" ]] || { printf 'uninstall/purge dry-run mutated the fixture\n' >&2; exit 1; }

# Negatives: purge discipline and symlink confinement.
if mac_install --mode local --data-dir "$OPS_DATA" --manifest "$MANIFEST" --signature "$SIGNATURE" --uninstall --purge --dry-run; then
  printf 'purge without --confirm-purge was accepted\n' >&2
  exit 1
fi
if mac_install --mode local --data-dir "$OPS_DATA" --manifest "$MANIFEST" --signature "$SIGNATURE" --purge --confirm-purge --dry-run; then
  printf 'purge without --uninstall was accepted\n' >&2
  exit 1
fi
mkdir -p -- "$TEST_DIR/home/Library/Application Support/Red2PR/real-data"
ln -s -- "$TEST_DIR/home/Library/Application Support/Red2PR/real-data" "$TEST_DIR/home/Library/Application Support/Red2PR/link-data"
if mac_install --mode local --data-dir "$TEST_DIR/home/Library/Application Support/Red2PR/link-data" --manifest "$MANIFEST" --signature "$SIGNATURE" --uninstall --purge --confirm-purge --dry-run; then
  printf 'purge through a symlink component was accepted\n' >&2
  exit 1
fi

# --- PAND-49: worker upgrade dry-run without any database secret file ---
WORKER_DATA="$TEST_DIR/home/Library/Application Support/Red2PR/worker-data"
mkdir -p -- "$WORKER_DATA"
python3 - "$WORKER_DATA" "$MANIFEST_010" <<'PY'
import hashlib, json, pathlib, sys
data = pathlib.Path(sys.argv[1])
manifest010 = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
images = {img["name"]: img["reference"] for img in manifest010["images"]}
pointer = {
    "schema_version": 1,
    "version": "0.1.0",
    "manifest_sha256": hashlib.sha256(pathlib.Path(sys.argv[2]).read_bytes()).hexdigest(),
    "mode": "worker",
    "images": images,
    "recorded_at_utc": "2026-01-01T00:00:00+00:00",
}
(data / "current-release.json").write_text(json.dumps(pointer, sort_keys=True, indent=2) + "\n", encoding="utf-8")
PY
worker_upgrade_out="$(mac_install --mode worker --data-dir "$WORKER_DATA" --manifest "$MANIFEST" --signature "$SIGNATURE" --upgrade --dry-run)"
grep -Fq "upgrade 0.1.0 -> 1.0.0-rc.1" <<<"$worker_upgrade_out" || { printf 'worker upgrade dry-run plan missing version transition\n' >&2; exit 1; }
[[ ! -e "$WORKER_DATA/secrets/database_url" ]] || { printf 'worker upgrade dry-run created a control-plane database secret\n' >&2; exit 1; }

# --- PAND-49: standalone flat GitHub Release layout (no ../compose) ---
FLAT_DIR="$TEST_DIR/flat-release"
mkdir -p -- "$FLAT_DIR"
cp -- "$TEST_DIR/deploy/install/install.sh" "$TEST_DIR/deploy/install/trust-root.pub" "$TEST_DIR/deploy/install/trust-root.revoked" "$FLAT_DIR/"
cp -- "$TEST_DIR/deploy/security/sign_release.py" "$FLAT_DIR/"
cp -R -- "$TEST_DIR/deploy/compose" "$FLAT_DIR/compose"
cp -- "$MANIFEST" "$FLAT_DIR/release-manifest.json"
cp -- "$SIGNATURE" "$FLAT_DIR/release-manifest.sig"
chmod 700 "$FLAT_DIR/install.sh"
"$FLAT_DIR/install.sh" --verify-only
RED2PR_HTTP_PORT="$http_port" "$FLAT_DIR/install.sh" --mode local --data-dir "/var/lib/red2pr/installer-flat-$$" --dry-run
[[ ! -e "/var/lib/red2pr/installer-flat-$$" ]] || { printf 'flat-layout dry-run created data: %s\n' "/var/lib/red2pr/installer-flat-$$" >&2; exit 1; }

# Flat variant: compose payloads only inside the contracts archive.
FLAT_TAR_DIR="$TEST_DIR/flat-tarball-release"
mkdir -p -- "$FLAT_TAR_DIR"
cp -- "$TEST_DIR/deploy/install/install.sh" "$TEST_DIR/deploy/install/trust-root.pub" "$TEST_DIR/deploy/install/trust-root.revoked" "$FLAT_TAR_DIR/"
cp -- "$TEST_DIR/deploy/security/sign_release.py" "$FLAT_TAR_DIR/"
cp -- "$TEST_DIR/red2pr-contracts-v1.0.0-rc.1.tar.gz" "$FLAT_TAR_DIR/"
chmod 700 "$FLAT_TAR_DIR/install.sh"
"$FLAT_TAR_DIR/install.sh" --manifest "$MANIFEST" --signature "$SIGNATURE" --verify-only
# Review HIGH-1: --verify-only authenticates the archive (digest +
# confinement) but extracts nothing.
[[ ! -e "$FLAT_TAR_DIR/deploy" ]] || { printf 'verify-only extracted the contracts archive\n' >&2; exit 1; }
FLAT_TMPDIR="$TEST_DIR/flat-tmpdir"
mkdir -p -- "$FLAT_TMPDIR"
TMPDIR="$FLAT_TMPDIR" RED2PR_HTTP_PORT="$http_port" "$FLAT_TAR_DIR/install.sh" --mode worker --data-dir "/var/lib/red2pr/installer-flat-tar-$$" --manifest "$MANIFEST" --signature "$SIGNATURE" --dry-run
# PA H-2: extraction is ephemeral ($TMPDIR staging, EXIT-cleaned), so a
# dry-run leaves zero files beside the installer; reaching the compose
# preflight above already proves the payload was found and extracted.
[[ ! -e "$FLAT_TAR_DIR/deploy" ]] || { printf 'dry-run left extracted payload beside the flat installer\n' >&2; exit 1; }
# PA round-3: EXIT cleanup actually runs — no leaked staging in TMPDIR.
[[ -z "$(ls -A "$FLAT_TMPDIR")" ]] || { printf 'contracts staging leaked in TMPDIR: %s\n' "$(ls -A "$FLAT_TMPDIR")" >&2; exit 1; }
[[ ! -e "/var/lib/red2pr/installer-flat-tar-$$" ]] || { printf 'flat-tarball dry-run created data: %s\n' "/var/lib/red2pr/installer-flat-tar-$$" >&2; exit 1; }

# PAND-51: with several release tarballs coexisting beside the flat
# installer, payload selection must bind to the exact artifact name
# signed into the manifest — never the first alphabetical glob match
# (the v0.0.1 decoy sorts before the signed v1.0.0-rc.1 archive).
MULTI_DIR="$TEST_DIR/flat-multi-release"
mkdir -p -- "$MULTI_DIR"
cp -- "$TEST_DIR/deploy/install/install.sh" "$TEST_DIR/deploy/install/trust-root.pub" "$TEST_DIR/deploy/install/trust-root.revoked" "$MULTI_DIR/"
cp -- "$TEST_DIR/deploy/security/sign_release.py" "$MULTI_DIR/"
cp -- "$TEST_DIR/red2pr-contracts-v1.0.0-rc.1.tar.gz" "$MULTI_DIR/"
printf 'not the signed payload\n' >"$MULTI_DIR/red2pr-contracts-v0.0.1.tar.gz"
chmod 700 "$MULTI_DIR/install.sh"
"$MULTI_DIR/install.sh" --manifest "$MANIFEST" --signature "$SIGNATURE" --verify-only
# Negative: only the decoy present (manifest-bound archive missing)
# must fail closed instead of falling back to the glob.
MULTI_MISSING_DIR="$TEST_DIR/flat-multi-missing"
mkdir -p -- "$MULTI_MISSING_DIR"
cp -- "$TEST_DIR/deploy/install/install.sh" "$TEST_DIR/deploy/install/trust-root.pub" "$TEST_DIR/deploy/install/trust-root.revoked" "$MULTI_MISSING_DIR/"
cp -- "$TEST_DIR/deploy/security/sign_release.py" "$MULTI_MISSING_DIR/"
printf 'not the signed payload\n' >"$MULTI_MISSING_DIR/red2pr-contracts-v0.0.1.tar.gz"
chmod 700 "$MULTI_MISSING_DIR/install.sh"
if "$MULTI_MISSING_DIR/install.sh" --manifest "$MANIFEST" --signature "$SIGNATURE" --verify-only; then
  printf 'installer accepted a non-manifest-bound contracts tarball\n' >&2
  exit 1
fi

# PA round-3 / Security HIGH + PAND-51: flat-tarball SERVER mode
# persists the Caddyfile into the canonical config dir (the staging
# DEPLOY_DIR is deleted at EXIT, which would strand the Caddy bind
# source on first restart) ONLY after artifact staging succeeds. The
# fake runtime + unstaged artifacts make do_install fail at download
# BEFORE the deferred persist, so the persisted config must stay
# untouched — a rejected install mutates nothing; staging must still
# be cleaned up.
SERVER_HOME="$TEST_DIR/server-home"
SERVER_DATA="$SERVER_HOME/.local/share/red2pr/installer-flat-server-$$"
mkdir -p -- "$SERVER_HOME/.local/share/red2pr"
if ! HOME="$SERVER_HOME" RED2PR_FQDN=red2pr.example.com \
  RED2PR_HTTP_PORT="$http_port" RED2PR_HTTPS_PORT="$https_port" \
  RED2PR_MTLS_PORT="$http_port" RED2PR_BOOTSTRAP_PORT="$https_port" \
  TMPDIR="$FLAT_TMPDIR" \
  "$FLAT_TAR_DIR/install.sh" --mode server --data-dir "$SERVER_DATA" --manifest "$MANIFEST" --signature "$SIGNATURE" >"$TEST_DIR/flat-server.log" 2>&1; then
  : # expected: artifact download is unfetchable in this harness
fi
[[ ! -f "$SERVER_DATA/config/Caddyfile" ]] || { printf 'server-mode Caddyfile persisted before staging succeeded (PAND-51 ordering regression)\n' >&2; cat "$TEST_DIR/flat-server.log" >&2; rm -rf -- "$SERVER_HOME"; exit 1; }
rm -rf -- "$SERVER_HOME"
[[ -z "$(ls -A "$FLAT_TMPDIR")" ]] || { printf 'contracts staging leaked in TMPDIR after server install attempt: %s\n' "$(ls -A "$FLAT_TMPDIR")" >&2; exit 1; }
[[ ! -e "$FLAT_TAR_DIR/deploy" ]] || { printf 'server install wrote extracted payload beside the flat installer\n' >&2; exit 1; }

# --- PAND-49 review HIGH-1: hostile contracts archives are refused ---
# (a) Traversal member (deploy/compose/../../sign_release.py) in an
# archive whose digest IS signed into the manifest: confinement checks
# must refuse it before extraction, leaving the verifier untouched.
HOSTILE_DIR="$TEST_DIR/flat-hostile-release"
mkdir -p -- "$HOSTILE_DIR"
cp -- "$TEST_DIR/deploy/install/install.sh" "$TEST_DIR/deploy/install/trust-root.pub" "$TEST_DIR/deploy/install/trust-root.revoked" "$HOSTILE_DIR/"
cp -- "$TEST_DIR/deploy/security/sign_release.py" "$HOSTILE_DIR/"
python3 - "$TEST_DIR" "$HOSTILE_DIR" <<'PY'
import hashlib, io, json, pathlib, sys, tarfile
root = pathlib.Path(sys.argv[1]); hostile_dir = pathlib.Path(sys.argv[2])
def add_bytes(tf, name, data):
    info = tarfile.TarInfo(name); info.size = len(data); info.mtime = 0
    tf.addfile(info, io.BytesIO(data))
archive = hostile_dir / "red2pr-contracts-v1.0.0-rc.1.tar.gz"
with tarfile.open(archive, "w:gz") as tf:
    add_bytes(tf, "deploy/compose/compose.local.yml", b"pwned: true\n")
    add_bytes(tf, "deploy/compose/../../sign_release.py", b"PWNED\n")
draft = json.loads((root / "draft.json").read_text(encoding="utf-8"))
sha = hashlib.sha256(archive.read_bytes()).hexdigest()
for artifact in draft["artifacts"]:
    if artifact["name"] == archive.name:
        artifact["sha256"] = sha
(root / "hostile-draft.json").write_text(json.dumps(draft), encoding="utf-8")
PY
chmod 700 "$HOSTILE_DIR/install.sh"
python3 "$TEST_DIR/deploy/security/sign_release.py" sign --input "$TEST_DIR/hostile-draft.json" --key "$TEST_DIR/test-private.pem" --output "$HOSTILE_DIR/hostile-manifest.json" --signature "$HOSTILE_DIR/hostile-manifest.sig"
signer_before="$(sha256sum "$HOSTILE_DIR/sign_release.py" | cut -d' ' -f1)"
if "$HOSTILE_DIR/install.sh" --manifest "$HOSTILE_DIR/hostile-manifest.json" --signature "$HOSTILE_DIR/hostile-manifest.sig" --verify-only; then
  printf 'hostile contracts archive with traversal member was accepted\n' >&2
  exit 1
fi
[[ "$(sha256sum "$HOSTILE_DIR/sign_release.py" | cut -d' ' -f1)" == "$signer_before" ]] || { printf 'hostile archive overwrote the sibling sign_release.py verifier\n' >&2; exit 1; }
[[ ! -e "$HOSTILE_DIR/deploy" ]] || { printf 'hostile archive was extracted despite confinement refusal\n' >&2; exit 1; }

# (b) Tampered archive bytes: digest no longer matches the signed
# manifest entry, so authentication must refuse before extraction.
TAMPER_DIR="$TEST_DIR/flat-tamper-release"
mkdir -p -- "$TAMPER_DIR"
cp -- "$TEST_DIR/deploy/install/install.sh" "$TEST_DIR/deploy/install/trust-root.pub" "$TEST_DIR/deploy/install/trust-root.revoked" "$TAMPER_DIR/"
cp -- "$TEST_DIR/deploy/security/sign_release.py" "$TAMPER_DIR/"
cp -- "$TEST_DIR/red2pr-contracts-v1.0.0-rc.1.tar.gz" "$TAMPER_DIR/"
printf 'x' >>"$TAMPER_DIR/red2pr-contracts-v1.0.0-rc.1.tar.gz"
chmod 700 "$TAMPER_DIR/install.sh"
signer_before="$(sha256sum "$TAMPER_DIR/sign_release.py" | cut -d' ' -f1)"
if "$TAMPER_DIR/install.sh" --manifest "$MANIFEST" --signature "$SIGNATURE" --verify-only; then
  printf 'tampered contracts archive (digest mismatch) was accepted\n' >&2
  exit 1
fi
[[ "$(sha256sum "$TAMPER_DIR/sign_release.py" | cut -d' ' -f1)" == "$signer_before" ]] || { printf 'tampered archive altered the sibling verifier\n' >&2; exit 1; }
[[ ! -e "$TAMPER_DIR/deploy" ]] || { printf 'tampered archive was extracted despite digest refusal\n' >&2; exit 1; }

printf 'installer signed-manifest, topology and macOS dry-runs, port/runtime negatives, tamper, revoke, path-guard, cosign, upgrade/rollback/uninstall dry-run tests passed\n'
