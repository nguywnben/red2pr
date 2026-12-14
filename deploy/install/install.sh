#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# PAND-49 payload layout resolution (completed after argument parsing so
# --help never mutates the filesystem): monorepo layout (deploy/install
# beside deploy/compose + deploy/security) OR flat standalone GitHub
# Release layout (install.sh with sign_release.py and compose/ — or a
# red2pr-contracts-<tag>.tar.gz carrying deploy/compose/ — as siblings).
DEPLOY_DIR=""
SECURITY_DIR="$SCRIPT_DIR"
if [[ -d "$SCRIPT_DIR/compose" && -f "$SCRIPT_DIR/sign_release.py" ]]; then
  DEPLOY_DIR="$(cd -- "$SCRIPT_DIR/compose" && pwd -P)"
elif [[ -d "$SCRIPT_DIR/deploy/compose" && -f "$SCRIPT_DIR/sign_release.py" ]]; then
  DEPLOY_DIR="$(cd -- "$SCRIPT_DIR/deploy/compose" && pwd -P)"
elif [[ -d "$SCRIPT_DIR/../compose" && -d "$SCRIPT_DIR/../security" ]]; then
  DEPLOY_DIR="$(cd -- "$SCRIPT_DIR/../compose" && pwd -P)"
  SECURITY_DIR="$(cd -- "$SCRIPT_DIR/../security" && pwd -P)"
fi
MODE=local
DATA_DIR="${RED2PR_DATA_DIR:-}"
MANIFEST="${RED2PR_RELEASE_MANIFEST:-$SCRIPT_DIR/release-manifest.json}"
SIGNATURE="${RED2PR_RELEASE_SIGNATURE:-$SCRIPT_DIR/release-manifest.sig}"
DRY_RUN=0
VERIFY_ONLY=0
RESUME=0
OPERATION=install
VERIFY_MODE="${RED2PR_VERIFY_MODE:-ed25519}"
COSIGN_BUNDLE="${RED2PR_COSIGN_BUNDLE:-}"
# Pinned release-workflow identity for keyless Cosign verification (PAND-24).
# Hardcoded in both installers (Security Auditor): only the tagged release
# workflow of this repository may sign manifests. The tail anchor accepts
# only an exact v<semver> tag with an optional -prerelease suffix (PAND-26).
COSIGN_OIDC_ISSUER="https://token.actions.githubusercontent.com"
COSIGN_IDENTITY_REGEXP='^https://github\.com/nguywnben/red2pr/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$'
PURGE=0
CONFIRM_PURGE=0

fail() { printf 'red2pr installer: %s\n' "$*" >&2; exit 2; }

# Ephemeral installer temp dirs (contracts extraction staging, probe
# manifest copy) cleaned on EXIT, chained with the artifact-staging
# cleanup. Defined beside fail() BEFORE any trap registration below
# (PA round-3: a late definition both clobbered contracts_stage_dir
# and left the EXIT handler undefined on early failures).
contracts_stage_dir=""
probe_manifest_tmp=""
cleanup_installer_temps() {
  [[ -n "${contracts_stage_dir:-}" && -d "$contracts_stage_dir" ]] && rm -rf -- "$contracts_stage_dir"
  contracts_stage_dir=""
  [[ -n "${probe_manifest_tmp:-}" && -f "$probe_manifest_tmp" ]] && rm -f -- "$probe_manifest_tmp"
  probe_manifest_tmp=""
  if declare -F cleanup_stage >/dev/null 2>&1; then cleanup_stage; fi
}
needs_restart() { printf 'red2pr installer: needs_restart: %s\n' "$*" >&2; exit 3; }

while (($#)); do
  case "$1" in
    --mode) (($# >= 2)) || fail '--mode requires local, server, or worker'; MODE="$2"; shift 2 ;;
    --data-dir) (($# >= 2)) || fail '--data-dir requires a path'; DATA_DIR="$2"; shift 2 ;;
    --manifest) (($# >= 2)) || fail '--manifest requires a path'; MANIFEST="$2"; shift 2 ;;
    --signature) (($# >= 2)) || fail '--signature requires a path'; SIGNATURE="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --verify-only) VERIFY_ONLY=1; shift ;;
    --resume) RESUME=1; shift ;;
    --verify-mode) (($# >= 2)) || fail '--verify-mode requires ed25519 or cosign'; VERIFY_MODE="$2"; shift 2 ;;
    --cosign-bundle) (($# >= 2)) || fail '--cosign-bundle requires a path'; COSIGN_BUNDLE="$2"; shift 2 ;;
    --upgrade) [[ "$OPERATION" == install ]] || fail 'only one operation flag may be given'; OPERATION=upgrade; shift ;;
    --rollback) [[ "$OPERATION" == install ]] || fail 'only one operation flag may be given'; OPERATION=rollback; shift ;;
    --uninstall) [[ "$OPERATION" == install ]] || fail 'only one operation flag may be given'; OPERATION=uninstall; shift ;;
    --purge) PURGE=1; shift ;;
    --confirm-purge) CONFIRM_PURGE=1; shift ;;
    -h|--help)
      cat <<'EOF'
Usage: install.sh [--mode local|server|worker] [--data-dir PATH]
                  [--manifest PATH] [--signature PATH]
                  [--verify-mode ed25519|cosign] [--cosign-bundle PATH]
                  [--upgrade|--rollback|--uninstall [--purge --confirm-purge]]
                  [--dry-run|--verify-only] [--resume]
Verification is anti-downgrade: the default --verify-mode ed25519 checks the
offline Ed25519 signature against the pinned trust root before any network
access, image pulls, service starts, or filesystem changes. The explicit
--verify-mode cosign requires --cosign-bundle and checks the manifest with
keyless Cosign against the pinned GitHub Actions OIDC issuer and this
repository's tagged release-workflow identity. There is no silent fallback
between modes. Documented verify modes (ADR-058): --verify-mode ed25519 is
the offline development-trust-root path and is NOT the public GitHub
Release signature path until the owner offline HSM ceremony replaces
trust-root.pub and publishes detached .sig assets; --verify-mode cosign is
the public GitHub Release path. trust-root.pub is never bundled inside the
release it verifies. --upgrade preserves secrets, config, and data volumes and
migrates the schema before rolling services; --rollback restores the
previous release pointer only after a schema-compatibility check;
--upgrade never swaps the database server image in place across libc
families (guarded logical dump/restore, ADR-060) and --rollback never
changes the database image;
--uninstall stops services and preserves data unless --purge --confirm-purge
is given. The installer never installs a container runtime or changes host
firewall/security settings.
EOF
      exit 0
      ;;
    *) fail "unknown argument: $1" ;;
  esac
done

[[ "$MODE" == local || "$MODE" == server || "$MODE" == worker ]] || fail 'unsupported mode'
[[ "$VERIFY_MODE" == ed25519 || "$VERIFY_MODE" == cosign ]] || fail 'unsupported verify mode; expected ed25519 or cosign'
if [[ "$VERIFY_MODE" == ed25519 && -n "$COSIGN_BUNDLE" ]]; then
  fail '--cosign-bundle requires explicit --verify-mode cosign (no silent mode fallback)'
fi
if [[ "$PURGE" == 1 && "$OPERATION" != uninstall ]]; then
  fail '--purge is only valid together with --uninstall'
fi
if [[ "$CONFIRM_PURGE" == 1 && "$PURGE" != 1 ]]; then
  fail '--confirm-purge requires --purge'
fi
if [[ "$RESUME" == 1 && "$OPERATION" != install ]]; then
  fail '--resume is only valid for a fresh install'
fi
if [[ "$PURGE" == 1 && "$CONFIRM_PURGE" != 1 ]]; then
  fail '--purge requires --confirm-purge; refusing to delete data without explicit confirmation'
fi
command -v python3 >/dev/null || fail 'Python 3.12 is required for strict manifest validation'
python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)' || fail 'Python 3.12 or newer is required for strict manifest validation'
[[ -f "$MANIFEST" ]] || fail 'signed release manifest is required'

# Flat-layout resolution (PAND-49, review-hardened): when no compose
# directory exists beside install.sh, the payload comes from the
# red2pr-contracts-<tag>.tar.gz Release asset. That archive is NOT
# extracted here: extraction is deferred until after the signed-manifest
# verification below, where its SHA-256 is bound to the signed manifest
# artifact entry and every member is confinement-checked before
# anything is extracted (never trust an unauthenticated archive, and
# never let its members escape deploy/compose/).
if [[ -z "$DEPLOY_DIR" ]]; then
  [[ -f "$SCRIPT_DIR/sign_release.py" ]] || fail 'standalone layout requires sign_release.py beside install.sh (flat GitHub Release assets)'
fi
[[ -f "$SECURITY_DIR/sign_release.py" ]] || fail 'cannot locate sign_release.py: expected ../security/sign_release.py (monorepo) or ./sign_release.py (standalone)'

# --- Release verification (before ANY mutation, network, or service action) ---
# Both modes enforce the strict manifest schema (SHA-256 artifact digests and
# @sha256:-pinned image references) via sign_release.py validate. Modes never
# fall back into each other: a failed Cosign check does not retry Ed25519 and
# vice versa.
if [[ "$VERIFY_MODE" == ed25519 ]]; then
  [[ -f "$SIGNATURE" ]] || fail 'signed release manifest and detached signature are required'
  command -v openssl >/dev/null || fail 'OpenSSL 3 is required for offline signature verification'
  OPENSSL_VERSION="$(openssl version)"
  [[ "$OPENSSL_VERSION" == OpenSSL\ 3.* ]] || fail 'OpenSSL 3 is required for offline signature verification'
  TRUST_ROOT="$SCRIPT_DIR/trust-root.pub"
  REVOKED_KEYS="$SCRIPT_DIR/trust-root.revoked"
  [[ -f "$TRUST_ROOT" ]] || fail 'pinned offline trust root is missing'
  MANIFEST_KEY_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["key_id"])' "$MANIFEST")" || fail 'manifest key identifier is missing'
  TRUST_KEY_ID="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$TRUST_ROOT")"
  [[ "$MANIFEST_KEY_ID" == "$TRUST_KEY_ID" ]] || fail 'manifest key identifier does not match the pinned trust root'
  if [[ -f "$REVOKED_KEYS" ]] && awk '!/^[[:space:]]*#/ && NF {print $1}' "$REVOKED_KEYS" | grep -Fxq "$MANIFEST_KEY_ID"; then
    fail 'release signing key is revoked'
  fi
  python3 "$SECURITY_DIR/sign_release.py" validate --input "$MANIFEST" >/dev/null || fail 'manifest schema validation failed'
  openssl pkeyutl -verify -rawin -pubin -inkey "$TRUST_ROOT" -in "$MANIFEST" -sigfile "$SIGNATURE" >/dev/null 2>&1 || fail 'release signature verification failed'
  printf 'Verified signed release manifest (key %s).\n' "${MANIFEST_KEY_ID:0:12}"
else
  [[ -n "$COSIGN_BUNDLE" && -f "$COSIGN_BUNDLE" ]] || fail '--verify-mode cosign requires an existing --cosign-bundle file'
  command -v cosign >/dev/null || fail 'Cosign is required for --verify-mode cosign; refusing to fall back to Ed25519'
  # Version precheck (D5(i-A), PAND-147): cosign <3.1.5 rejects published
  # keyless bundles with an opaque "bundle does not contain cert" error.
  # Fail here, before verification, naming the found and required versions.
  # Mirrors the guard in apps/cli/tests/published_upgrade_rehearsal.sh.
  COSIGN_VERSION_RAW="$(cosign version 2>/dev/null || true)"
  COSIGN_VERSION="$(printf '%s\n' "$COSIGN_VERSION_RAW" | grep '^GitVersion:' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
  if [[ -z "$COSIGN_VERSION" ]]; then
    COSIGN_VERSION="$(printf '%s\n' "$COSIGN_VERSION_RAW" | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
  fi
  if [[ ! "$COSIGN_VERSION" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+) ]]; then
    fail "could not determine cosign version (output: '${COSIGN_VERSION_RAW:-<none>}'); cosign >=3.1.5 is required - install cosign >=3.1.5 and retry"
  fi
  COSIGN_MAJOR=$((10#${BASH_REMATCH[1]})); COSIGN_MINOR=$((10#${BASH_REMATCH[2]})); COSIGN_PATCH=$((10#${BASH_REMATCH[3]}))
  if (( COSIGN_MAJOR < 3 || (COSIGN_MAJOR == 3 && COSIGN_MINOR < 1) || (COSIGN_MAJOR == 3 && COSIGN_MINOR == 1 && COSIGN_PATCH < 5) )); then
    fail "cosign v$COSIGN_VERSION is too old: bundle verification requires cosign >=3.1.5 - upgrade cosign to >=3.1.5 and retry"
  fi
  python3 "$SECURITY_DIR/sign_release.py" validate --input "$MANIFEST" >/dev/null || fail 'manifest schema validation failed'
  cosign verify-blob --bundle "$COSIGN_BUNDLE" \
    --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" \
    --certificate-identity-regexp "$COSIGN_IDENTITY_REGEXP" \
    "$MANIFEST" >/dev/null 2>&1 || fail 'Cosign bundle verification failed (issuer/identity pin mismatch or invalid bundle); refusing to fall back'
  printf 'Verified release manifest via Cosign keyless bundle (pinned issuer and workflow identity).\n'
fi

RELEASE_VERSION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["version"])' "$MANIFEST")" || fail 'manifest version is missing'
MANIFEST_SHA256="$(python3 -c 'import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$MANIFEST")"

# Contracts-tarball authentication + confined extraction (PAND-49 review
# fix for Code Reviewer Required + Security Auditor HIGH-1): runs only
# after signature/schema verification above. The archive SHA-256 must
# match the signed manifest artifact entry of the same basename; every
# member must be a regular file/dir whose normalized POSIX path equals
# its raw name (no absolute, "..", "//", or "./" smuggling — a raw
# prefix test alone lets deploy/compose/../../sign_release.py escape);
# extraction goes to a staging dir and every resolved target must stay
# under staging/deploy/compose before anything moves into place.
# --verify-only runs both authentication checks but extracts nothing.
# The archive is resolved by the exact artifact name signed into the
# manifest (never a first-glob match), so coexisting release tarballs
# cannot steer payload selection (PAND-51).
if [[ -z "$DEPLOY_DIR" ]]; then
  manifest_contracts_name="$(python3 - "$MANIFEST" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
for artifact in doc.get("artifacts", []):
    name = str(artifact.get("name", ""))
    if (
        name.startswith("red2pr-contracts-")
        and name.endswith(".tar.gz")
        and "/" not in name
        and "\\" not in name
    ):
        print(name)
        break
PY
)" || fail 'signed manifest names no red2pr-contracts-*.tar.gz artifact; refusing flat-tarball payload discovery'
  [[ -n "$manifest_contracts_name" ]] || fail 'signed manifest names no red2pr-contracts-*.tar.gz artifact; refusing flat-tarball payload discovery'
  contracts_archive="$SCRIPT_DIR/$manifest_contracts_name"
  [[ -f "$contracts_archive" ]] || fail "manifest-bound contracts archive is missing beside install.sh: $manifest_contracts_name"
  python3 - "$contracts_archive" "$MANIFEST" <<'PY' || fail 'contracts archive is not authenticated by the signed manifest or fails confinement checks; refusing to use it'
import hashlib, json, sys, tarfile
from pathlib import Path, PurePosixPath
archive = Path(sys.argv[1])
manifest = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
entry = next((a for a in manifest.get("artifacts", []) if a.get("name") == archive.name), None)
if entry is None:
    raise SystemExit(f"no manifest artifact entry for {archive.name}")
digest = hashlib.sha256()
with archive.open("rb") as handle:
    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
        digest.update(chunk)
if digest.hexdigest() != entry.get("sha256"):
    raise SystemExit(f"contracts archive digest mismatch for {archive.name}")
with tarfile.open(archive, "r:gz") as tf:
    has_local_compose = False
    for member in tf.getmembers():
        if not (member.isfile() or member.isdir()):
            raise SystemExit(f"non-regular member in contracts archive: {member.name!r}")
        raw = member.name.rstrip("/")
        normalized = PurePosixPath(raw)
        if normalized.is_absolute() or ".." in normalized.parts or str(normalized) != raw:
            raise SystemExit(f"unconfined member in contracts archive: {member.name!r}")
        if normalized == PurePosixPath("deploy/compose/compose.local.yml") and member.isfile():
            has_local_compose = True
    if not has_local_compose:
        raise SystemExit("contracts archive carries no deploy/compose payload")
PY
  if (( ! VERIFY_ONLY )); then
    # Ephemeral staging (cleaned on EXIT via cleanup_installer_temps):
    # DEPLOY_DIR points into $TMPDIR, so --dry-run and read-only script
    # directories work with zero writes beside install.sh (PA H-2).
    contracts_stage_dir="$(mktemp -d "${TMPDIR:-/tmp}/red2pr-contracts.XXXXXX")" || fail 'cannot create contracts extraction staging directory'
    trap cleanup_installer_temps EXIT
    python3 - "$contracts_archive" "$contracts_stage_dir" <<'PY' || fail 'contracts archive extraction failed confinement assertions; refusing to install payloads'
import sys, tarfile
from pathlib import Path, PurePosixPath
archive = Path(sys.argv[1])
staging = Path(sys.argv[2]).resolve()
prefix = PurePosixPath("deploy/compose")
with tarfile.open(archive, "r:gz") as tf:
    members = []
    for member in tf.getmembers():
        normalized = PurePosixPath(member.name.rstrip("/"))
        if normalized == prefix or prefix in normalized.parents:
            members.append(member)
    if not members:
        raise SystemExit("contracts archive carries no deploy/compose payload")
    tf.extractall(staging, members=members, filter="data")
    root = (staging / "deploy/compose").resolve()
    for member in members:
        target = (staging / member.name.rstrip("/")).resolve()
        if target != root and not target.is_relative_to(root):
            raise SystemExit(f"member escapes compose payload root: {member.name!r}")
PY
    DEPLOY_DIR="$(cd -- "$contracts_stage_dir/deploy/compose" && pwd -P)"
  else
    DEPLOY_DIR="$SCRIPT_DIR/deploy/compose"
  fi
fi

if ((VERIFY_ONLY)); then
  exit 0
fi
[[ -f "$DEPLOY_DIR/compose.local.yml" ]] || fail 'cannot locate compose payloads: expected ../compose (monorepo), ./compose, or red2pr-contracts-*.tar.gz beside install.sh'

MOCK_OS="${RED2PR_INSTALL_TEST_OS:-}"
if [[ -n "$MOCK_OS" ]]; then
  [[ "$DRY_RUN" == 1 && "${RED2PR_INSTALL_TESTING:-}" == 1 ]] || fail 'mock OS probes are only available in explicit test dry-runs'
  OS_NAME="$MOCK_OS"
  ARCH="${RED2PR_INSTALL_TEST_ARCH:-}"
  OS_VERSION="${RED2PR_INSTALL_TEST_OS_VERSION:-}"
  CPU_COUNT="${RED2PR_INSTALL_TEST_CPUS:-}"
  RAM_BYTES="${RED2PR_INSTALL_TEST_RAM_BYTES:-}"
  DISK_BYTES="${RED2PR_INSTALL_TEST_DISK_BYTES:-}"
  [[ -n "$ARCH" && -n "$CPU_COUNT" && -n "$RAM_BYTES" && -n "$DISK_BYTES" ]] || fail 'mock OS probe values are incomplete'
else
  case "$(uname -s)" in
    Linux)
      # shellcheck disable=SC1091
      OS_NAME="$(. /etc/os-release 2>/dev/null; printf '%s' "${ID:-unknown}")"
      ARCH="$(uname -m)"
      # shellcheck disable=SC1091
      OS_VERSION="$(. /etc/os-release 2>/dev/null; printf '%s' "${VERSION_ID:-0}")"
      CPU_COUNT="$(getconf _NPROCESSORS_ONLN)"
      RAM_BYTES="$(awk '/MemTotal:/ {printf "%.0f\n", $2 * 1024}' /proc/meminfo)"
      ;;
    Darwin)
      OS_NAME=macos
      ARCH="$(uname -m)"
      OS_VERSION="$(sw_vers -productVersion | cut -d . -f 1)"
      CPU_COUNT="$(sysctl -n hw.physicalcpu)"
      RAM_BYTES="$(sysctl -n hw.memsize)"
      ;;
    *) fail 'supported hosts are Ubuntu/Debian Linux or macOS 15+ ARM64' ;;
  esac
  if [[ -z "$DATA_DIR" ]]; then
    case "$OS_NAME" in
      linux|ubuntu|debian)
        # Root installs and hosts with a pre-provisioned writable
        # /var/lib/red2pr keep the system default; everyone else gets the
        # per-user XDG-style default instead of a root-only dead end
        # (ADR-058). Purge confinement already accepts both roots.
        if [[ "${EUID:-$(id -u)}" == 0 || (-d /var/lib/red2pr && -w /var/lib/red2pr) ]]; then
          DATA_DIR=/var/lib/red2pr
        else
          DATA_DIR="$HOME/.local/share/red2pr"
        fi
        ;;
      macos) DATA_DIR="$HOME/Library/Application Support/Red2PR" ;;
      *) fail "unsupported operating system: $OS_NAME" ;;
    esac
  fi
  DISK_PATH="$DATA_DIR"
  while [[ ! -e "$DISK_PATH" && "$DISK_PATH" != / && "$DISK_PATH" != . ]]; do DISK_PATH="$(dirname -- "$DISK_PATH")"; done
  if [[ "$OS_NAME" == macos ]]; then
    DISK_BYTES="$(df -Pk "$DISK_PATH" | awk 'NR==2 {printf "%.0f\n", $4 * 1024}')"
  else
    DISK_BYTES="$(df -P -B1 "$DISK_PATH" | awk 'NR==2 {printf "%.0f\n", $4}')"
  fi
fi

case "$OS_NAME" in
  ubuntu|debian|linux) PROFILE_OS=linux ;;
  macos) PROFILE_OS=macos ;;
  *) fail "unsupported operating system: $OS_NAME" ;;
esac

if ((RESUME)); then
  [[ -f "$DATA_DIR/install-state.json" ]] || fail 'no installer checkpoint exists to resume'
  python3 - "$DATA_DIR/install-state.json" "$MANIFEST" "$MODE" "$DATA_DIR" <<'PY'
import hashlib, json, pathlib, sys
checkpoint = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
manifest_digest = hashlib.sha256(pathlib.Path(sys.argv[2]).read_bytes()).hexdigest()
if checkpoint.get("phase") != "needs_restart" or checkpoint.get("manifest_sha256") != manifest_digest:
    raise SystemExit("installer checkpoint does not match this signed manifest")
if checkpoint.get("mode") != sys.argv[3] or checkpoint.get("data_dir") != str(pathlib.Path(sys.argv[4]).resolve()):
    raise SystemExit("installer checkpoint arguments changed; restart installation explicitly")
PY
fi

CANONICAL_DATA_DIR="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$DATA_DIR")"
LINUX_HOME_DATA_DIR="$(python3 -c 'import os,sys; print(os.path.realpath(os.path.join(sys.argv[1], ".local", "share", "red2pr")))' "$HOME")"
case "$PROFILE_OS:$CANONICAL_DATA_DIR" in
  linux:/|linux:/root|linux:/home|linux:/etc|linux:/usr|linux:/var|linux:/opt|linux:/tmp|linux:/root/*|linux:/home/*|linux:/etc/*|linux:/usr/*|linux:/var/*|linux:/opt/*|linux:/tmp/*)
    [[ "$CANONICAL_DATA_DIR" == /var/lib/red2pr || "$CANONICAL_DATA_DIR" == /var/lib/red2pr/* || "$CANONICAL_DATA_DIR" == "$LINUX_HOME_DATA_DIR" || "$CANONICAL_DATA_DIR" == "$LINUX_HOME_DATA_DIR"/* ]] || fail 'data directory resolves to a protected system path'
    ;;
  macos:/|macos:/System|macos:/System/*|macos:/Applications|macos:/Applications/*|macos:/Library|macos:/Library/*|macos:"$HOME"|macos:"$HOME/Library")
    fail 'data directory resolves to a protected system path'
    ;;
esac

# --- Release pointer and operation helpers (PAND-24) ---
CURRENT_RELEASE_FILE="$CANONICAL_DATA_DIR/current-release.json"
PREVIOUS_RELEASE_FILE="$CANONICAL_DATA_DIR/previous-release.json"
# Migrations 0013-0030 record compatible_min_app_version=0.1.0 (frozen schema
# train for v0.1.0 -> v1.0.0); rollback to >= that floor is schema-compatible
# at head 0030. Unknown heads fail closed in the rollback check below.
ROLLBACK_KNOWN_HEAD="0030_record_run_trigger_function"
ROLLBACK_MIN_VERSION="0.1.0"

# ADR-060 database-image policy: classify a manifest database reference by
# libc/image family. Alpine (musl, postgres uid 70) and Debian/bookworm
# (glibc, uid 999) PGDATA clusters are not interchangeable in place, so an
# upgrade crossing families must logically dump/restore (see
# migrate_database_image_dump_restore), and rollback never changes the
# database image at all.
db_image_family() { # db_image_family REFERENCE -> musl|glibc|unknown
  python3 - "$1" <<'PY'
import re, sys
ref = sys.argv[1]
repo = ref.split("@sha256:")[0]
last = repo.rsplit("/", 1)[-1]
tag = last.rsplit(":", 1)[-1].lower() if ":" in last else ""
if "alpine" in tag:
    print("musl")
elif any(name in tag for name in ("bookworm", "bullseye", "buster", "trixie", "debian")) or re.fullmatch(r"[0-9]+(\.[0-9]+)?", tag):
    print("glibc")
else:
    print("unknown")
PY
}
db_image_major() { # db_image_major REFERENCE -> leading tag number or "unknown"
  python3 - "$1" <<'PY'
import re, sys
ref = sys.argv[1]
repo = ref.split("@sha256:")[0]
last = repo.rsplit("/", 1)[-1]
tag = last.rsplit(":", 1)[-1] if ":" in last else ""
match = re.match(r"([0-9]+)", tag)
print(match.group(1) if match else "unknown")
PY
}
db_image_user() { # db_image_user REFERENCE -> "uid:gid" of the postgres process (fails closed on unknown family)
  case "$(db_image_family "$1")" in
    musl) printf '70:70' ;;
    glibc) printf '999:999' ;;
    *) printf 'red2pr installer: unknown database image family for %s; cannot pair image with postgres uid (ADR-060 fail closed)\n' "$1" >&2; return 1 ;;
  esac
}

ver_core() {
  python3 - "$1" <<'PY'
import re, sys
match = re.match(r"(\d+)\.(\d+)\.(\d+)", sys.argv[1])
print(" ".join(match.groups()) if match else "BAD BAD BAD")
PY
}
ver_gt() { # ver_gt A B -> 0 iff core(A) > core(B)
  read -r a1 a2 a3 <<<"$(ver_core "$1")"
  read -r b1 b2 b3 <<<"$(ver_core "$2")"
  [[ "$a1" != BAD && "$b1" != BAD ]] || return 1
  ((a1 > b1 || (a1 == b1 && a2 > b2) || (a1 == b1 && a2 == b2 && a3 > b3)))
}
write_release_pointer() { # write_release_pointer VERSION MANIFEST_SHA256 OUTFILE [DATABASE_REFERENCE_OVERRIDE]
  # ADR-060: rollback keeps the currently running database image (never
  # the target manifest pin), so the caller passes the actual running
  # database reference to record instead of the manifest entry.
  python3 - "$1" "$2" "$3" "$MANIFEST" "$MODE" "${4:-}" <<'PY'
import json, pathlib, sys
from datetime import datetime, timezone
version, manifest_sha256, outfile, manifest_path, mode = sys.argv[1:6]
doc = json.load(open(manifest_path, encoding="utf-8"))
images = {img["name"]: img["reference"] for img in doc["images"]}
if len(sys.argv) > 6 and sys.argv[6]:
    images["database"] = sys.argv[6]
payload = {
    "schema_version": 1,
    "version": version,
    "manifest_sha256": manifest_sha256,
    "mode": mode,
    "images": images,
    "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
}
target = pathlib.Path(outfile)
target.parent.mkdir(parents=True, exist_ok=True)
tmp = target.with_suffix(".json.tmp")
tmp.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n", encoding="utf-8")
tmp.replace(target)
PY
}

check_purge_confinement() { # mirror of apps/cli commands.py _validate_purge_path
  python3 - "$1" "$PROFILE_OS" "$HOME" <<'PY'
import os, pathlib, sys
raw = pathlib.Path(os.path.abspath(sys.argv[1]))
cursor = pathlib.Path(raw.anchor)
for part in raw.parts[1:]:
    cursor = cursor / part
    if cursor.is_symlink():
        raise SystemExit("purge target contains a symlink component")
resolved = raw.resolve(strict=False)
home = pathlib.Path(sys.argv[3]).resolve(strict=False)
roots = []
if sys.argv[2] == "linux":
    roots.append(pathlib.Path("/var/lib/red2pr"))
    roots.append(home / ".local" / "share" / "red2pr")
else:
    roots.append(home / "Library" / "Application Support" / "Red2PR")
for root in roots:
    owned = root.resolve(strict=False)
    if resolved == owned or resolved.is_relative_to(owned):
        if resolved == pathlib.Path(resolved.anchor) or resolved == home or resolved in home.parents:
            break
        raise SystemExit(0)
raise SystemExit("purge target is outside configured Red2PR data directories")
PY
}

ensure_container_readable_secret() { # FILE (bind-mounted into a container)
  python3 - "$1" "$CANONICAL_DATA_DIR/secrets" <<'PY' || fail "mounted secret file is not safely readable by container uids: $1 (keep it under a 0700 directory; refusing to weaken permissions)"
import os, pathlib, stat, sys
target = pathlib.Path(sys.argv[1]).resolve()
canonical_secrets = pathlib.Path(sys.argv[2]).resolve()
parent = target.parent
parent_mode = stat.S_IMODE(parent.stat().st_mode)
if parent_mode != 0o700:
    if target.is_relative_to(canonical_secrets):
        os.chmod(parent, 0o700)
    else:
        raise SystemExit("parent directory is not 0700 and file is outside the canonical secrets directory")
if not target.exists():
    raise SystemExit("secret file does not exist")
if stat.S_IMODE(target.stat().st_mode) & 0o004 == 0:
    os.chmod(target, 0o644)
PY
}

wait_for_health() { # wait_for_health PORT
  local port="$1" attempt
  for attempt in $(seq 1 60); do
    if curl --fail --silent --show-error --max-time 10 "http://127.0.0.1:$port/api/v1/system/health" >/dev/null 2>&1; then
      return 0
    fi
    if ((attempt == 60)); then
      fail 'control plane did not become healthy within 5 minutes'
    fi
    sleep 5
  done
}

probe_manifest_saved=""
use_probe_manifest() {
  # Point Compose's manifest mount at an existing file for probe runs
  # that happen BEFORE the target release is staged/persisted: the
  # active-release symlink when present, else an ephemeral copy of the
  # verified manifest. Without this the runtime creates the missing
  # bind-mount source as a directory inside releases/$VERSION and the
  # later staging re-verification fails (PA C-1).
  probe_manifest_saved="$RED2PR_RELEASE_MANIFEST_FILE"
  if [[ -f "$CANONICAL_DATA_DIR/releases/current-release-manifest.json" ]]; then
    export RED2PR_RELEASE_MANIFEST_FILE="$CANONICAL_DATA_DIR/releases/current-release-manifest.json"
  else
    probe_manifest_tmp="$(mktemp "${TMPDIR:-/tmp}/red2pr-probe-manifest.XXXXXX.json")" || fail 'cannot create probe manifest copy'
    cp -- "$MANIFEST" "$probe_manifest_tmp"
    chmod 644 "$probe_manifest_tmp"
    trap cleanup_installer_temps EXIT
    export RED2PR_RELEASE_MANIFEST_FILE="$probe_manifest_tmp"
  fi
}
restore_probe_manifest_env() {
  export RED2PR_RELEASE_MANIFEST_FILE="$probe_manifest_saved"
}

probe_schema_head() {
  local head
  head="$("${COMPOSE[@]}" -f "$COMPOSE_FILE" run --rm -T \
    -e RED2PR_ADMIN_DATABASE_URL_FILE=/run/secrets/admin_database_url \
    control --print-schema-head 2>/dev/null | tail -n 1 | tr -d '\r')" \
    || fail 'could not probe current schema revision (fail closed)'
  [[ "$head" =~ ^[0-9]{4}[A-Za-z0-9_]*$ ]] || fail "unexpected schema revision probe output: $head"
  printf '%s' "$head"
}

run_control_migrate() {
  # Migration output stays visible: an Alembic failure must be diagnosable
  # from the installer log, and the new control plane never starts on error.
  # ADR-056: migrations run as red2pr_admin; migration 0001 (re)sets the
  # red2pr_app login password from RED2PR_APP_DB_PASSWORD_FILE.
  "${COMPOSE[@]}" -f "$COMPOSE_FILE" run --rm -T \
    -e RED2PR_ADMIN_DATABASE_URL_FILE=/run/secrets/admin_database_url \
    -e RED2PR_APP_DB_PASSWORD_FILE=/run/secrets/red2pr_app_password \
    control --migrate \
    || fail 'schema migration via red2pr-control --migrate failed; new control plane was not started'
}

db_table_counts() { # db_table_counts BOOTSTRAP_USER OUTFILE: "table|count" per public table
  "${COMPOSE[@]}" -f "$COMPOSE_FILE" exec -T database sh -c '
      export PGPASSWORD="$(tr -d "\r\n" < /run/secrets/postgres_password)"
      exec psql -h 127.0.0.1 -U "$1" -d red2pr -v ON_ERROR_STOP=1 -q -t -A -F "|"
    ' sh "$1" > "$2" <<'SQL'
SELECT format('SELECT %L, (SELECT count(*) FROM %I.%I)', tablename, schemaname, tablename) FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename \gexec
SQL
}

migrate_database_image_dump_restore() { # CURRENT_REF TARGET_REF CURRENT_FAMILY TARGET_FAMILY HEAD_AT
  # ADR-060 guarded logical migration across database image families.
  # The database container is still running the CURRENT image here (the
  # top-level manifest export is overridden from current-release.json
  # for --upgrade). Steps: logical dump + integrity check, per-table
  # row counts, byte-level PGDATA tar backup, volume wipe, fresh cluster
  # on the TARGET image, logical restore, and verification (row counts
  # and schema head) BEFORE any Alembic migration runs. Every artifact
  # is recorded in previous-release.json (db_migration); a failure after
  # the wipe leaves the dump+tar under $DATA_DIR/backups for recovery
  # and never starts the new control plane.
  local current_db_ref="$1" target_db_ref="$2" current_db_family="$3" target_db_family="$4" head_at="$5"
  local bootstrap_user="" db_volume="" ts="" dump_file="" tar_file="" dump_sha="" tar_sha=""
  local counts_before="" counts_after="" restored_head="" attempt
  printf 'Database image family change %s (%s) -> %s (%s): guarded logical dump/restore (ADR-060).\n' "$current_db_ref" "$current_db_family" "$target_db_ref" "$target_db_family"
  "${COMPOSE[@]}" -f "$COMPOSE_FILE" stop control >/dev/null 2>&1 || true
  "${COMPOSE[@]}" -f "$COMPOSE_FILE" up -d database redis >/dev/null 2>&1 \
    || fail 'could not start the current database image for pre-upgrade dump (ADR-060); database image NOT changed'
  bootstrap_user="$(detect_bootstrap_user)" \
    || fail 'could not reach the current database for pre-upgrade dump (ADR-060); database image NOT changed'
  db_volume="$("${RUNTIME[@]}" inspect red2pr-database --format '{{range .Mounts}}{{if eq .Destination "/var/lib/postgresql/data"}}{{.Name}}{{end}}{{end}}' 2>/dev/null)"
  [[ -n "$db_volume" ]] || fail 'could not determine the database volume from the running database container (ADR-060); database image NOT changed'
  mkdir -p -- "$CANONICAL_DATA_DIR/backups"
  chmod 700 "$CANONICAL_DATA_DIR/backups"
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  # Host worker must be quiesced: a write between row-count capture and
  # pg_dump would (fail-closed) mismatch after restore; refuse loudly
  # before any backup is taken instead.
  if command -v pgrep >/dev/null 2>&1 && pgrep -f "$CANONICAL_DATA_DIR/worker-venv/bin/red2pr-worker" >/dev/null 2>&1; then
    fail 'host red2pr-worker is running; stop it (e.g. systemctl stop red2pr-worker), then restart the stack or rerun the upgrade (control was already stopped; database image NOT changed) (ADR-060)'
  fi
  counts_before="$(mktemp "$CANONICAL_DATA_DIR/backups/.counts-before.XXXXXX")"
  counts_after="$(mktemp "$CANONICAL_DATA_DIR/backups/.counts-after.XXXXXX")"
  db_table_counts "$bootstrap_user" "$counts_before" \
    || fail 'could not capture pre-upgrade row counts (ADR-060); database image NOT changed'
  dump_file="$CANONICAL_DATA_DIR/backups/pre-upgrade-db-${ts}.dump"
  local dump_stage=""
  dump_stage="$(mktemp "$CANONICAL_DATA_DIR/backups/.dump-stage.XXXXXX")"
  "${COMPOSE[@]}" -f "$COMPOSE_FILE" exec -T database sh -c '
      export PGPASSWORD="$(tr -d "\r\n" < /run/secrets/postgres_password)"
      exec pg_dump -h 127.0.0.1 -U "$1" -d red2pr -Fc
    ' sh "$bootstrap_user" > "$dump_stage" \
    || fail 'logical dump (pg_dump) failed (ADR-060); database image NOT changed'
  mv -- "$dump_stage" "$dump_file"
  chmod 600 "$dump_file"
  [[ -s "$dump_file" ]] || fail 'logical dump is empty (ADR-060); database image NOT changed'
  "${COMPOSE[@]}" -f "$COMPOSE_FILE" exec -T database pg_restore --list < "$dump_file" >/dev/null 2>&1 \
    || fail 'logical dump failed integrity check (pg_restore --list) (ADR-060); database image NOT changed'
  dump_sha="$(python3 -c 'import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$dump_file")"
  # Byte-level PGDATA backup with the database stopped (consistent tar).
  "${COMPOSE[@]}" -f "$COMPOSE_FILE" stop database >/dev/null 2>&1 || true
  tar_file="$CANONICAL_DATA_DIR/backups/pgdata-pre-upgrade-${ts}.tar"
  local tar_stage=""
  tar_stage="$(mktemp "$CANONICAL_DATA_DIR/backups/.tar-stage.XXXXXX")"
  "${RUNTIME[@]}" run --rm --user 0 --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --security-opt no-new-privileges:true -v "$db_volume:/pgdata:ro" "$current_db_ref" \
    tar -cf - -C /pgdata . > "$tar_stage" \
    || fail 'PGDATA tar backup failed (ADR-060); database image NOT changed (logical dump retained)'
  mv -- "$tar_stage" "$tar_file"
  chmod 600 "$tar_file"
  [[ -s "$tar_file" ]] || fail 'PGDATA tar backup is empty (ADR-060); database image NOT changed'
  tar_sha="$(python3 -c 'import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$tar_file")"
  printf 'Pre-upgrade database backups: dump %s (sha256 %s), pgdata tar %s (sha256 %s).\n' "$dump_file" "$dump_sha" "$tar_file" "$tar_sha"
  # Record the migration BEFORE the wipe so the recovery artifacts and
  # digests are persisted even if the wipe/restore below fails; the
  # record flips to verified=true only after row-count + head checks.
  python3 - "$PREVIOUS_RELEASE_FILE" "$current_db_ref" "$target_db_ref" "$current_db_family" "$target_db_family" \
    "$dump_file" "$dump_sha" "$tar_file" "$tar_sha" "$head_at" "$counts_before" <<'PY'
import json, pathlib, sys
from datetime import datetime, timezone
target = pathlib.Path(sys.argv[1])
snapshot = json.loads(target.read_text(encoding="utf-8"))
counts = {}
for line in pathlib.Path(sys.argv[11]).read_text(encoding="utf-8").splitlines():
    if "|" in line:
        name, count = line.rsplit("|", 1)
        counts[name] = int(count)
snapshot["db_migration"] = {
    "method": "logical-dump-restore",
    "verified": False,
    "from_reference": sys.argv[2],
    "to_reference": sys.argv[3],
    "from_family": sys.argv[4],
    "to_family": sys.argv[5],
    "dump_file": sys.argv[6],
    "dump_sha256": sys.argv[7],
    "pgdata_tar_file": sys.argv[8],
    "pgdata_tar_sha256": sys.argv[9],
    "head_at_snapshot": sys.argv[10],
    "table_counts": counts,
    "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
}
tmp = target.with_suffix(".json.tmp")
tmp.write_text(json.dumps(snapshot, sort_keys=True, indent=2) + "\n", encoding="utf-8")
tmp.replace(target)
PY
  # Wipe PGDATA and re-init on the TARGET image. From this point the
  # logical dump + tar above are the recovery path; fail closed with
  # their locations instead of starting a half-migrated stack.
  local _target_db_user=""
  _target_db_user="$(db_image_user "$target_db_ref")" || fail 'cannot pair target database image with postgres uid (ADR-060 fail closed)'
  "${RUNTIME[@]}" run --rm --user 0 --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --security-opt no-new-privileges:true -v "$db_volume:/pgdata" "$target_db_ref" \
    sh -c 'find /pgdata -mindepth 1 -delete && chown "$1" /pgdata' sh "$_target_db_user" \
    || fail "failed to clear old PGDATA for database image migration (ADR-060); recover from dump $dump_file or tar $tar_file (digests recorded in previous-release.json)"
  export RED2PR_DATABASE_REPOSITORY="${target_db_ref%@sha256:*}" \
    RED2PR_DATABASE_DIGEST="${target_db_ref##*@sha256:}" \
    RED2PR_DATABASE_USER="$_target_db_user"
  "${COMPOSE[@]}" -f "$COMPOSE_FILE" up -d database >/dev/null 2>&1 \
    || fail "target database image failed to start (ADR-060); recover from dump $dump_file or tar $tar_file"
  for attempt in $(seq 1 60); do
    if "${COMPOSE[@]}" -f "$COMPOSE_FILE" exec -T database pg_isready -h 127.0.0.1 -U red2pr_admin -d red2pr >/dev/null 2>&1; then
      break
    fi
    [[ "$attempt" != 60 ]] || fail "target database image did not become ready (ADR-060); recover from dump $dump_file or tar $tar_file"
    sleep 2
  done
  ensure_database_roles
  # Restore WITH dump ACLs (--no-owner only): the least-privilege grant
  # set for red2pr_app (incl. audit_log append-only restrictions) lives
  # in the dump's ACL statements across all migrations, so it must be
  # preserved verbatim. The only tolerable restore errors are grants
  # naming the OLD bootstrap role (absent in the fresh cluster, where
  # red2pr_admin is bootstrap); anything else fails closed.
  local restore_log=""
  restore_log="$(mktemp "$CANONICAL_DATA_DIR/backups/.restore-log.XXXXXX")"
  if "${COMPOSE[@]}" -f "$COMPOSE_FILE" exec -T database sh -c '
      export PGPASSWORD="$(tr -d "\r\n" < /run/secrets/postgres_password)"
      exec pg_restore -h 127.0.0.1 -U red2pr_admin -d red2pr --no-owner
    ' < "$dump_file" 2> "$restore_log"; then
    [[ ! -s "$restore_log" ]] || fail "logical restore reported errors (ADR-060): $(cat -- "$restore_log"); recover from dump $dump_file or tar $tar_file"
  else
    python3 - "$restore_log" "$bootstrap_user" <<'PY' \
      || fail "logical restore reported unexpected errors (ADR-060): $(cat -- "$restore_log"); recover from dump $dump_file or tar $tar_file (PostgreSQL data volume holds the fresh target cluster)"
import pathlib, sys
allowed = [
    f'role "{sys.argv[2]}" does not exist',
]
for line in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace").splitlines():
    stripped = line.strip()
    if not stripped:
        continue
    if any(token in stripped for token in allowed):
        continue
    if "errors occurred while restoring" in stripped:
        continue
    raise SystemExit(f"unexpected restore error line: {stripped}")
PY
  fi
  rm -f -- "$restore_log"
  db_table_counts red2pr_admin "$counts_after" \
    || fail "could not capture post-restore row counts (ADR-060); dump $dump_file and tar $tar_file retained"
  cmp -s "$counts_before" "$counts_after" \
    || fail "row counts differ after logical restore (ADR-060) ... before=$counts_before after=$counts_after dump=$dump_file tar=$tar_file; refusing to migrate"
  restored_head="$(probe_schema_head)"
  [[ "$restored_head" == "$head_at" ]] \
    || fail "schema head after restore ($restored_head) != pre-upgrade head ($head_at) (ADR-060); refusing to migrate; dump=$dump_file tar=$tar_file"
  python3 - "$PREVIOUS_RELEASE_FILE" <<'PY'
import json, pathlib, sys
target = pathlib.Path(sys.argv[1])
snapshot = json.loads(target.read_text(encoding="utf-8"))
snapshot["db_migration"]["verified"] = True
tmp = target.with_suffix(".json.tmp")
tmp.write_text(json.dumps(snapshot, sort_keys=True, indent=2) + "\n", encoding="utf-8")
tmp.replace(target)
PY
  rm -f -- "$counts_before" "$counts_after"
  printf 'Database image migration complete: restored %s tables; schema head %s verified (ADR-060).\n' "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1], encoding="utf-8"))["db_migration"]["table_counts"]))' "$PREVIOUS_RELEASE_FILE")" "$restored_head"
}

_role_psql() { # BOOTSTRAP_USER MODE(probe|apply)
  if [[ "$2" == probe ]]; then
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" exec -T database sh -c '
        export ADMIN_PW="$(tr -d "\r\n" < /run/secrets/postgres_password)"
        exec psql -h 127.0.0.1 -U "$1" -d red2pr -v ON_ERROR_STOP=1 -q -tAc "SELECT 1"
      ' sh "$1" >/dev/null 2>&1
  else
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" exec -T database sh -c '
        export ADMIN_PW="$(tr -d "\r\n" < /run/secrets/postgres_password)"
        export APP_PW="$(tr -d "\r\n" < /run/secrets/red2pr_app_password)"
        exec psql -h 127.0.0.1 -U "$1" -d red2pr -v ON_ERROR_STOP=1 -q
      ' sh "$1" <<'SQL' >/dev/null 2>&1
\getenv admin_pw ADMIN_PW
\getenv app_pw APP_PW
SELECT format('CREATE ROLE red2pr_admin SUPERUSER CREATEDB LOGIN PASSWORD %L', :'admin_pw') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'red2pr_admin') \gexec
SELECT format('ALTER ROLE red2pr_admin SUPERUSER CREATEDB LOGIN PASSWORD %L', :'admin_pw') WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'red2pr_admin') \gexec
SELECT format('CREATE ROLE red2pr_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS LOGIN PASSWORD %L', :'app_pw') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'red2pr_app') \gexec
SELECT format('ALTER ROLE red2pr_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS LOGIN PASSWORD %L', :'app_pw') WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'red2pr_app') \gexec
SQL
  fi
}

detect_bootstrap_user() {
  # Print the reachable bootstrap superuser (red2pr_admin on dual-role
  # volumes, legacy `red2pr` otherwise) or return 1. Probes retry only
  # while the server finishes initdb.
  local candidate attempt
  for attempt in $(seq 1 30); do
    for candidate in red2pr_admin red2pr; do
      if _role_psql "$candidate" probe; then
        printf '%s' "$candidate"
        return 0
      fi
    done
    sleep 2
  done
  return 1
}

ensure_database_roles() {
  # Dual-role provisioning (ADR-056), idempotent on fresh installs and
  # --upgrade: red2pr_admin (bootstrap superuser; migration/backup only)
  # and red2pr_app (NOSUPERUSER NOBYPASSRLS LOGIN; runtime traffic).
  # Fresh volumes bootstrap as red2pr_admin (POSTGRES_USER); legacy
  # volumes still boot as the old `red2pr` superuser, which is used to
  # create red2pr_admin. Passwords are read inside the database container
  # from the mounted secret files and never enter argv.
  local bootstrap_user="" attempt
  bootstrap_user="$(detect_bootstrap_user)" \
    || fail 'could not provision database roles (bootstrap superuser unreachable); refusing to start on a single-role database'
  for attempt in $(seq 1 5); do
    if _role_psql "$bootstrap_user" apply; then
      return 0
    fi
    sleep 2
  done
  fail 'could not provision database roles (bootstrap superuser unreachable); refusing to start on a single-role database'
}

compute_config_digest() {
  # Backup provenance (ADR-056): bind signed backups to the exact
  # provisioned config bytes. Called on every path that starts control
  # (install/upgrade via do_install, rollback) so no path stamps the
  # dry-run zero placeholder into a signed manifest.
  RED2PR_CONFIG_DIGEST="$(python3 -c 'import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$RED2PR_CONFIG_FILE")"
  export RED2PR_CONFIG_DIGEST
}

persist_release_manifest() { # [hold] = write file without repointing the active symlink yet
  local activate=1
  if [[ "${1:-}" == hold ]]; then activate=0; fi
  # ADR-057/PAND-49: persist the signature-verified release manifest
  # under releases/$VERSION/ so control (Compose mount) and the host
  # worker (systemd RED2PR_RELEASE_MANIFEST) resolve identical
  # runner_images digests on published releases. The copy is digest-
  # checked against the verified manifest before it becomes active;
  # releases/current-release-manifest.json points at the active release
  # for the systemd unit. File is 0644 (container uid 10001 reads it via
  # the bind mount; the 0700 data-dir parent remains the host gate).
  local dest="$RED2PR_RELEASE_MANIFEST_FILE"
  mkdir -p -- "$(dirname -- "$dest")"
  # A Compose run against a missing bind-mount source makes the runtime
  # create it as a directory; clear only that empty artifact, fail
  # closed on anything else.
  if [[ -d "$dest" ]]; then
    rmdir -- "$dest" 2>/dev/null || fail 'persisted release manifest path is a non-empty directory; refusing to overwrite'
  fi
  if [[ "$MANIFEST" != "$dest" ]]; then
    cp -- "$MANIFEST" "$dest.tmp"
    python3 - "$MANIFEST_SHA256" "$dest.tmp" <<'PY' || { rm -f -- "$dest.tmp"; fail 'persisted release manifest digest mismatch; refusing to activate it'; }
import hashlib, pathlib, sys
actual = hashlib.sha256(pathlib.Path(sys.argv[2]).read_bytes()).hexdigest()
if actual != sys.argv[1]: raise SystemExit(1)
PY
    chmod 644 "$dest.tmp"
    mv -- "$dest.tmp" "$dest"
  else
    chmod 644 "$dest" 2>/dev/null || true
  fi
  if [[ "$activate" == 1 ]]; then
    ln -sfn -- "$dest" "$CANONICAL_DATA_DIR/releases/current-release-manifest.json"
  fi
}

stage_release_artifacts() {
  # Download (when needed) and digest-verify every manifest artifact BEFORE
  # any service is stopped or migrated (ADR-058): an upgrade whose artifact
  # fetch fails must leave the running release untouched. Idempotent: an
  # already-staged release directory is re-verified against the manifest.
  mkdir -p -- "$CANONICAL_DATA_DIR/releases"
  RELEASE_DIR="$CANONICAL_DATA_DIR/releases/$RELEASE_VERSION"
  if [[ -d "$RELEASE_DIR" ]]; then
    while IFS=$'\t' read -r NAME DIGEST; do
      case "$NAME" in */*|*\\*|.|..) fail 'unsafe artifact filename' ;; esac
      case "$NAME" in
        .*)
          # ADR-060 legacy carve-out: pre-ADR-058 manifests (published
          # v1.0.0) list dotfile artifacts that were never published
          # (404 URL, digest matches no known content) and are never
          # consumed by any installer path. Skip with a loud warning;
          # every non-dotfile artifact remains digest-verified below.
          printf 'red2pr installer: WARNING: skipping legacy dotfile manifest artifact %s (ADR-060).\n' "$NAME" >&2
          continue ;;
      esac
      [[ -f "$RELEASE_DIR/$NAME" && ! -L "$RELEASE_DIR/$NAME" ]] || fail "staged release is incomplete: $NAME"
      python3 - "$DIGEST" "$RELEASE_DIR/$NAME" <<'PY' || fail "staged artifact digest mismatch: $NAME"
import hashlib, pathlib, sys
actual = hashlib.sha256(pathlib.Path(sys.argv[2]).read_bytes()).hexdigest()
if actual != sys.argv[1]: raise SystemExit(1)
PY
    done < <(python3 - "$MANIFEST" <<'PY'
import json, sys
for artifact in json.load(open(sys.argv[1], encoding="utf-8"))["artifacts"]: print(f"{artifact['name']}\t{artifact['sha256']}")
PY
)
  else
    local stage_dir
    stage_dir="$(mktemp -d "$CANONICAL_DATA_DIR/.release-${RELEASE_VERSION}.XXXXXX")"
    cleanup_stage() { [[ -n "${stage_dir:-}" && -d "$stage_dir" ]] && rm -rf -- "$stage_dir"; }
    trap cleanup_installer_temps EXIT
    while IFS=$'\t' read -r NAME URL DIGEST; do
      case "$NAME" in */*|*\\*|.|..) fail 'unsafe artifact filename' ;; esac
      case "$NAME" in
        .*)
          # ADR-060 legacy carve-out (download branch): see staged branch.
          printf 'red2pr installer: WARNING: skipping legacy dotfile manifest artifact %s (ADR-060).\n' "$NAME" >&2
          continue ;;
      esac
      curl --fail --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 --output "$stage_dir/$NAME" "$URL"
      python3 - "$DIGEST" "$stage_dir/$NAME" <<'PY' || fail "artifact digest mismatch: $NAME"
import hashlib, pathlib, sys
digest = hashlib.sha256()
with pathlib.Path(sys.argv[2]).open("rb") as artifact:
    for chunk in iter(lambda: artifact.read(1024 * 1024), b""):
        digest.update(chunk)
if digest.hexdigest() != sys.argv[1]:
    raise SystemExit(1)
PY
    done < <(python3 - "$MANIFEST" <<'PY'
import json, sys
for artifact in json.load(open(sys.argv[1], encoding="utf-8"))["artifacts"]:
    print(f"{artifact['name']}\t{artifact['url']}\t{artifact['sha256']}")
PY
  )
    mv -- "$stage_dir" "$RELEASE_DIR"
    trap cleanup_installer_temps EXIT
    stage_dir=""
  fi
}

install_cli_venv() {
  # ADR-058: install the staged `red2pr` CLI wheel into a dedicated venv
  # under the data dir and symlink it into ~/.local/bin. Best-effort by
  # design: the deployment is already healthy when this runs, so a pip
  # failure warns loudly but never unstages a working deployment. A
  # pre-existing foreign `red2pr` file is never overwritten.
  local cli_wheel="" contracts_wheel="" requirements_in_manifest=0 artifact_name artifact_kind
  while IFS=$'\t' read -r artifact_name artifact_kind; do
    # The CLI wheel depends on the workspace py-contracts wheel (not on
    # PyPI), so both staged wheels must be offered to pip together.
    case "$artifact_name" in
      py_contracts*.whl|py-contracts*.whl) contracts_wheel="$RELEASE_DIR/$artifact_name" ;;
      red2pr-cli-requirements.txt) requirements_in_manifest=1 ;;
    esac
    if [[ "$artifact_kind" == cli ]]; then
      case "$artifact_name" in
        red2pr_cli*.whl|red2pr-cli*.whl) cli_wheel="$RELEASE_DIR/$artifact_name" ;;
      esac
    fi
  done < <(python3 - "$MANIFEST" <<'PY'
import json, sys
for artifact in json.load(open(sys.argv[1], encoding="utf-8"))["artifacts"]:
    print(f"{artifact['name']}\t{artifact['kind']}")
PY
)
  if [[ -z "$cli_wheel" || ! -f "$cli_wheel" ]]; then
    printf 'red2pr installer: no staged CLI wheel in release %s; skipping CLI venv install.\n' "$RELEASE_VERSION" >&2
    return 0
  fi
  local venv_dir="$CANONICAL_DATA_DIR/cli-venv"
  # PAND-49: track the installed version so --upgrade/--rollback refresh
  # the venv instead of skipping whenever the binary already exists.
  local version_file="$venv_dir/.red2pr-version"
  local installed_version=""
  if [[ -f "$version_file" && ! -L "$version_file" ]]; then
    installed_version="$(tr -d '\r\n' < "$version_file")"
  fi
  if [[ ! -x "$venv_dir/bin/red2pr" || "$installed_version" != "$RELEASE_VERSION" ]]; then
    if [[ ! -x "$venv_dir/bin/python3" && ! -x "$venv_dir/bin/python" ]]; then
      if ! python3 -m venv "$venv_dir"; then
        printf 'red2pr installer: WARNING: could not create CLI venv at %s; deployment continues without it.\n' "$venv_dir" >&2
        return 0
      fi
    fi
    local wheel_args=("$cli_wheel")
    if [[ -n "$contracts_wheel" && -f "$contracts_wheel" ]]; then
      wheel_args+=("$contracts_wheel")
    fi
    # S7B hashed wheelhouse (closes S6B M-1): when the signed manifest
    # lists red2pr-cli-requirements.txt AND the staged file is present,
    # transitive dependencies install ONLY from the staged wheels with
    # --require-hashes --no-index. Manifest membership is required (not
    # mere file presence) so a planted file in an old release directory
    # cannot steer installs. The workspace wheels beside them were
    # already SHA-256 verified against the signed manifest during
    # staging, so they install in step two with their dependencies
    # satisfied at the hashed versions above. Releases predating the
    # wheelhouse (immutable published manifests) keep the legacy
    # live-PyPI resolution with a loud warning.
    local requirements_file="$RELEASE_DIR/red2pr-cli-requirements.txt"
    local pip_ok=0
    if [[ "$requirements_in_manifest" == 1 && -f "$requirements_file" ]]; then
      if "$venv_dir/bin/pip" install --disable-pip-version-check --no-index --find-links="$RELEASE_DIR" --only-binary :all: --require-hashes -r "$requirements_file" && "$venv_dir/bin/pip" install --disable-pip-version-check --no-index --find-links="$RELEASE_DIR" "${wheel_args[@]}"; then
        pip_ok=1
      fi
    else
      printf 'red2pr installer: WARNING: no staged hashed wheelhouse (red2pr-cli-requirements.txt) in release %s; resolving CLI dependencies live from PyPI (legacy release).\n' "$RELEASE_VERSION" >&2
      if "$venv_dir/bin/pip" install --disable-pip-version-check --only-binary :all: "${wheel_args[@]}"; then
        pip_ok=1
      fi
    fi
    if [[ "$pip_ok" != 1 ]]; then
      printf 'red2pr installer: WARNING: CLI wheel install into %s failed; retry with: %s/bin/pip install %s\n' "$venv_dir" "$venv_dir" "${wheel_args[*]}" >&2
      return 0
    fi
    if ! printf '%s\n' "$RELEASE_VERSION" > "$version_file"; then
      printf 'red2pr installer: WARNING: could not record CLI venv version in %s; deployment continues.\n' "$version_file" >&2
      return 0
    fi
  fi
  local bin_dir="${RED2PR_CLI_BIN_DIR:-$HOME/.local/bin}"
  local link="$bin_dir/red2pr"
  if ! mkdir -p -- "$bin_dir"; then
    printf 'red2pr installer: WARNING: could not create CLI bin dir %s; deployment continues (CLI venv: %s).\n' "$bin_dir" "$venv_dir/bin/red2pr" >&2
    return 0
  fi
  if [[ -e "$link" && ! -L "$link" ]]; then
    printf 'red2pr installer: %s exists and is not our symlink; leaving it untouched (CLI venv: %s).\n' "$link" "$venv_dir/bin/red2pr" >&2
    return 0
  fi
  if ! ln -sfn -- "$venv_dir/bin/red2pr" "$link"; then
    printf 'red2pr installer: WARNING: could not symlink %s; deployment continues (CLI venv: %s).\n' "$link" "$venv_dir/bin/red2pr" >&2
    return 0
  fi
  printf 'red2pr CLI installed: %s (ensure %s is on PATH).\n' "$link" "$bin_dir"
}

install_worker_venv() {
  # ADR-057/PAND-49: provision the host-side `red2pr-worker` venv under
  # the data dir from the staged, digest-verified worker + contracts
  # wheels (the supported worker topology; deploy/systemd/
  # red2pr-worker.service ExecStart points here for system installs).
  # Version-tracked like the CLI venv so --upgrade/--rollback refresh
  # it. Best-effort like install_cli_venv: a pip failure warns loudly
  # and never unstages a healthy deployment.
  local worker_wheel="" contracts_wheel="" requirements_in_manifest=0 artifact_name artifact_kind
  while IFS=$'\t' read -r artifact_name artifact_kind; do
    case "$artifact_name" in
      py_contracts*.whl|py-contracts*.whl) contracts_wheel="$RELEASE_DIR/$artifact_name" ;;
      red2pr-worker-requirements.txt) requirements_in_manifest=1 ;;
      red2pr_worker*.whl|red2pr-worker*.whl) worker_wheel="$RELEASE_DIR/$artifact_name" ;;
    esac
  done < <(python3 - "$MANIFEST" <<'PY'
import json, sys
for artifact in json.load(open(sys.argv[1], encoding="utf-8"))["artifacts"]:
    print(f"{artifact['name']}\t{artifact['kind']}")
PY
)
  if [[ -z "$worker_wheel" || ! -f "$worker_wheel" ]]; then
    printf 'red2pr installer: no staged worker wheel in release %s; skipping host worker venv install (container artifact path only).\n' "$RELEASE_VERSION" >&2
    return 0
  fi
  local venv_dir="$CANONICAL_DATA_DIR/worker-venv"
  local version_file="$venv_dir/.red2pr-version"
  local installed_version=""
  if [[ -f "$version_file" && ! -L "$version_file" ]]; then
    installed_version="$(tr -d '\r\n' < "$version_file")"
  fi
  if [[ ! -x "$venv_dir/bin/red2pr-worker" || "$installed_version" != "$RELEASE_VERSION" ]]; then
    if [[ ! -x "$venv_dir/bin/python3" && ! -x "$venv_dir/bin/python" ]]; then
      if ! python3 -m venv "$venv_dir"; then
        printf 'red2pr installer: WARNING: could not create worker venv at %s; deployment continues without it.\n' "$venv_dir" >&2
        return 0
      fi
    fi
    local wheel_args=("$worker_wheel")
    if [[ -n "$contracts_wheel" && -f "$contracts_wheel" ]]; then
      wheel_args+=("$contracts_wheel")
    fi
    local requirements_file="$RELEASE_DIR/red2pr-worker-requirements.txt"
    local pip_ok=0
    if [[ "$requirements_in_manifest" == 1 && -f "$requirements_file" ]]; then
      if "$venv_dir/bin/pip" install --disable-pip-version-check --no-index --find-links="$RELEASE_DIR" --only-binary :all: --require-hashes -r "$requirements_file" && "$venv_dir/bin/pip" install --disable-pip-version-check --no-index --find-links="$RELEASE_DIR" "${wheel_args[@]}"; then
        pip_ok=1
      fi
    else
      printf 'red2pr installer: WARNING: no staged hashed worker wheelhouse (red2pr-worker-requirements.txt) in release %s; resolving worker dependencies from staged wheels only.\n' "$RELEASE_VERSION" >&2
      if "$venv_dir/bin/pip" install --disable-pip-version-check --no-index --find-links="$RELEASE_DIR" --only-binary :all: "${wheel_args[@]}"; then
        pip_ok=1
      fi
    fi
    if [[ "$pip_ok" != 1 ]]; then
      printf 'red2pr installer: WARNING: worker wheel install into %s failed; retry with: %s/bin/pip install %s\n' "$venv_dir" "$venv_dir" "${wheel_args[*]}" >&2
      return 0
    fi
    if ! printf '%s\n' "$RELEASE_VERSION" > "$version_file"; then
      printf 'red2pr installer: WARNING: could not record worker venv version in %s; deployment continues.\n' "$version_file" >&2
      return 0
    fi
  fi
  printf 'red2pr host worker installed: %s (systemd unit: deploy/systemd/red2pr-worker.service).\n' "$venv_dir/bin/red2pr-worker"
}

ensure_database_secret_files() {
  # ADR-056 secret files that schema probes/migrations need mounted:
  # red2pr_app password + red2pr_admin DSN. Generated once from the
  # existing postgres password secret; safe to call before upgrade/
  # rollback probes on legacy installs that predate the dual-role split.
  if [[ ! -e "$RED2PR_POSTGRES_PASSWORD_FILE" ]]; then
    return 0
  fi
  mkdir -p -- "$(dirname -- "$RED2PR_APP_PASSWORD_FILE")" "$(dirname -- "$RED2PR_ADMIN_DATABASE_URL_FILE")"
  if [[ ! -e "$RED2PR_APP_PASSWORD_FILE" ]]; then
    openssl rand -hex 32 > "$RED2PR_APP_PASSWORD_FILE"
    chmod 600 "$RED2PR_APP_PASSWORD_FILE"
  fi
  if [[ ! -e "$RED2PR_ADMIN_DATABASE_URL_FILE" ]]; then
    _PG_PW="$(tr -d '\r\n' < "$RED2PR_POSTGRES_PASSWORD_FILE")"
    printf 'postgresql+psycopg://red2pr_admin:%s@database:5432/red2pr\n' "$_PG_PW" > "$RED2PR_ADMIN_DATABASE_URL_FILE"
    unset _PG_PW
    chmod 600 "$RED2PR_ADMIN_DATABASE_URL_FILE"
  fi
}

ensure_deployment_secret_files() {
  # Redis password/URL files + backup signing keys (ADR-056). Derived
  # files are (re)written only when missing or stale, so operator-rotated
  # passwords in the password files always win. Called from do_install
  # and before upgrade/rollback schema probes, whose one-off control
  # container bind-mounts every Compose secret file.
  if [[ -n "${_CALLER_REDIS_PASSWORD:-}" && ! -e "$RED2PR_REDIS_PASSWORD_FILE" ]]; then
    mkdir -p -- "$(dirname -- "$RED2PR_REDIS_PASSWORD_FILE")"
    printf '%s\n' "$_CALLER_REDIS_PASSWORD" > "$RED2PR_REDIS_PASSWORD_FILE"
    chmod 600 "$RED2PR_REDIS_PASSWORD_FILE"
  fi
  if [[ ! -e "$RED2PR_REDIS_PASSWORD_FILE" ]]; then
    mkdir -p -- "$(dirname -- "$RED2PR_REDIS_PASSWORD_FILE")"
    openssl rand -hex 32 > "$RED2PR_REDIS_PASSWORD_FILE"
    chmod 600 "$RED2PR_REDIS_PASSWORD_FILE"
  fi
  RED2PR_REDIS_PASSWORD="$(tr -d '\r\n' < "$RED2PR_REDIS_PASSWORD_FILE")"
  export RED2PR_REDIS_PASSWORD
  mkdir -p -- "$(dirname -- "$RED2PR_REDIS_URL_FILE")"
  _REDIS_URL_CONTENT="$(printf 'redis://:%s@redis:6379/0\n' "$RED2PR_REDIS_PASSWORD")"
  if [[ ! -e "$RED2PR_REDIS_URL_FILE" || "$(cat -- "$RED2PR_REDIS_URL_FILE")" != "${_REDIS_URL_CONTENT%$'\n'}" ]]; then
    printf '%s' "$_REDIS_URL_CONTENT" > "$RED2PR_REDIS_URL_FILE"
    chmod 600 "$RED2PR_REDIS_URL_FILE"
  fi
  unset _REDIS_URL_CONTENT
  if [[ ! -e "$RED2PR_BACKUP_SIGNING_KEY_FILE" ]]; then
    mkdir -p -- "$(dirname -- "$RED2PR_BACKUP_SIGNING_KEY_FILE")"
    command -v openssl >/dev/null || fail 'OpenSSL 3 is required to provision backup signing keys'
    openssl genpkey -algorithm Ed25519 -out "$RED2PR_BACKUP_SIGNING_KEY_FILE"
    chmod 600 "$RED2PR_BACKUP_SIGNING_KEY_FILE"
  fi
  if [[ ! -e "$RED2PR_BACKUP_TRUSTED_KEYS_FILE" ]]; then
    mkdir -p -- "$(dirname -- "$RED2PR_BACKUP_TRUSTED_KEYS_FILE")"
    python3 - "$RED2PR_BACKUP_SIGNING_KEY_FILE" "$RED2PR_BACKUP_TRUSTED_KEYS_FILE" "$RED2PR_BACKUP_SIGNER_KEY_ID" <<'PY' || fail 'failed to provision backup trusted keys'
import base64, json, pathlib, subprocess, sys
from datetime import UTC, datetime, timedelta
key_path, trust_path, key_id = sys.argv[1:4]
der = subprocess.run(
    ["openssl", "pkey", "-in", key_path, "-pubout", "-outform", "DER"],
    check=True, capture_output=True,
).stdout
raw_pub = der[-32:]
record = {
    "key_id": key_id,
    "algorithm": "ed25519",
    "public_key_b64": base64.urlsafe_b64encode(raw_pub).rstrip(b"=").decode("ascii"),
    "not_before": (datetime.now(UTC) - timedelta(days=1)).isoformat().replace("+00:00", "Z"),
    "trust_domain": "red2pr-backup",
}
pathlib.Path(trust_path).write_text(json.dumps({"keys": [record]}), encoding="utf-8")
PY
    chmod 600 "$RED2PR_BACKUP_TRUSTED_KEYS_FILE"
  fi
  for _secret_file in "$RED2PR_ADMIN_DATABASE_URL_FILE" "$RED2PR_APP_PASSWORD_FILE" "$RED2PR_REDIS_PASSWORD_FILE" "$RED2PR_REDIS_URL_FILE" "$RED2PR_BACKUP_SIGNING_KEY_FILE" "$RED2PR_BACKUP_TRUSTED_KEYS_FILE"; do
    [[ -f "$_secret_file" ]] && ensure_container_readable_secret "$_secret_file"
  done
  unset _secret_file
}

ensure_existing_secrets_container_readable() {
  # ADR-060 cohort fix: the upgrade/rollback probe starts the database
  # (as its recorded native uid, e.g. 70 for a repaired v1.0.0 alpine
  # install) and a one-off control container BEFORE do_install's
  # readable-secret pass. Pre-existing 0600 secret files would be
  # unreadable to those uids, so apply the same pass to the remaining
  # Compose-mounted files here (parent stays under the 0700 secrets
  # directory; files relax to 0644 exactly as do_install does).
  local _secret_file
  for _secret_file in "$RED2PR_POSTGRES_PASSWORD_FILE" "$RED2PR_DATABASE_URL_FILE" "$RED2PR_MASTER_KEY_FILE"; do
    [[ -f "$_secret_file" ]] && ensure_container_readable_secret "$_secret_file"
  done
  unset _secret_file
}

export_worker_ca() {
  local worker_ca_dir="$CANONICAL_DATA_DIR/worker-certs"
  mkdir -p -- "$worker_ca_dir"
  if [[ "$MODE" != worker ]]; then
    # Transient only while the control container (uid 10001) writes the
    # export into this host-owned directory: sticky-bit 1777 lets uid 10001
    # create the file without letting any local user replace files owned
    # by others. Tightened to 0755 below before the worker starts; the
    # worker reads the cert as its owner uid and never needs write access.
    chmod 1777 "$worker_ca_dir"
    # ADR-058: the world-writable window must close even when the export
    # fails or the installer is interrupted. The handler also chains any
    # prior staging cleanup; the prior trap itself is restored afterwards.
    local _prior_exit_trap
    _prior_exit_trap="$(trap -p EXIT || true)"
    _worker_ca_cleanup() {
      chmod 0755 "$worker_ca_dir" 2>/dev/null || true
      cleanup_installer_temps
    }
    trap _worker_ca_cleanup EXIT
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" run --rm -T \
      -v "$worker_ca_dir:/export" \
      control --export-worker-ca /export/ca.crt \
      || fail 'failed to provision worker CA certificate from control plane'
    if [[ -n "$_prior_exit_trap" ]]; then eval "$_prior_exit_trap"; else trap - EXIT; fi
  else
    chmod 0755 "$worker_ca_dir"
  fi
  [[ -f "$worker_ca_dir/ca.crt" && ! -L "$worker_ca_dir/ca.crt" ]] \
    || fail 'worker CA certificate missing; refusing to start worker without pinned RED2PR_WORKER_CA'
  # The file is created by container uid 10001; the host user may not be
  # able to chmod it, and the worker reads it as the same uid either way.
  chmod 644 "$worker_ca_dir/ca.crt" 2>/dev/null || true
  chmod 0755 "$worker_ca_dir"
}

check_rollback_compat() { # check_rollback_compat LIVE_HEAD (empty in dry-run/worker mode)
  python3 - "$PREVIOUS_RELEASE_FILE" "$1" "$MANIFEST" "$ROLLBACK_KNOWN_HEAD" "$ROLLBACK_MIN_VERSION" <<'PY'
import hashlib, json, pathlib, re, sys
path, live_head, manifest_path, known_head, min_version = sys.argv[1:6]
def core(v):
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", str(v))
    return tuple(int(x) for x in m.groups()) if m else None
try:
    prev = json.load(open(path, encoding="utf-8"))
except Exception as exc:
    raise SystemExit(f"previous-release pointer unreadable: {exc}")
manifest = json.load(open(manifest_path, encoding="utf-8"))
if prev.get("version") != manifest["version"]:
    raise SystemExit("rollback target version does not match previous-release pointer")
want = {img["name"]: img["reference"] for img in manifest["images"]}
# ADR-060: the database pin is EXCLUDED from equality — rollback never
# consumes the snapshot/target database image (the recorded running
# server stays up), and post-rollback pointers deliberately diverge
# from the target pin. Strict equality holds for every other image.
prev_images = {k: v for k, v in (prev.get("images") or {}).items() if k != "database"}
want_images = {k: v for k, v in want.items() if k != "database"}
if prev_images != want_images:
    raise SystemExit("rollback image digests do not match the verified manifest")
if not isinstance(prev.get("manifest_sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", prev["manifest_sha256"]):
    raise SystemExit("previous-release pointer has no valid manifest digest")
manifest_digest = hashlib.sha256(pathlib.Path(manifest_path).read_bytes()).hexdigest()
if prev.get("manifest_sha256") != manifest_digest:
    raise SystemExit("previous-release pointer digest does not match the verified manifest")
prev_core, floor = core(prev.get("version")), core(min_version)
if prev_core is None or floor is None or prev_core < floor:
    raise SystemExit("rollback target is below the schema-compatible floor (fail closed, NFR-10)")
head_at, head_after = prev.get("head_at_snapshot"), prev.get("head_after_upgrade")
if live_head:
    if live_head == head_at:
        pass
    elif live_head == head_after == known_head and prev_core >= floor:
        pass
    else:
        raise SystemExit(
            f"live schema head {live_head} is incompatible with rollback target "
            f"{prev.get('version')} (recorded at={head_at} after={head_after}); fail closed"
        )
else:
    if head_at not in (None, "") and head_after not in (None, "") and head_at != head_after:
        raise SystemExit("recorded schema heads differ; live probe required before rollback")
PY
}

case "$OS_NAME" in
  linux|ubuntu|debian)
    [[ "$OS_NAME" == ubuntu || "$OS_NAME" == debian ]] || fail 'supported Linux installers require Ubuntu or Debian'
    ;;
  macos)
    [[ "$OS_VERSION" =~ ^[0-9]+$ && "$OS_VERSION" -ge 15 ]] || fail 'macOS 15 or newer is required'
    ;;
  *) fail "unsupported operating system: $OS_NAME" ;;
esac
case "$ARCH" in x86_64|aarch64|arm64) : ;; *) fail "unsupported CPU architecture: $ARCH" ;; esac

MINIMUMS="$(RED2PR_INSTALL_OS="$PROFILE_OS" python3 - "$MANIFEST" <<'PY'
import json, os, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
profile = doc["minimums"][os.environ["RED2PR_INSTALL_OS"]]
print(profile["cpus"], profile["ram_bytes"], profile["disk_bytes"], " ".join(profile["architectures"]), profile.get("major_version", 0))
PY
)"
read -r MIN_CPUS MIN_RAM MIN_DISK SUPPORTED_ARCHES MIN_OS_VERSION <<<"$MINIMUMS"
case "$ARCH" in x86_64) ARCH_ALIAS=x86_64 ;; aarch64|arm64) ARCH_ALIAS=arm64 ;; esac
[[ " $SUPPORTED_ARCHES " == *" $ARCH_ALIAS "* ]] || fail "release does not support architecture $ARCH_ALIAS"
if [[ "$OS_NAME" == macos && "$OS_VERSION" -lt "$MIN_OS_VERSION" ]]; then
  fail "release requires macOS $MIN_OS_VERSION or newer"
fi
((CPU_COUNT >= MIN_CPUS)) || fail "host requires at least $MIN_CPUS CPUs"
((RAM_BYTES >= MIN_RAM)) || fail "host requires at least $MIN_RAM bytes of memory"
((DISK_BYTES >= MIN_DISK)) || fail "filesystem requires at least $MIN_DISK free bytes"

case "$MODE" in
  local) COMPOSE_FILE="$DEPLOY_DIR/compose.local.yml" ;;
  server) COMPOSE_FILE="$DEPLOY_DIR/compose.server.yml" ;;
  worker) COMPOSE_FILE="$DEPLOY_DIR/compose.distributed-worker.yml" ;;
esac
if command -v docker >/dev/null && docker compose version >/dev/null 2>&1; then
  COMPOSE=(docker compose)
  RUNTIME=(docker)
elif command -v podman >/dev/null && podman compose version >/dev/null 2>&1; then
  COMPOSE=(podman compose)
  RUNTIME=(podman)
elif command -v podman-compose >/dev/null; then
  COMPOSE=(podman-compose)
  RUNTIME=(podman)
else
  fail 'Docker Compose v2 or podman-compose is required; installer will not install a runtime'
fi
"${RUNTIME[@]}" info >/dev/null 2>&1 || fail 'container runtime is installed but not ready; start it and rerun the installer'

case "$MODE" in
  local) REQUIRED_PORTS="${RED2PR_HTTP_PORT:-8080}/tcp ${RED2PR_MTLS_PORT:-8443}/tcp" ;;
  server) REQUIRED_PORTS="${RED2PR_HTTP_PORT:-80}/tcp ${RED2PR_HTTPS_PORT:-443}/tcp ${RED2PR_HTTPS_PORT:-443}/udp ${RED2PR_BOOTSTRAP_PORT:-18080}/tcp ${RED2PR_MTLS_PORT:-8443}/tcp" ;;
  worker) REQUIRED_PORTS= ;;
esac
if [[ "$OPERATION" == install && -n "$REQUIRED_PORTS" ]]; then
  python3 - "$REQUIRED_PORTS" <<'PY' || fail 'one or more required host ports are already in use'
import socket, sys
for entry in sys.argv[1].split():
    raw_port, protocol = entry.split("/", 1)
    family = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
    probe = socket.socket(socket.AF_INET, family)
    try:
        probe.bind(("0.0.0.0", int(raw_port)))
    except OSError:
        raise SystemExit(1)
    finally:
        probe.close()
PY
fi

while IFS=$'\t' read -r NAME REPOSITORY DIGEST; do
  case "$NAME" in
    control) export RED2PR_CONTROL_REPOSITORY="$REPOSITORY" RED2PR_CONTROL_DIGEST="$DIGEST" ;;
    worker) export RED2PR_WORKER_REPOSITORY="$REPOSITORY" RED2PR_WORKER_DIGEST="$DIGEST" ;;
    database) _DB_USER="$(db_image_user "${REPOSITORY}@sha256:${DIGEST}")" || fail 'cannot pair manifest database image with postgres uid (ADR-060 fail closed)'; export RED2PR_DATABASE_REPOSITORY="$REPOSITORY" RED2PR_DATABASE_DIGEST="$DIGEST" RED2PR_DATABASE_USER="$_DB_USER" ;;
    redis) export RED2PR_REDIS_REPOSITORY="$REPOSITORY" RED2PR_REDIS_DIGEST="$DIGEST" ;;
    caddy) export RED2PR_CADDY_REPOSITORY="$REPOSITORY" RED2PR_CADDY_DIGEST="$DIGEST" ;;
  esac
done < <(python3 - "$MANIFEST" <<'PY'
import json, sys
for image in json.load(open(sys.argv[1], encoding="utf-8"))["images"]:
    repository, digest = image["reference"].split("@sha256:", 1)
    print(f"{image['name']}\t{repository}\t{digest}")
PY
)
if [[ "$DRY_RUN" != 1 && "$MODE" != worker && ( "$OPERATION" == upgrade || "$OPERATION" == rollback ) ]]; then
  # ADR-060: on mutating upgrade/rollback the database server image is
  # the RECORDED running one (current-release.json), never the target
  # manifest pin. Upgrade may flip it only through the guarded
  # dump/restore path; rollback never changes it. Fail closed when the
  # recorded reference is missing instead of guessing.
  [[ -f "$CURRENT_RELEASE_FILE" ]] || fail 'no existing installation found under the data directory; refusing to guess the running database image (ADR-060)'
  _RECORDED_DB_REF="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["images"]["database"])' "$CURRENT_RELEASE_FILE")" \
    || fail 'recorded database image is missing in current-release.json; refusing blind database upgrade/rollback (ADR-060 fail closed)'
  [[ "$_RECORDED_DB_REF" == *@sha256:* ]] || fail 'recorded database image reference is malformed; refusing to proceed (ADR-060)'
  _DB_USER="$(db_image_user "$_RECORDED_DB_REF")" || fail 'cannot pair recorded database image with postgres uid (ADR-060 fail closed)'
  export RED2PR_DATABASE_REPOSITORY="${_RECORDED_DB_REF%@sha256:*}" \
    RED2PR_DATABASE_DIGEST="${_RECORDED_DB_REF##*@sha256:}" \
    RED2PR_DATABASE_USER="$_DB_USER"
  unset _RECORDED_DB_REF _DB_USER
fi
export RED2PR_RELEASE_MANIFEST_FILE="${RED2PR_RELEASE_MANIFEST_FILE:-$CANONICAL_DATA_DIR/releases/$RELEASE_VERSION/release-manifest.json}"
export RED2PR_CONFIG_FILE="${RED2PR_CONFIG_FILE:-$CANONICAL_DATA_DIR/config/config.yaml}"
export RED2PR_DATABASE_URL_FILE="${RED2PR_DATABASE_URL_FILE:-$CANONICAL_DATA_DIR/secrets/database_url}"
export RED2PR_ADMIN_DATABASE_URL_FILE="${RED2PR_ADMIN_DATABASE_URL_FILE:-$CANONICAL_DATA_DIR/secrets/admin_database_url}"
export RED2PR_APP_PASSWORD_FILE="${RED2PR_APP_PASSWORD_FILE:-$CANONICAL_DATA_DIR/secrets/red2pr_app_password}"
export RED2PR_POSTGRES_PASSWORD_FILE="${RED2PR_POSTGRES_PASSWORD_FILE:-$CANONICAL_DATA_DIR/secrets/postgres_password}"
export RED2PR_MASTER_KEY_FILE="${RED2PR_MASTER_KEY_FILE:-$CANONICAL_DATA_DIR/secrets/master.key}"
export RED2PR_REDIS_PASSWORD_FILE="${RED2PR_REDIS_PASSWORD_FILE:-$CANONICAL_DATA_DIR/secrets/redis_password}"
export RED2PR_REDIS_URL_FILE="${RED2PR_REDIS_URL_FILE:-$CANONICAL_DATA_DIR/secrets/redis_url}"
export RED2PR_BACKUP_SIGNING_KEY_FILE="${RED2PR_BACKUP_SIGNING_KEY_FILE:-$CANONICAL_DATA_DIR/secrets/backup_signing_key.pem}"
export RED2PR_BACKUP_TRUSTED_KEYS_FILE="${RED2PR_BACKUP_TRUSTED_KEYS_FILE:-$CANONICAL_DATA_DIR/secrets/backup_trusted_keys.json}"
export RED2PR_BACKUP_SIGNER_KEY_ID="${RED2PR_BACKUP_SIGNER_KEY_ID:-installer-backup-key-v1}"
export RED2PR_MTLS_PORT="${RED2PR_MTLS_PORT:-8443}"
export RED2PR_MTLS_BIND_ADDRESS="${RED2PR_MTLS_BIND_ADDRESS:-127.0.0.1}"
# Backup provenance digests (ADR-056): build digest comes from the signed
# manifest control digest at Compose interpolation time; the config digest
# is computed from the provisioned config file in do_install. The dry-run
# placeholder keeps `compose config` satisfiable without mutating state.
export RED2PR_CONFIG_DIGEST="${RED2PR_CONFIG_DIGEST:-0000000000000000000000000000000000000000000000000000000000000000}"
_CALLER_REDIS_PASSWORD="${RED2PR_REDIS_PASSWORD:-}"
# ADR-058: persisted secrets are loaded BEFORE any Compose call on every
# mutating path (install/upgrade/rollback). The "dry-run-only" placeholder
# exists solely so `compose config` interpolation succeeds under --dry-run;
# it is never exported on a mutating path, so a Compose recreate can never
# be stamped with placeholder credentials.
if [[ -z "${RED2PR_REDIS_PASSWORD:-}" && -f "$RED2PR_REDIS_PASSWORD_FILE" && ! -L "$RED2PR_REDIS_PASSWORD_FILE" ]]; then
  RED2PR_REDIS_PASSWORD="$(tr -d '\r\n' < "$RED2PR_REDIS_PASSWORD_FILE")"
fi
if [[ -z "${RED2PR_REDIS_PASSWORD:-}" && "$DRY_RUN" == 1 ]]; then
  RED2PR_REDIS_PASSWORD=dry-run-only
fi
export RED2PR_REDIS_PASSWORD
export RED2PR_CADDYFILE="$DEPLOY_DIR/Caddyfile"
if [[ "$MODE" == server && "$DRY_RUN" != 1 && "$OPERATION" != uninstall ]]; then
  # PA round-3 optional: validate RED2PR_FQDN FIRST so an invalid/missing
  # name fails closed before writing anything.
  [[ "${RED2PR_FQDN:-}" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]] || fail 'server mode requires a valid RED2PR_FQDN before issuing TLS setup links'
else
  RED2PR_FQDN="${RED2PR_FQDN:-red2pr.invalid}"
fi

persist_server_caddyfile() {
  # PAND-51: persist the authenticated Caddyfile into the canonical
  # config dir ONLY from mutating success paths — do_install and
  # do_upgrade after artifact staging succeeds, do_rollback after
  # check_rollback_compat succeeds — so a rejected upgrade/rollback
  # never mutates the persisted operator config. In flat-tarball mode
  # DEPLOY_DIR is ephemeral staging deleted at EXIT, which would
  # strand the Caddy bind-mount source on first restart; the atomic
  # copy (0644 under the 0700 config dir) plus the RED2PR_CADDYFILE
  # repoint fixes that. No-op outside server mode; never called on
  # --dry-run paths (which exit before operation dispatch).
  [[ "$MODE" == server ]] || return 0
  mkdir -p -- "$CANONICAL_DATA_DIR/config"
  cp -- "$DEPLOY_DIR/Caddyfile" "$CANONICAL_DATA_DIR/config/Caddyfile.tmp"
  chmod 644 "$CANONICAL_DATA_DIR/config/Caddyfile.tmp"
  mv -- "$CANONICAL_DATA_DIR/config/Caddyfile.tmp" "$CANONICAL_DATA_DIR/config/Caddyfile"
  export RED2PR_CADDYFILE="$CANONICAL_DATA_DIR/config/Caddyfile"
}
export RED2PR_FQDN
export RED2PR_CONTROL_URL="${RED2PR_CONTROL_URL:-https://127.0.0.1:8443}"
export RED2PR_WORKER_CERT_DIR="${RED2PR_WORKER_CERT_DIR:-$CANONICAL_DATA_DIR/worker-certs}"
export RED2PR_WORKER_NETWORK="${RED2PR_WORKER_NETWORK:-red2pr-mtls-egress}"
_ISSUER_SECRET_FILE="$CANONICAL_DATA_DIR/secrets/bootstrap_issuer"
if [[ -z "${RED2PR_BOOTSTRAP_ISSUER_SECRET:-}" && -f "$_ISSUER_SECRET_FILE" && ! -L "$_ISSUER_SECRET_FILE" ]]; then
  RED2PR_BOOTSTRAP_ISSUER_SECRET="$(tr -d '\r\n' < "$_ISSUER_SECRET_FILE")"
fi
if [[ -z "${RED2PR_BOOTSTRAP_ISSUER_SECRET:-}" && "$DRY_RUN" == 1 ]]; then
  RED2PR_BOOTSTRAP_ISSUER_SECRET=dry-run-only
fi
export RED2PR_BOOTSTRAP_ISSUER_SECRET

if ((DRY_RUN)); then
  printf 'Preflight: mode=%s data_dir=%s os=%s arch=%s cpu=%s memory=%s\n' "$MODE" "$CANONICAL_DATA_DIR" "$OS_NAME" "$ARCH_ALIAS" "$CPU_COUNT" "$RAM_BYTES"
  if [[ "${COMPOSE[0]}" == podman-compose ]]; then
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" config >/dev/null
  else
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" config --quiet
  fi
  case "$OPERATION" in
    install) : ;;
    upgrade)
      [[ -f "$CURRENT_RELEASE_FILE" ]] || fail 'dry-run upgrade: no existing installation found under the data directory'
      _CURRENT_VERSION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["version"])' "$CURRENT_RELEASE_FILE")" || fail 'dry-run upgrade: current-release pointer unreadable'
      ver_gt "$RELEASE_VERSION" "$_CURRENT_VERSION" || fail "dry-run upgrade: target $RELEASE_VERSION is not newer than installed $_CURRENT_VERSION"
      printf 'Dry run: upgrade %s -> %s would snapshot previous-release.json, migrate, then roll services (secrets/config/volumes preserved).\n' "$_CURRENT_VERSION" "$RELEASE_VERSION"
      ;;
    rollback)
      [[ -f "$PREVIOUS_RELEASE_FILE" ]] || fail 'dry-run rollback: no previous-release.json snapshot exists'
      check_rollback_compat "" || fail 'dry-run rollback: compatibility check failed (fail closed)'
      printf 'Dry run: rollback to %s would run the live schema-compat check, restore digests/pointer, and restart.\n' "$RELEASE_VERSION"
      ;;
    uninstall)
      if [[ "$PURGE" == 1 ]]; then
        check_purge_confinement "$DATA_DIR" || fail 'dry-run purge: target failed canonical/symlink confinement guards'
        printf 'Dry run: uninstall --purge target %s is confined and would be removed with its Compose volumes.\n' "$CANONICAL_DATA_DIR"
      else
        printf 'Dry run: uninstall would stop services and preserve data under %s.\n' "$CANONICAL_DATA_DIR"
      fi
      ;;
  esac
  printf 'Dry run passed; no files, services, or host settings changed.\n'
  exit 0
fi

do_install() {
# PA C-1: persist ONLY after stage_release_artifacts succeeds in each
# branch below (persist creates releases/$VERSION/, which staging
# treats as an already-staged dir). Still ahead of every Compose call.
if [[ "$MODE" == worker ]]; then
  # ADR-058 worker mode: a distributed worker host holds NO control-plane
  # secrets and NO control config (`deployment_mode: worker` is not a valid
  # control deployment mode — the enum is local|server|distributed). The
  # worker needs only the staged release artifacts, the pinned worker CA
  # it enrolled with, and its Compose stack (zero DB/master secrets).
  mkdir -p -- "$CANONICAL_DATA_DIR"
  chmod 700 "$CANONICAL_DATA_DIR"
  stage_release_artifacts
  persist_release_manifest
  # ADR-057 primary path (PAND-49): provision the host worker venv that
  # deploy/systemd/red2pr-worker.service executes; the Compose container
  # below remains the VM packaging/CI artifact path.
  install_worker_venv
  export_worker_ca
  "${COMPOSE[@]}" -f "$COMPOSE_FILE" up -d
  write_release_pointer "$RELEASE_VERSION" "$MANIFEST_SHA256" "$CURRENT_RELEASE_FILE"
  install_cli_venv
  printf 'Deployment %s is installed (worker-only mode; no local control plane to health-check).\n' "$RELEASE_VERSION"
  return 0
fi
mkdir -p -- "$CANONICAL_DATA_DIR/secrets" "$CANONICAL_DATA_DIR/config"
chmod 700 "$CANONICAL_DATA_DIR" "$CANONICAL_DATA_DIR/secrets" "$CANONICAL_DATA_DIR/config"
# Secret files are created 0600. The files bind-mounted into containers
# (control uid 10001, database uid 999) are relaxed to 0644 ONLY by
# ensure_container_readable_secret below, after verifying the parent
# directory is 0700 (the host-side access gate). Env-redirected paths
# outside a 0700 parent fail closed. Host-only secrets (bootstrap issuer)
# stay 0600 and are never relaxed.

if [[ ! -e "$RED2PR_MASTER_KEY_FILE" ]]; then
  mkdir -p -- "$(dirname -- "$RED2PR_MASTER_KEY_FILE")"
  openssl rand -hex 32 > "$RED2PR_MASTER_KEY_FILE"
  chmod 600 "$RED2PR_MASTER_KEY_FILE"
fi
if [[ ! -e "$RED2PR_POSTGRES_PASSWORD_FILE" ]]; then
  mkdir -p -- "$(dirname -- "$RED2PR_POSTGRES_PASSWORD_FILE")"
  openssl rand -hex 32 > "$RED2PR_POSTGRES_PASSWORD_FILE"
  chmod 600 "$RED2PR_POSTGRES_PASSWORD_FILE"
fi
# ADR-056 dual-role secrets: red2pr_app password + red2pr_admin DSN.
ensure_database_secret_files
if [[ ! -e "$RED2PR_DATABASE_URL_FILE" ]]; then
  mkdir -p -- "$(dirname -- "$RED2PR_DATABASE_URL_FILE")"
  _APP_PW="$(tr -d '\r\n' < "$RED2PR_APP_PASSWORD_FILE")"
  printf 'postgresql+psycopg://red2pr_app:%s@database:5432/red2pr\n' "$_APP_PW" > "$RED2PR_DATABASE_URL_FILE"
  unset _APP_PW
  chmod 600 "$RED2PR_DATABASE_URL_FILE"
elif grep -Eq '^postgresql\+psycopg://(red2pr_admin|red2pr):' "$RED2PR_DATABASE_URL_FILE"; then
  # Legacy single-DSN install: database_url held the bootstrap superuser.
  # Rewrite it to the red2pr_app runtime DSN (role password is (re)set by
  # ensure_database_roles + migration 0001 during this install/upgrade).
  _APP_PW="$(tr -d '\r\n' < "$RED2PR_APP_PASSWORD_FILE")"
  printf 'postgresql+psycopg://red2pr_app:%s@database:5432/red2pr\n' "$_APP_PW" > "$RED2PR_DATABASE_URL_FILE"
  unset _APP_PW
  chmod 600 "$RED2PR_DATABASE_URL_FILE"
fi
ensure_deployment_secret_files
if [[ ! -e "$RED2PR_CONFIG_FILE" ]]; then
  mkdir -p -- "$(dirname -- "$RED2PR_CONFIG_FILE")"
  if [[ "$MODE" == server ]]; then
    _PUBLIC_URL="https://${RED2PR_FQDN}"
  else
    _PUBLIC_URL="http://127.0.0.1:${RED2PR_HTTP_PORT:-8080}"
  fi
  cat > "$RED2PR_CONFIG_FILE" <<EOF
instance:
  deployment_mode: ${MODE}
  public_base_url: ${_PUBLIC_URL}
EOF
  chmod 600 "$RED2PR_CONFIG_FILE"
fi
compute_config_digest

ensure_container_readable_secret "$RED2PR_MASTER_KEY_FILE"
ensure_container_readable_secret "$RED2PR_POSTGRES_PASSWORD_FILE"
ensure_container_readable_secret "$RED2PR_DATABASE_URL_FILE"
ensure_container_readable_secret "$RED2PR_ADMIN_DATABASE_URL_FILE"
ensure_container_readable_secret "$RED2PR_APP_PASSWORD_FILE"
ensure_container_readable_secret "$RED2PR_REDIS_PASSWORD_FILE"
ensure_container_readable_secret "$RED2PR_REDIS_URL_FILE"
ensure_container_readable_secret "$RED2PR_BACKUP_SIGNING_KEY_FILE"
ensure_container_readable_secret "$RED2PR_BACKUP_TRUSTED_KEYS_FILE"
ensure_container_readable_secret "$RED2PR_CONFIG_FILE"
for required in RED2PR_CONFIG_FILE RED2PR_DATABASE_URL_FILE RED2PR_ADMIN_DATABASE_URL_FILE RED2PR_APP_PASSWORD_FILE RED2PR_POSTGRES_PASSWORD_FILE RED2PR_MASTER_KEY_FILE RED2PR_REDIS_PASSWORD RED2PR_REDIS_PASSWORD_FILE RED2PR_REDIS_URL_FILE; do
  [[ -n "${!required:-}" ]] || fail "required deployment setting is missing: $required"
done
[[ -f "$RED2PR_CONFIG_FILE" && -f "$RED2PR_DATABASE_URL_FILE" && -f "$RED2PR_ADMIN_DATABASE_URL_FILE" && -f "$RED2PR_APP_PASSWORD_FILE" && -f "$RED2PR_POSTGRES_PASSWORD_FILE" && -f "$RED2PR_MASTER_KEY_FILE" ]] || fail 'configuration and secret files must be regular files'
VERSION="$RELEASE_VERSION"
stage_release_artifacts
persist_release_manifest
persist_server_caddyfile
ISSUER_SECRET_FILE="$CANONICAL_DATA_DIR/secrets/bootstrap_issuer"
mkdir -p -- "$(dirname -- "$ISSUER_SECRET_FILE")"
if [[ -e "$ISSUER_SECRET_FILE" ]]; then
  [[ -f "$ISSUER_SECRET_FILE" && ! -L "$ISSUER_SECRET_FILE" ]] || fail 'bootstrap issuer secret path is unsafe'
  [[ "$(wc -c < "$ISSUER_SECRET_FILE")" -ge 64 ]] || fail 'bootstrap issuer secret file is malformed'
  chmod 600 "$ISSUER_SECRET_FILE"
else
  openssl rand -hex 32 > "$ISSUER_SECRET_FILE"
  chmod 600 "$ISSUER_SECRET_FILE"
fi
RED2PR_BOOTSTRAP_ISSUER_SECRET="$(cat -- "$ISSUER_SECRET_FILE")"
[[ "$RED2PR_BOOTSTRAP_ISSUER_SECRET" =~ ^[0-9a-f]{64}$ ]] || fail 'bootstrap issuer secret file is malformed'
export RED2PR_BOOTSTRAP_ISSUER_SECRET
if [[ "$MODE" == server ]]; then
  BOOTSTRAP_PORT="${RED2PR_BOOTSTRAP_PORT:-18080}"
  SETUP_BASE_URL="https://${RED2PR_FQDN}"
else
  BOOTSTRAP_PORT="${RED2PR_HTTP_PORT:-8080}"
  SETUP_BASE_URL="http://127.0.0.1:$BOOTSTRAP_PORT"
fi
if [[ "${COMPOSE[0]}" == podman-compose ]]; then
  "${COMPOSE[@]}" -f "$COMPOSE_FILE" config >/dev/null
else
  "${COMPOSE[@]}" -f "$COMPOSE_FILE" config --quiet
fi
# Worker mode returned at the top of do_install; only local/server reach here.
# Migrate BEFORE the new control plane serves traffic (safe on fresh
# installs and idempotent on upgrades); then start control, wait for
# health, provision the pinned worker CA, and roll the worker in.
"${COMPOSE[@]}" -f "$COMPOSE_FILE" up -d database redis
ensure_database_roles
run_control_migrate
"${COMPOSE[@]}" -f "$COMPOSE_FILE" up -d control
wait_for_health "$BOOTSTRAP_PORT"
export_worker_ca
"${COMPOSE[@]}" -f "$COMPOSE_FILE" up -d
wait_for_health "$BOOTSTRAP_PORT"
write_release_pointer "$VERSION" "$MANIFEST_SHA256" "$CURRENT_RELEASE_FILE"
install_cli_venv
install_worker_venv
BOOTSTRAP_URL="http://127.0.0.1:$BOOTSTRAP_PORT"
BOOTSTRAP_LINK="$(python3 - "$BOOTSTRAP_URL" "$RED2PR_BOOTSTRAP_ISSUER_SECRET" "$SETUP_BASE_URL" <<'PY'
import http.cookiejar, json, sys, urllib.error, urllib.request
base, secret, setup_base = sys.argv[1:]
cookies = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookies))
with opener.open(base + "/api/v1/auth/csrf", timeout=15) as response:
    csrf = json.load(response)
headers = {"Accept":"application/json", "Content-Type":"application/json", "Origin":base,
           "X-CSRF-Token":csrf["csrf_token"], "X-Red2PR-Bootstrap-Issuer":secret}
request = urllib.request.Request(base + "/api/v1/setup/bootstrap-token", data=b"{}", headers=headers, method="POST")
try:
    with opener.open(request, timeout=15) as response: issued = json.load(response)
except urllib.error.HTTPError as error:
    if error.code == 409:
        print("already-claimed")
        raise SystemExit(0)
    raise
from urllib.parse import quote
print(f"{setup_base}/setup#bootstrap_token={quote(issued['bootstrap_token'], safe='')}")
PY
)" || fail 'bootstrap handoff failed'
if [[ "$BOOTSTRAP_LINK" == already-claimed ]]; then
  printf 'Deployment %s is healthy; instance owner is already claimed.\n' "$VERSION"
else
  printf 'Deployment %s is healthy. One-use setup link (expires in 15 minutes): %s\n' "$VERSION" "$BOOTSTRAP_LINK"
fi
}

do_upgrade() {
  [[ -f "$CURRENT_RELEASE_FILE" ]] || fail 'no existing installation found under the data directory; run a fresh install first'
  local current_version
  current_version="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["version"])' "$CURRENT_RELEASE_FILE")" || fail 'current-release pointer is unreadable'
  ver_gt "$RELEASE_VERSION" "$current_version" || fail "upgrade target $RELEASE_VERSION is not newer than installed $current_version (use --rollback to downgrade)"
  local head_at="" head_after=""
  if [[ "$MODE" != worker ]]; then
    # PAND-49: worker hosts hold no control-plane database secret; the
    # check belongs inside this non-worker branch (it previously ran
    # unconditionally and failed 100% of worker upgrades).
    [[ -f "$RED2PR_DATABASE_URL_FILE" ]] || fail 'existing installation secrets are missing; refusing to upgrade'
    # Legacy installs predate ADR-056 secret files AND the red2pr_admin
    # role: the schema probe connects as red2pr_admin, so provision the
    # secret files, start the database with the new mounts, and create
    # the roles BEFORE probing (review PAND-39 Critical). All steps are
    # idempotent and re-run later in this upgrade. PA C-1: the probe's
    # Compose run mounts the manifest file, which does not exist for
    # the target release yet — point it at the active release (or an
    # ephemeral verified copy) so the runtime cannot create
    # releases/$VERSION/release-manifest.json as a directory.
    ensure_database_secret_files
    ensure_deployment_secret_files
    ensure_existing_secrets_container_readable
    use_probe_manifest
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" up -d database redis >/dev/null 2>&1 || true
    ensure_database_roles
    head_at="$(probe_schema_head)"
    restore_probe_manifest_env
  fi
  # ADR-058: download + digest-verify the new release artifacts BEFORE
  # stopping `control` or migrating. A fetch failure here leaves the
  # running release completely untouched.
  stage_release_artifacts
  # PA C-1: persist only after staging succeeds (held: do_install
  # activates the symlink after its own staging re-verification).
  persist_release_manifest hold
  persist_server_caddyfile
  # Snapshot the outgoing release BEFORE any migration or service change.
  # Secrets, config, and the PostgreSQL/Redis volumes are never touched here.
  python3 - "$CURRENT_RELEASE_FILE" "$PREVIOUS_RELEASE_FILE" "$head_at" <<'PY'
import json, pathlib, sys
from datetime import datetime, timezone
current = json.load(open(sys.argv[1], encoding="utf-8"))
snapshot = dict(current)
snapshot["head_at_snapshot"] = sys.argv[3] or None
snapshot["head_after_upgrade"] = None
snapshot["snapshot_at_utc"] = datetime.now(timezone.utc).isoformat()
target = pathlib.Path(sys.argv[2])
tmp = target.with_suffix(".json.tmp")
tmp.write_text(json.dumps(snapshot, sort_keys=True, indent=2) + "\n", encoding="utf-8")
tmp.replace(target)
PY
  if [[ "$MODE" != worker ]]; then
    # ADR-060 database-image decision, made BEFORE any service stop or
    # migration and AFTER target artifacts are staged+verified: same
    # recorded reference or same known libc family upgrades in place;
    # a family change logs a guarded dump/restore migration first.
    # Unknown-family changes fail closed (never swap in place blind).
    local _current_db_ref="" _target_db_ref="" _current_db_family="" _target_db_family="" _current_db_major="" _target_db_major=""
    _current_db_ref="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["images"]["database"])' "$CURRENT_RELEASE_FILE")" \
      || fail 'recorded database image is missing in current-release.json; refusing upgrade (ADR-060 fail closed)'
    _target_db_ref="$(python3 -c 'import json,sys; print(next(i["reference"] for i in json.load(open(sys.argv[1], encoding="utf-8"))["images"] if i["name"] == "database"))' "$MANIFEST")" \
      || fail 'target manifest database image is missing (ADR-060)'
    _current_db_family="$(db_image_family "$_current_db_ref")"
    _target_db_family="$(db_image_family "$_target_db_ref")"
    _current_db_major="$(db_image_major "$_current_db_ref")"
    _target_db_major="$(db_image_major "$_target_db_ref")"
    if [[ "$_current_db_ref" == "$_target_db_ref" || ( "$_current_db_family" != unknown && "$_current_db_family" == "$_target_db_family" && "$_current_db_major" != unknown && "$_current_db_major" == "$_target_db_major" ) ]]; then
      # In-place path: flip the database env to the TARGET reference
      # (same-family minor/digest upgrade on the live PGDATA volume).
      _DB_USER="$(db_image_user "$_target_db_ref")" || fail 'cannot pair target database image with postgres uid (ADR-060 fail closed)'
      export RED2PR_DATABASE_REPOSITORY="${_target_db_ref%@sha256:*}" \
        RED2PR_DATABASE_DIGEST="${_target_db_ref##*@sha256:}" \
        RED2PR_DATABASE_USER="$_DB_USER"
      unset _DB_USER
      python3 - "$PREVIOUS_RELEASE_FILE" "$_current_db_ref" "$_target_db_ref" "$_current_db_family" "$_target_db_family" <<'PY'
import json, pathlib, sys
from datetime import datetime, timezone
target = pathlib.Path(sys.argv[1])
snapshot = json.loads(target.read_text(encoding="utf-8"))
snapshot["db_migration"] = {
    "method": "in-place",
    "from_reference": sys.argv[2],
    "to_reference": sys.argv[3],
    "from_family": sys.argv[4],
    "to_family": sys.argv[5],
    "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
}
tmp = target.with_suffix(".json.tmp")
tmp.write_text(json.dumps(snapshot, sort_keys=True, indent=2) + "\n", encoding="utf-8")
tmp.replace(target)
PY
      printf 'Database image %s -> %s: same reference or same libc family (%s); in-place upgrade (ADR-060).\n' "$_current_db_ref" "$_target_db_ref" "${_current_db_family:-unknown}"
    else
      [[ "$_current_db_family" != unknown && "$_target_db_family" != unknown ]] \
        || fail "database image family change with unknown family ($_current_db_ref -> $_target_db_ref); refusing in-place swap and cannot classify the dump/restore target (ADR-060 fail closed)"
      migrate_database_image_dump_restore "$_current_db_ref" "$_target_db_ref" "$_current_db_family" "$_target_db_family" "$head_at"
    fi
    unset _current_db_ref _target_db_ref _current_db_family _target_db_family _current_db_major _target_db_major
  fi
  if [[ "$MODE" != worker ]]; then
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" stop control >/dev/null 2>&1 || true
    # Legacy volumes bootstrap as `red2pr`; create red2pr_admin/red2pr_app
    # before migrating as admin (idempotent; do_install re-runs both).
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" up -d database redis >/dev/null 2>&1 || true
    ensure_database_roles
    run_control_migrate
    head_after="$(probe_schema_head)"
    python3 - "$PREVIOUS_RELEASE_FILE" "$head_after" <<'PY'
import json, pathlib, sys
target = pathlib.Path(sys.argv[1])
snapshot = json.loads(target.read_text(encoding="utf-8"))
snapshot["head_after_upgrade"] = sys.argv[2]
tmp = target.with_suffix(".json.tmp")
tmp.write_text(json.dumps(snapshot, sort_keys=True, indent=2) + "\n", encoding="utf-8")
tmp.replace(target)
PY
  fi
  do_install
  printf 'Upgraded %s -> %s. Previous release snapshot kept at %s; secrets, config, and data volumes preserved.\n' "$current_version" "$RELEASE_VERSION" "$PREVIOUS_RELEASE_FILE"
}

do_rollback() {
  [[ -f "$PREVIOUS_RELEASE_FILE" ]] || fail 'no previous-release.json snapshot exists; nothing to roll back to'
  local live_head=""
  if [[ "$MODE" != worker ]]; then
    # ADR-058: rollback restarts `control`, which requires the real
    # persisted bootstrap issuer secret — never a placeholder. Fail
    # closed before any Compose call when it is missing.
    [[ -f "$_ISSUER_SECRET_FILE" && ! -L "$_ISSUER_SECRET_FILE" ]] \
      || fail 'bootstrap issuer secret is missing; refusing to roll back a control plane without it'
    RED2PR_BOOTSTRAP_ISSUER_SECRET="$(tr -d '\r\n' < "$_ISSUER_SECRET_FILE")"
    export RED2PR_BOOTSTRAP_ISSUER_SECRET
    # Same ordering as do_upgrade: the probe connects as red2pr_admin, so
    # roles must exist before probing even on legacy-snapshot rollbacks.
    # PA C-1: mount an existing manifest file for the probe (active
    # symlink or ephemeral verified copy), never the not-yet-persisted
    # rollback-target path.
    ensure_database_secret_files
    ensure_deployment_secret_files
    ensure_existing_secrets_container_readable
    use_probe_manifest
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" up -d database redis >/dev/null 2>&1 || true
    ensure_database_roles
    live_head="$(probe_schema_head)"
    restore_probe_manifest_env
  fi
  check_rollback_compat "$live_head" || fail 'rollback compatibility check failed (fail closed); no services were changed'
  # PAND-51: mirror do_upgrade — persist the target manifest HELD
  # before starting control (Compose needs the mount source file),
  # persist the canonical Caddyfile only now that compat has passed,
  # and activate current-release-manifest.json only after the
  # rolled-back stack is healthy (after compose up in worker mode).
  # A failed health check therefore never repoints the active symlink.
  # PAND-51: re-verify (or fetch) every staged artifact digest of the
  # rollback target BEFORE any service is touched — a tampered or
  # truncated staged wheel must fail closed here, never install
  # silently into a host venv below. Staging precedes the held
  # manifest persist (PA C-1: persist creates releases/$VERSION/,
  # which staging would otherwise treat as an already-staged dir).
  stage_release_artifacts
  persist_release_manifest hold
  persist_server_caddyfile
  # Restore the exact digests recorded in the verified snapshot for the
  # application images. ADR-060: the database image is deliberately NOT
  # restored from the snapshot — rollback never changes the database
  # server image; RED2PR_DATABASE_* still holds the recorded running
  # reference from current-release.json (top-level override above).
  local current_db_ref=""
  if [[ "$MODE" != worker ]]; then
    current_db_ref="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["images"]["database"])' "$CURRENT_RELEASE_FILE")" \
      || fail 'recorded database image is missing in current-release.json; refusing rollback (ADR-060 fail closed)'
  fi
  while IFS=$'\t' read -r NAME REPOSITORY DIGEST; do
    case "$NAME" in
      control) export RED2PR_CONTROL_REPOSITORY="$REPOSITORY" RED2PR_CONTROL_DIGEST="$DIGEST" ;;
      worker) export RED2PR_WORKER_REPOSITORY="$REPOSITORY" RED2PR_WORKER_DIGEST="$DIGEST" ;;
      redis) export RED2PR_REDIS_REPOSITORY="$REPOSITORY" RED2PR_REDIS_DIGEST="$DIGEST" ;;
      caddy) export RED2PR_CADDY_REPOSITORY="$REPOSITORY" RED2PR_CADDY_DIGEST="$DIGEST" ;;
    esac
  done < <(python3 - "$PREVIOUS_RELEASE_FILE" <<'PY'
import json, sys
for name, reference in json.load(open(sys.argv[1], encoding="utf-8"))["images"].items():
    repository, digest = reference.split("@sha256:", 1)
    print(f"{name}\t{repository}\t{digest}")
PY
)
  local prev_version prev_sha
  prev_version="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["version"])' "$PREVIOUS_RELEASE_FILE")"
  prev_sha="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["manifest_sha256"])' "$PREVIOUS_RELEASE_FILE")"
  if [[ "$MODE" == worker ]]; then
    export_worker_ca
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" up -d
    persist_release_manifest
  else
    # No migration on rollback: the schema-compat check above guarantees the
    # restored binary understands the live schema (NFR-10 fail closed).
    local rollback_port="${RED2PR_HTTP_PORT:-8080}"
    [[ "$MODE" != server ]] || rollback_port="${RED2PR_BOOTSTRAP_PORT:-18080}"
    # Backups after rollback must stamp the real config digest, not the
    # dry-run zero placeholder (review PAND-39 Required).
    compute_config_digest
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" up -d database redis
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" up -d control
    wait_for_health "$rollback_port"
    export_worker_ca
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" up -d
    wait_for_health "$rollback_port"
    persist_release_manifest
  fi
  # ADR-060: record the ACTUAL running database reference (rollback
  # never changes the database image), not the rollback target pin.
  write_release_pointer "$prev_version" "$prev_sha" "$CURRENT_RELEASE_FILE" "$current_db_ref"
  # PAND-49: refresh CLI/worker host venvs to the rollback target
  # (version-tracked; best-effort like the install path).
  install_cli_venv
  install_worker_venv
  printf 'Rolled back to %s using digests from previous-release.json; schema was not downgraded.\n' "$prev_version"
}

do_uninstall() {
  if [[ "$PURGE" == 1 ]]; then
    check_purge_confinement "$DATA_DIR" || fail 'purge target failed canonical/symlink confinement guards; nothing was deleted'
    [[ "$CANONICAL_DATA_DIR" == "$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$DATA_DIR")" ]] || fail 'purge target resolution mismatch; nothing was deleted'
  fi
  if [[ "$PURGE" == 1 ]]; then
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" down -v --remove-orphans
    check_purge_confinement "$DATA_DIR" || fail 'purge target failed confinement guards after service stop; data directory was NOT deleted'
    rm -rf -- "$CANONICAL_DATA_DIR"
    printf 'Uninstalled and purged %s including Compose volumes (explicit --purge --confirm-purge).\n' "$CANONICAL_DATA_DIR"
  else
    "${COMPOSE[@]}" -f "$COMPOSE_FILE" down --remove-orphans
    printf 'Uninstalled services; data preserved under %s (use --purge --confirm-purge to delete it).\n' "$CANONICAL_DATA_DIR"
  fi
}

case "$OPERATION" in
  install) do_install ;;
  upgrade) do_upgrade ;;
  rollback) do_rollback ;;
  uninstall) do_uninstall ;;
  *) fail "unsupported operation: $OPERATION" ;;
esac
