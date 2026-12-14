#!/usr/bin/env bash
# S6B-expanded PowerShell installer harness: Windows-mock dry-runs through
# install.ps1 (fake wsl.exe + fake podman, real install.sh + real signing),
# -VerifyOnly zero-mutation proofs (with and without WSL), Cosign mode,
# -WslDataDir validation, upgrade/rollback/uninstall/purge dry-runs, and
# the WSL2-reboot checkpoint -> -Resume lifecycle (ADR-058).
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
TEST_DIR="$(mktemp -d /tmp/red2pr-powershell-installer-test.XXXXXX)"
cleanup() {
  case "$TEST_DIR" in
    /tmp/red2pr-powershell-installer-test.*) rm -rf -- "$TEST_DIR" ;;
    *) printf 'refusing to remove unexpected test path: %s\n' "$TEST_DIR" >&2; return 1 ;;
  esac
}
trap cleanup EXIT

mkdir -p -- "$TEST_DIR/deploy"
cp -R -- "$ROOT/deploy/install" "$ROOT/deploy/security" "$ROOT/deploy/compose" "$TEST_DIR/deploy/"
chmod 700 "$TEST_DIR/deploy/install/install.sh"
python3 - "$TEST_DIR" <<'PY'
import hashlib, json, sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

root = Path(sys.argv[1])
key = Ed25519PrivateKey.generate()
(root / "private.pem").write_bytes(key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
))
(root / "public.pem").write_bytes(key.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
))
images = {
    name: f"registry.example.invalid/red2pr/{name}@sha256:{char * 64}"
    for name, char in (("control", "a"), ("worker", "b"), ("database", "c"), ("redis", "d"), ("caddy", "e"))
}
images["database"] = f"registry.example.invalid/red2pr/database:16-bookworm@sha256:{'c' * 64}"
draft = {
    "schema_version": 1,
    "version": "1.0.0-rc.1",
    "artifacts": [{"name": "red2pr-cli", "kind": "cli", "url": "https://releases.example.invalid/cli", "sha256": "f" * 64}],
    "images": [{"name": name, "reference": reference} for name, reference in images.items()],
    "minimums": {
        "linux": {"architectures": ["x86_64"], "cpus": 1, "ram_bytes": 536870912, "disk_bytes": 1073741824},
        "macos": {"architectures": ["arm64"], "major_version": 15, "cpus": 1, "ram_bytes": 536870912, "disk_bytes": 1073741824},
        "windows": {"architectures": ["x86_64"], "build": 22000, "cpus": 1, "ram_bytes": 536870912, "disk_bytes": 1073741824},
    },
}
(root / "draft.json").write_text(json.dumps(draft), encoding="utf-8")
draft010 = dict(draft, version="0.1.0")
(root / "draft-0.1.0.json").write_text(json.dumps(draft010), encoding="utf-8")
install = root / "deploy" / "install"
(install / "trust-root.pub").write_bytes((root / "public.pem").read_bytes())
(install / "trust-root.revoked").write_text("", encoding="ascii")
PY

INSTALL_DIR="$TEST_DIR/deploy/install"
MANIFEST="$TEST_DIR/manifest.json"
SIGNATURE="$TEST_DIR/manifest.sig"
MANIFEST_010="$TEST_DIR/manifest-0.1.0.json"
SIGNATURE_010="$TEST_DIR/manifest-0.1.0.sig"
python3 "$TEST_DIR/deploy/security/sign_release.py" sign \
  --input "$TEST_DIR/draft.json" --key "$TEST_DIR/private.pem" \
  --output "$MANIFEST" --signature "$SIGNATURE"
python3 "$TEST_DIR/deploy/security/sign_release.py" sign \
  --input "$TEST_DIR/draft-0.1.0.json" --key "$TEST_DIR/private.pem" \
  --output "$MANIFEST_010" --signature "$SIGNATURE_010"

mkdir -p -- "$TEST_DIR/bin"
cat >"$TEST_DIR/bin/podman" <<'SH'
#!/bin/sh
# compose version/config succeed so install.sh --dry-run is hermetic
# without a real container runtime (dry-run never starts services).
case "${1:-}" in
  info) exit 0 ;;
  compose)
    case "${2:-}" in
      version) printf 'podman version 4.9.3\n' ;;
      *) : ;;
    esac
    exit 0 ;;
  --version) printf 'podman version 4.9.3\n' ;;
  *) exit 0 ;;
esac
SH
cat >"$TEST_DIR/bin/wsl.exe" <<'SH'
#!/bin/sh
case "${1:-}" in
  --status) exit 0 ;;
  --list)
    if [ "${2:-}" = --quiet ]; then printf 'Ubuntu\n'; else printf '  NAME      STATE    VERSION\n* Ubuntu    Stopped  2\n'; fi
    ;;
  --exec)
    shift
    if [ "${1:-}" = wslpath ]; then printf '%s\n' "$3"; exit 0; fi
    exec "$@"
    ;;
  *) exit 2 ;;
esac
SH
cat >"$TEST_DIR/bin/cosign" <<'SH'
#!/bin/sh
# Fake cosign verify-blob: succeeds only when the bundle's manifest_sha256
# matches the blob (last argument) being verified. `version` reports
# $RED2PR_TEST_COSIGN_VERSION (default: the >=3.1.5 floor, PAND-147).
case "${1:-}" in
  version) printf 'GitVersion:    v%s\n' "${RED2PR_TEST_COSIGN_VERSION:-3.1.5}"; exit 0 ;;
  verify-blob) ;;
  *) exit 2 ;;
esac
shift
bundle=""; manifest=""; prev=""
for arg in "$@"; do
  if [ "$prev" = --bundle ]; then bundle="$arg"; fi
  prev="$arg"; manifest="$arg"
done
[ -n "$bundle" ] && [ -f "$bundle" ] && [ -f "$manifest" ] || exit 1
want="$(sed -n 's/.*"manifest_sha256":"\([0-9a-f]*\)".*/\1/p' "$bundle")"
actual="$(openssl dgst -sha256 -r "$manifest" | cut -d' ' -f1)"
[ -n "$want" ] && [ "$want" = "$actual" ]
SH
chmod 700 "$TEST_DIR/bin/podman" "$TEST_DIR/bin/wsl.exe" "$TEST_DIR/bin/cosign"
cat >"$TEST_DIR/mock-windows.ps1" <<'PS'
param([string]$Installer, [string]$Manifest, [string]$Signature, [string]$DataDir,
      [string]$ExtraArgs = '-DryRun', [string]$WslDataDir = '',
      [string]$VerifyMode = '', [string]$CosignBundle = '')
$env:ProgramData = '/tmp/red2pr-test-programdata'
$env:windir = '/tmp/red2pr-test-windows'
$env:ProgramFiles = '/tmp/red2pr-test-programfiles'
function Get-CimInstance {
    param([string]$ClassName, [string]$Filter)
    switch ($ClassName) {
        'Win32_OperatingSystem' { return [pscustomobject]@{ BuildNumber = '22631' } }
        'Win32_ComputerSystem' { return [pscustomobject]@{ SystemType = 'x64-based PC'; NumberOfLogicalProcessors = 4; TotalPhysicalMemory = 8589934592L } }
        'Win32_LogicalDisk' { return [pscustomobject]@{ FreeSpace = 21474836480L } }
        default { throw "unexpected CIM query: $ClassName" }
    }
}
$installerArgs = @{ Mode = 'local'; DataDir = $DataDir; Manifest = $Manifest }
if ($Signature) { $installerArgs['Signature'] = $Signature }
if ($VerifyMode) { $installerArgs['VerifyMode'] = $VerifyMode }
if ($CosignBundle) { $installerArgs['CosignBundle'] = $CosignBundle }
if ($WslDataDir) { $installerArgs['WslDataDir'] = $WslDataDir }
$extra = @($ExtraArgs -split ' ' | Where-Object { $_ })
# Switch tokens must splat as a hashtable ($true), not literal strings.
$extraTable = @{}
$extraPositional = @()
foreach ($token in $extra) {
    if ($token.StartsWith('-')) { $extraTable[$token.TrimStart('-')] = $true }
    else { $extraPositional += $token }
}
& $Installer @installerArgs @extraTable @extraPositional
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
PS

export PATH="$TEST_DIR/bin:/tmp/testdeps/bin:/usr/local/bin:/usr/bin:/bin:/opt/microsoft/powershell/7-lts"
export PYTHONPATH="/tmp/testdeps${PYTHONPATH:+:$PYTHONPATH}"
export HOME=/tmp/red2pr-powershell-home
export XDG_CACHE_HOME=/tmp/red2pr-powershell-cache
export XDG_CONFIG_HOME=/tmp/red2pr-powershell-config
export ProgramData=/tmp/red2pr-test-programdata
export windir=/tmp/red2pr-test-windows
export ProgramFiles=/tmp/red2pr-test-programfiles

run_mock() { # run_mock MANIFEST SIGNATURE DATADIR [mock named args...]
  local manifest="$1" signature="$2" data_dir="$3"
  shift 3
  pwsh -NoProfile -File "$TEST_DIR/mock-windows.ps1" \
    "$INSTALL_DIR/install.ps1" "$manifest" "$signature" "$data_dir" "$@"
}

printf 'case: local dry-run through install.ps1 + install.sh\n'
run_mock "$MANIFEST" "$SIGNATURE" /var/lib/red2pr/windows-installer-dryrun \
  >"$TEST_DIR/powershell-dry-run.log" 2>&1
cat "$TEST_DIR/powershell-dry-run.log"
grep -Fq 'Dry run passed; no files, services, or host settings changed.' "$TEST_DIR/powershell-dry-run.log" || {
  printf 'PowerShell dry-run did not reach the POSIX compose preflight\n' >&2
  exit 1
}

printf 'case: -VerifyOnly performs zero filesystem mutation (WSL present)\n'
VERIFY_DATA="$TEST_DIR/verify-data"
run_mock "$MANIFEST" "$SIGNATURE" "$VERIFY_DATA" -ExtraArgs '-VerifyOnly' \
  >"$TEST_DIR/verify-only.log" 2>&1
grep -Fq 'Verified signed Red2PR release' "$TEST_DIR/verify-only.log" || {
  printf '-VerifyOnly did not report verification\n' >&2; exit 1
}
[[ ! -e "$VERIFY_DATA" ]] || { printf '-VerifyOnly created the data directory\n' >&2; exit 1; }

printf 'case: -VerifyOnly without WSL fails closed with zero mutation\n'
VERIFY_NOWSL_DATA="$TEST_DIR/verify-nowSL-data"
set +e
env -u PATH PATH=/usr/local/bin:/usr/bin:/bin:/opt/microsoft/powershell/7-lts pwsh -NoProfile -File "$INSTALL_DIR/install.ps1" \
  -Mode local -DataDir "$VERIFY_NOWSL_DATA" -Manifest "$MANIFEST" -Signature "$SIGNATURE" -VerifyOnly \
  >"$TEST_DIR/verify-only-nowsl.log" 2>&1
verify_nowSL_exit=$?
set -e
cat "$TEST_DIR/verify-only-nowsl.log"
[[ "$verify_nowSL_exit" == 2 ]] || { printf '-VerifyOnly without WSL exit=%s, expected 2\n' "$verify_nowSL_exit" >&2; exit 1; }
grep -Fq 'No files were changed' "$TEST_DIR/verify-only-nowsl.log" || { printf '-VerifyOnly no-WSL message missing\n' >&2; exit 1; }
[[ ! -e "$VERIFY_NOWSL_DATA" ]] || { printf '-VerifyOnly without WSL mutated the filesystem\n' >&2; exit 1; }

printf 'case: cosign verify mode (good bundle passes, bad bundle fails closed)\n'
MANIFEST_SHA="$(python3 -c 'import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$MANIFEST")"
printf '{"manifest_sha256":"%s"}\n' "$MANIFEST_SHA" >"$TEST_DIR/cosign-good.json"
printf '{"manifest_sha256":"%s"}\n' "$(printf '0'%.0s {1..64})" >"$TEST_DIR/cosign-bad.json"
run_mock "$MANIFEST" "" "$TEST_DIR/cosign-data" -ExtraArgs '-VerifyOnly' \
  -VerifyMode cosign -CosignBundle "$TEST_DIR/cosign-good.json" \
  >"$TEST_DIR/cosign-good.log" 2>&1 || { printf 'cosign good bundle rejected\n' >&2; cat "$TEST_DIR/cosign-good.log" >&2; exit 1; }
set +e
run_mock "$MANIFEST" "" "$TEST_DIR/cosign-data" -ExtraArgs '-VerifyOnly' \
  -VerifyMode cosign -CosignBundle "$TEST_DIR/cosign-bad.json" \
  >"$TEST_DIR/cosign-bad.log" 2>&1
cosign_bad_exit=$?
set -e
[[ "$cosign_bad_exit" != 0 ]] || { printf 'cosign bad bundle accepted\n' >&2; exit 1; }

printf 'case: old cosign fails closed at the version precheck (PAND-147)\n'
set +e
( export RED2PR_TEST_COSIGN_VERSION=2.2.0; run_mock "$MANIFEST" "" "$TEST_DIR/cosign-data" -ExtraArgs '-VerifyOnly' \
  -VerifyMode cosign -CosignBundle "$TEST_DIR/cosign-good.json" ) \
  >"$TEST_DIR/cosign-old.log" 2>&1
cosign_old_exit=$?
set -e
[[ "$cosign_old_exit" != 0 ]] || { printf 'cosign 2.2.0 was accepted (version precheck missing)\n' >&2; exit 1; }
grep -Fq 'requires cosign >=3.1.5' "$TEST_DIR/cosign-old.log" || { printf 'old-cosign refusal does not name the >=3.1.5 requirement\n' >&2; cat "$TEST_DIR/cosign-old.log" >&2; exit 1; }

printf 'case: -WslDataDir rejects relative paths\n'
set +e
run_mock "$MANIFEST" "$SIGNATURE" "$TEST_DIR/wsldata-validation" -WslDataDir 'relative/path' \
  >"$TEST_DIR/wsldata-validation.log" 2>&1
wsldata_exit=$?
set -e
[[ "$wsldata_exit" == 2 ]] || { printf 'relative -WslDataDir accepted (exit=%s)\n' "$wsldata_exit" >&2; exit 1; }

printf 'case: upgrade/rollback/uninstall/purge dry-runs via install.ps1\n'
# Under the per-user Linux data root so install.sh's protected-path guard
# accepts it (bare /tmp paths are refused by design).
WSL_DATA="$HOME/.local/share/red2pr/ops-data"
mkdir -p -- "$WSL_DATA/secrets"
python3 - "$WSL_DATA" "$MANIFEST_010" <<'PY'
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
snapshot_wsl() { (cd "$1" && find . -type f | sort | xargs -r sha256sum | sha256sum); }
wsl_before="$(snapshot_wsl "$WSL_DATA")"
WIN_DATA="$TEST_DIR/win-data"
run_mock "$MANIFEST" "$SIGNATURE" "$WIN_DATA" -WslDataDir "$WSL_DATA" -ExtraArgs '-Upgrade -DryRun' \
  >"$TEST_DIR/ps-upgrade.log" 2>&1
grep -Fq 'upgrade 0.1.0 -> 1.0.0-rc.1' "$TEST_DIR/ps-upgrade.log" || { cat "$TEST_DIR/ps-upgrade.log" >&2; printf 'ps1 upgrade dry-run plan missing\n' >&2; exit 1; }
run_mock "$MANIFEST_010" "$SIGNATURE_010" "$WIN_DATA" -WslDataDir "$WSL_DATA" -ExtraArgs '-Rollback -DryRun' \
  >"$TEST_DIR/ps-rollback.log" 2>&1
grep -Fq 'rollback to 0.1.0' "$TEST_DIR/ps-rollback.log" || { cat "$TEST_DIR/ps-rollback.log" >&2; printf 'ps1 rollback dry-run plan missing\n' >&2; exit 1; }
run_mock "$MANIFEST" "$SIGNATURE" "$WIN_DATA" -WslDataDir "$WSL_DATA" -ExtraArgs '-Uninstall -DryRun' \
  >"$TEST_DIR/ps-uninstall.log" 2>&1
grep -Fq 'preserve data under' "$TEST_DIR/ps-uninstall.log" || { cat "$TEST_DIR/ps-uninstall.log" >&2; printf 'ps1 uninstall dry-run not data-preserving\n' >&2; exit 1; }
run_mock "$MANIFEST" "$SIGNATURE" "$WIN_DATA" -WslDataDir "$WSL_DATA" -ExtraArgs '-Uninstall -Purge -ConfirmPurge -DryRun' \
  >"$TEST_DIR/ps-purge.log" 2>&1
grep -Fq 'is confined and would be removed' "$TEST_DIR/ps-purge.log" || { cat "$TEST_DIR/ps-purge.log" >&2; printf 'ps1 purge dry-run did not confirm confinement\n' >&2; exit 1; }
[[ "$(snapshot_wsl "$WSL_DATA")" == "$wsl_before" ]] || { printf 'ps1 ops dry-runs mutated the WSL fixture\n' >&2; exit 1; }

checkpoint_dir=/var/lib/red2pr/windows-installer-checkpoint-test
set +e
env -u PATH PATH=/usr/local/bin:/usr/bin:/bin:/opt/microsoft/powershell/7-lts pwsh -NoProfile -File "$INSTALL_DIR/install.ps1" \
  -Mode local -DataDir "$checkpoint_dir" -Manifest "$MANIFEST" -Signature "$SIGNATURE"
first_exit=$?
env -u PATH PATH=/usr/local/bin:/usr/bin:/bin:/opt/microsoft/powershell/7-lts pwsh -NoProfile -File "$INSTALL_DIR/install.ps1" \
  -Mode local -DataDir "$checkpoint_dir" -Manifest "$MANIFEST" -Signature "$SIGNATURE" -Resume
resume_exit=$?
set -e
[[ "$first_exit" == 3 && "$resume_exit" == 3 && -f "$checkpoint_dir/install-state.json" ]] || {
  printf 'missing WSL2 checkpoint behavior failed (first=%s resume=%s)\n' "$first_exit" "$resume_exit" >&2
  exit 1
}
python3 - "$checkpoint_dir/install-state.json" "$MANIFEST" <<'PY'
import hashlib, json, sys
from pathlib import Path
checkpoint = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert checkpoint["phase"] == "needs_restart"
assert checkpoint["manifest_sha256"] == hashlib.sha256(Path(sys.argv[2]).read_bytes()).hexdigest()
PY
rm -rf -- "$checkpoint_dir"

printf 'case: checkpoint resumes under fake WSL and clears on success (ADR-058)\n'
RESUME_DATA="$TEST_DIR/resume-data"
set +e
env -u PATH PATH=/usr/local/bin:/usr/bin:/bin:/opt/microsoft/powershell/7-lts pwsh -NoProfile -File "$INSTALL_DIR/install.ps1" \
  -Mode local -DataDir "$RESUME_DATA" -Manifest "$MANIFEST" -Signature "$SIGNATURE" >/dev/null 2>&1
resume_first_exit=$?
set -e
[[ "$resume_first_exit" == 3 && -f "$RESUME_DATA/install-state.json" ]] || { printf 'resume fixture checkpoint missing\n' >&2; exit 1; }
run_mock "$MANIFEST" "$SIGNATURE" "$RESUME_DATA" -ExtraArgs '-Resume -DryRun' \
  >"$TEST_DIR/ps-resume.log" 2>&1
grep -Fq 'Dry run passed' "$TEST_DIR/ps-resume.log" || { cat "$TEST_DIR/ps-resume.log" >&2; printf 'resume dry-run did not pass\n' >&2; exit 1; }
[[ ! -e "$RESUME_DATA/install-state.json" ]] || { printf 'checkpoint not cleared after successful resume\n' >&2; exit 1; }

printf 'case: standalone flat GitHub Release layout (PAND-49)\n'
FLAT_DIR="$TEST_DIR/flat-release"
mkdir -p -- "$FLAT_DIR"
cp -- "$INSTALL_DIR/install.ps1" "$INSTALL_DIR/install.sh" "$INSTALL_DIR/trust-root.pub" "$INSTALL_DIR/trust-root.revoked" "$FLAT_DIR/"
cp -- "$TEST_DIR/deploy/security/sign_release.py" "$FLAT_DIR/"
cp -R -- "$TEST_DIR/deploy/compose" "$FLAT_DIR/compose"
chmod 700 "$FLAT_DIR/install.sh"
pwsh -NoProfile -File "$TEST_DIR/mock-windows.ps1" \
  "$FLAT_DIR/install.ps1" "$MANIFEST" "$SIGNATURE" "$TEST_DIR/flat-win-data" '-DryRun' \
  >"$TEST_DIR/flat-ps.log" 2>&1 || { printf 'flat-layout install.ps1 dry-run failed\n' >&2; cat "$TEST_DIR/flat-ps.log" >&2; exit 1; }
grep -Fq 'Dry run passed; no files, services, or host settings changed.' "$TEST_DIR/flat-ps.log" || {
  printf 'flat-layout PowerShell dry-run did not reach the POSIX compose preflight\n' >&2; exit 1
}

printf 'PowerShell Windows mock dry-run, VerifyOnly zero-mutation, cosign, ops dry-runs, and WSL2 checkpoint/resume tests passed\n'
