#!/usr/bin/env bash
# PAND-24/S6B containerized installer rehearsal (real Docker, no mocks):
# real manifest generation (uv-built CLI wheel + installer payloads,
# dotfile trap, SHA256SUMS 1:1 cross-check, runner-image pins) -> fresh
# 0.1.0 install (healthy + DB marker + dual-role proof + live
# backup/restore dry-run + CLI venv) -> upgrade to 1.0.0 (artifact staging
# before stop/migrate, preserved secrets/data) -> rollback to 0.1.0
# (schema-compat check, marker intact) -> uninstall (data preserved) ->
# purge (clean). Server/worker dry-runs preflight the other topologies.
#
# Both manifests point at the same locally built control/worker images:
# this rehearsal proves the installer operations, pointer snapshots,
# migration-before-start ordering, secret preservation, and volume
# lifecycle. It does not prove a binary diff between releases.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
WORK="$(mktemp -d /tmp/red2pr-rehearsal.XXXXXX)"
DATA_DIR="/var/lib/red2pr/rehearsal-$$"
SERVER_DATA_DIR="/var/lib/red2pr/rehearsal-server-$$"
HTTP_PORT="$(python3 - <<'PY'
import socket
probe = socket.socket()
probe.bind(("127.0.0.1", 0))
print(probe.getsockname()[1])
probe.close()
PY
)"
# Free high ports for the server-mode dry-run (defaults 80/443 need root).
SERVER_PORTS="$(python3 - <<'PY'
import socket
ports = []
for _ in range(3):
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    ports.append(probe.getsockname()[1])
    probe.close()
print(" ".join(str(p) for p in ports))
PY
)"
read -r SERVER_HTTP_PORT SERVER_HTTPS_PORT SERVER_BOOTSTRAP_PORT <<<"$SERVER_PORTS"
export RED2PR_HTTP_PORT="$HTTP_PORT"
export RED2PR_CLI_BIN_DIR="$WORK/cli-bin"

cleanup() {
  docker rm -f red2pr-rehearsal-registry >/dev/null 2>&1 || true
  local compose_file="$WORK/deploy/compose/compose.local.yml"
  if [[ -f "$compose_file" ]]; then
    RED2PR_CONTROL_REPOSITORY=red2pr/control RED2PR_CONTROL_DIGEST=0000000000000000000000000000000000000000000000000000000000000000 \
    RED2PR_WORKER_REPOSITORY=red2pr/worker RED2PR_WORKER_DIGEST=0000000000000000000000000000000000000000000000000000000000000000 \
    RED2PR_DATABASE_REPOSITORY=docker.io/library/postgres RED2PR_DATABASE_DIGEST=0000000000000000000000000000000000000000000000000000000000000000 \
    RED2PR_REDIS_REPOSITORY=docker.io/library/redis RED2PR_REDIS_DIGEST=0000000000000000000000000000000000000000000000000000000000000000 \
    RED2PR_CADDY_REPOSITORY=docker.io/library/caddy RED2PR_CADDY_DIGEST=0000000000000000000000000000000000000000000000000000000000000000 \
    RED2PR_CONFIG_FILE="$WORK/dummy" RED2PR_DATABASE_URL_FILE="$WORK/dummy" RED2PR_ADMIN_DATABASE_URL_FILE="$WORK/dummy" \
    RED2PR_APP_PASSWORD_FILE="$WORK/dummy" RED2PR_POSTGRES_PASSWORD_FILE="$WORK/dummy" RED2PR_MASTER_KEY_FILE="$WORK/dummy" \
    RED2PR_REDIS_PASSWORD_FILE="$WORK/dummy" RED2PR_REDIS_URL_FILE="$WORK/dummy" \
    RED2PR_BACKUP_SIGNING_KEY_FILE="$WORK/dummy" RED2PR_BACKUP_TRUSTED_KEYS_FILE="$WORK/dummy" \
    RED2PR_BOOTSTRAP_ISSUER_SECRET=dummy RED2PR_CONFIG_DIGEST=0000000000000000000000000000000000000000000000000000000000000000 \
    RED2PR_RELEASE_MANIFEST_FILE="$WORK/dummy" \
    docker compose -f "$compose_file" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  if [[ -e "$DATA_DIR" ]]; then
    rm -rf -- "$DATA_DIR" 2>/dev/null || sudo rm -rf -- "$DATA_DIR"
  fi
  if [[ -e "$SERVER_DATA_DIR" ]]; then
    rm -rf -- "$SERVER_DATA_DIR" 2>/dev/null || sudo rm -rf -- "$SERVER_DATA_DIR"
  fi
  case "$WORK" in
    /tmp/red2pr-rehearsal.*) rm -rf -- "$WORK" ;;
    *) printf 'refusing to remove unexpected work path: %s\n' "$WORK" >&2 ;;
  esac
}
trap cleanup EXIT

docker compose version >/dev/null || { printf 'Docker Compose v2 is required\n' >&2; exit 1; }
command -v uv >/dev/null || { printf 'uv is required to build the real CLI wheel\n' >&2; exit 1; }
if [[ ! -w /var/lib/red2pr && ! -w /var/lib ]]; then
  sudo install -d -o "$(id -un)" /var/lib/red2pr
elif [[ ! -d /var/lib/red2pr ]]; then
  sudo install -d -o "$(id -un)" /var/lib/red2pr
fi
[[ ! -e "$DATA_DIR" ]] || { printf 'rehearsal data path already exists: %s\n' "$DATA_DIR" >&2; exit 1; }
[[ ! -e "$SERVER_DATA_DIR" ]] || { printf 'rehearsal server data path already exists: %s\n' "$SERVER_DATA_DIR" >&2; exit 1; }

printf 'Building control and worker images (this takes a few minutes)...\n'
docker build -f "$ROOT/deploy/docker/control-plane.Dockerfile" -t red2pr/control:rehearsal "$ROOT" >/dev/null
docker build -f "$ROOT/deploy/docker/worker-supervisor.Dockerfile" -t red2pr/worker:rehearsal "$ROOT" >/dev/null

# S7B: push the locally built images to an ephemeral loopback registry
# so the manifest digest references carry RepoDigests and resolve under
# both classic and containerd-backed Docker image stores. Locally built
# images have ID digests but no RepoDigest record, so compose would try
# to pull red2pr/control from Docker Hub on containerd-store hosts.
REGISTRY_NAME="red2pr-rehearsal-registry"
REGISTRY_PORT=5057
docker rm -f "$REGISTRY_NAME" >/dev/null 2>&1 || true
docker run -d --rm --name "$REGISTRY_NAME" -p "127.0.0.1:${REGISTRY_PORT}:5000" registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373 >/dev/null
for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${REGISTRY_PORT}/v2/" >/dev/null 2>&1; then break; fi
  sleep 1
done
curl -fsS "http://127.0.0.1:${REGISTRY_PORT}/v2/" >/dev/null
push_image_ref() { # push_image_ref LOCAL_TAG REPOSITORY -> REGISTRY_REPO@sha256:HEX
  local local_tag="$1" repository="$2"
  local remote_tag="127.0.0.1:${REGISTRY_PORT}/${repository}:rehearsal"
  docker tag "$local_tag" "$remote_tag"
  docker push "$remote_tag" >/dev/null
  local repo_digest
  repo_digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$remote_tag")"
  case "$repo_digest" in
    "127.0.0.1:${REGISTRY_PORT}/${repository}"@sha256:*) printf '%s\n' "$repo_digest" ;;
    *) printf 'push_image_ref: unexpected repo digest %s for %s\n' "$repo_digest" "$local_tag" >&2; return 1 ;;
  esac
}
CONTROL_REF="$(push_image_ref red2pr/control:rehearsal red2pr/control)"
WORKER_REF="$(push_image_ref red2pr/worker:rehearsal red2pr/worker)"
# S6B: pull the generator-pinned upstream digests (postgres:16-bookworm,
# redis:7-alpine, caddy:2-alpine — ADR-056/058), never floating tags.
mapfile -t PINNED_REFS < <(python3 - "$ROOT/deploy/security/generate_release_manifest.py" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("gen", sys.argv[1])
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)
for name in ("database", "redis", "caddy"):
    print(gen.PINNED_UPSTREAM_IMAGES[name])
PY
)
DATABASE_REF="${PINNED_REFS[0]}"
REDIS_REF="${PINNED_REFS[1]}"
CADDY_REF="${PINNED_REFS[2]}"
for pinned in "$DATABASE_REF" "$REDIS_REF" "$CADDY_REF"; do
  docker pull -q "$pinned" >/dev/null
done
case "$DATABASE_REF" in docker.io/library/postgres:16-bookworm@sha256:*) : ;; *) printf 'database pin is not postgres:16-bookworm: %s\n' "$DATABASE_REF" >&2; exit 1 ;; esac
case "$REDIS_REF" in docker.io/library/redis:7-alpine@sha256:*) : ;; *) printf 'redis pin is not redis:7-alpine: %s\n' "$REDIS_REF" >&2; exit 1 ;; esac
case "$CADDY_REF" in docker.io/library/caddy:2-alpine@sha256:*) : ;; *) printf 'caddy pin is not caddy:2-alpine: %s\n' "$CADDY_REF" >&2; exit 1 ;; esac

mkdir -p -- "$WORK/deploy"
cp -R -- "$ROOT/deploy/install" "$ROOT/deploy/security" "$ROOT/deploy/compose" "$WORK/deploy/"

printf 'Building the real CLI wheel and staging release artifacts...\n'
DIST_DIR="$WORK/dist"
mkdir -p -- "$DIST_DIR"
(cd "$ROOT" && uv build --package red2pr-cli --out-dir "$DIST_DIR" >/dev/null && uv build --package red2pr-worker --out-dir "$DIST_DIR" >/dev/null && uv build --package py-contracts --out-dir "$DIST_DIR" >/dev/null)
cp -- "$ROOT/deploy/install/install.sh" "$ROOT/deploy/install/install.ps1" "$DIST_DIR/"
cp -- "$ROOT/deploy/security/sign_release.py" "$ROOT/deploy/security/generate_release_manifest.py" "$DIST_DIR/"
# S7B hashed CLI wheelhouse (M-1 closure): same staging release.yml runs —
# hashed requirements (editable workspace lines stripped; the workspace
# wheels ship explicitly) plus per-platform wheels for Linux x86_64,
# Linux aarch64, and macOS arm64. The installer must consume this path
# (--no-index --require-hashes), proven by the live CLI venv below.
(cd "$ROOT" && uv export --frozen --package red2pr-cli --format requirements.txt --hashes --output-file "$DIST_DIR/red2pr-cli-requirements.full" >/dev/null)
grep -v '^-e ' "$DIST_DIR/red2pr-cli-requirements.full" > "$DIST_DIR/red2pr-cli-requirements.txt"
rm -f -- "$DIST_DIR/red2pr-cli-requirements.full"
for platform_group in "manylinux2014_x86_64 manylinux_2_28_x86_64 manylinux_2_17_x86_64" "manylinux2014_aarch64 manylinux_2_28_aarch64 manylinux_2_17_aarch64" "macosx_11_0_arm64 macosx_10_9_universal2"; do
  platform_args=()
  for platform in $platform_group; do platform_args+=(--platform "$platform"); done
  (cd "$ROOT" && uv run --no-project --with "pip==26.1.2" python -m pip download --quiet --require-hashes --only-binary=:all: --python-version 3.12 --implementation cp --abi cp312 "${platform_args[@]}" -r "$DIST_DIR/red2pr-cli-requirements.txt" -d "$DIST_DIR")
done
# PAND-49 hashed worker wheelhouse: same staging release.yml runs for
# the ADR-057 host worker venv (install_worker_venv consumes it
# --no-index --require-hashes), proven by the live worker venv below.
(cd "$ROOT" && uv export --frozen --package red2pr-worker --format requirements.txt --hashes --output-file "$DIST_DIR/red2pr-worker-requirements.full" >/dev/null)
grep -v '^-e ' "$DIST_DIR/red2pr-worker-requirements.full" > "$DIST_DIR/red2pr-worker-requirements.txt"
rm -f -- "$DIST_DIR/red2pr-worker-requirements.full"
for platform_group in "manylinux2014_x86_64 manylinux_2_28_x86_64 manylinux_2_17_x86_64" "manylinux2014_aarch64 manylinux_2_28_aarch64 manylinux_2_17_aarch64" "macosx_11_0_arm64 macosx_10_9_universal2"; do
  platform_args=()
  for platform in $platform_group; do platform_args+=(--platform "$platform"); done
  (cd "$ROOT" && uv run --no-project --with "pip==26.1.2" python -m pip download --quiet --require-hashes --only-binary=:all: --python-version 3.12 --implementation cp --abi cp312 "${platform_args[@]}" -r "$DIST_DIR/red2pr-worker-requirements.txt" -d "$DIST_DIR")
done
# Dotfile trap (ADR-058): staging furniture that must never become a
# manifest artifact (the v1.0.0 .gitignore 404 aborted every real install).
printf '*.pyc\n' >"$DIST_DIR/.gitignore"
printf 'hidden\n' >"$DIST_DIR/.hidden-artifact"
printf '%s\n' "red2pr/control:rehearsal@${CONTROL_REF#*@}" "red2pr/worker:rehearsal@${WORKER_REF#*@}" >"$DIST_DIR/container-images.txt"
(cd "$DIST_DIR" && sha256sum * | sort -k2 >SHA256SUMS.txt)

GENERATOR="$WORK/deploy/security/generate_release_manifest.py"
SIGNER="$WORK/deploy/security/sign_release.py"
INSTALLER="$WORK/deploy/install/install.sh"
chmod 700 "$INSTALLER"

# Negative probe: a SHA256SUMS.txt that drifts from the staging dir must
# fail generation closed (missing entry).
BAD_DIST="$WORK/dist-bad"
cp -R -- "$DIST_DIR" "$BAD_DIST"
python3 - "$BAD_DIST/SHA256SUMS.txt" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
lines = path.read_text(encoding="utf-8").splitlines()
path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
PY
if python3 "$GENERATOR" --version 1.0.0 --tag v1.0.0 --repo nguywnben/red2pr \
    --dist-dir "$BAD_DIST" --output "$WORK/should-not-exist.json" \
    --control-image "$CONTROL_REF" --worker-image "$WORKER_REF" 2>/dev/null; then
  printf 'manifest generator accepted a drifted SHA256SUMS.txt\n' >&2
  exit 1
fi
[[ ! -e "$WORK/should-not-exist.json" ]]

# Real generation for both rehearsal versions (same artifacts/images; the
# version/tag differ so upgrade/rollback pointer checks are exercised).
# Runner pins reuse the locally built image digests as stand-ins for the
# S7B-published runner builds — the manifest shape is what is proven here.
for version in 0.1.0 1.0.0; do
  python3 "$GENERATOR" --version "$version" --tag "v$version" --repo nguywnben/red2pr \
    --dist-dir "$DIST_DIR" --output "$WORK/release-manifest-draft-$version.json" \
    --control-image "$CONTROL_REF" --worker-image "$WORKER_REF" \
    --runner-image "python-pytest-linux=$WORKER_REF" \
    --runner-image "node-jest-linux=$WORKER_REF" \
    --runner-image "node-vitest-linux=$WORKER_REF" \
    --runner-image "custom-linux-declared=$WORKER_REF"
done
python3 - "$WORK/release-manifest-draft-1.0.0.json" <<'PY'
import json, pathlib, sys
manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
names = {a["name"]: a["kind"] for a in manifest["artifacts"]}
assert ".gitignore" not in names and ".hidden-artifact" not in names, names
assert "container-images.txt" not in names and "SHA256SUMS.txt" not in names, names
assert names["install.sh"] == "installer" and names["install.ps1"] == "installer", names
assert names["sign_release.py"] == "installer", names
assert names["red2pr-cli-requirements.txt"] == "installer", names
assert any(name.endswith(".whl") and "manylinux" in name for name in names), names
assert any(kind == "cli" and name.endswith(".whl") for name, kind in names.items()), names
assert "red2pr-worker-requirements.txt" in names, names
assert any(name.startswith("red2pr_worker") and name.endswith(".whl") for name in names), names
runner = manifest["runner_images"]
assert set(runner) == {"python-pytest-linux", "node-jest-linux", "node-vitest-linux", "custom-linux-declared"}, runner
assert all(v.startswith("sha256:") and len(v) == 71 for v in runner.values()), runner
print("manifest shape ok:", sorted(names.items()))
PY

# Ed25519-sign the generated drafts with a rehearsal trust root (the
# generator emits keyless key_ids; the signer rebinds key_id canonically).
python3 - "$WORK" <<'PY'
import sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

work = Path(sys.argv[1])
key = Ed25519PrivateKey.generate()
(work / "rehearsal-private.pem").write_bytes(key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
public_pem = key.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
install = work / "deploy" / "install"
(install / "trust-root.pub").write_bytes(public_pem)
(install / "trust-root.revoked").write_text("", encoding="ascii")
PY
for version in 0.1.0 1.0.0; do
  python3 "$SIGNER" sign --input "$WORK/release-manifest-draft-$version.json" --key "$WORK/rehearsal-private.pem" \
    --output "$WORK/release-manifest-$version.json" --signature "$WORK/release-manifest-$version.sig"
done

# Pre-stage both release dirs from the real dist artifacts (installer
# digest-verifies the already-staged path on every run).
python3 - "$WORK/release-manifest-1.0.0.json" "$DIST_DIR" "$DATA_DIR" <<'PY'
import json, pathlib, shutil, sys
manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
dist = pathlib.Path(sys.argv[2])
data = pathlib.Path(sys.argv[3])
for version in ("0.1.0", "1.0.0"):
    release_dir = data / "releases" / version
    release_dir.mkdir(parents=True, exist_ok=True)
    for artifact in manifest["artifacts"]:
        shutil.copyfile(dist / artifact["name"], release_dir / artifact["name"])
PY

M010=("$INSTALLER" --mode local --data-dir "$DATA_DIR" --manifest "$WORK/release-manifest-0.1.0.json" --signature "$WORK/release-manifest-0.1.0.sig")
M100=("$INSTALLER" --mode local --data-dir "$DATA_DIR" --manifest "$WORK/release-manifest-1.0.0.json" --signature "$WORK/release-manifest-1.0.0.sig")

health() { curl --fail --silent "http://127.0.0.1:$HTTP_PORT/api/v1/system/health" >/dev/null; }
marker() {
  docker exec red2pr-database psql -U red2pr_admin -d red2pr -tAc "SELECT v FROM rehearsal_marker ORDER BY v LIMIT 1"
}
sha256_of() { python3 -c 'import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$1"; }
assert_no_dry_run_secrets() {
  if docker inspect red2pr-control red2pr-redis --format '{{json .Config.Env}}' 2>/dev/null | grep -q 'dry-run-only'; then
    printf 'placeholder dry-run-only secret reached a running container\n' >&2
    exit 1
  fi
}

printf 'Step 0/5: server + worker topology dry-runs\n'
RED2PR_FQDN=rehearsal.invalid RED2PR_HTTP_PORT="$SERVER_HTTP_PORT" \
RED2PR_HTTPS_PORT="$SERVER_HTTPS_PORT" RED2PR_BOOTSTRAP_PORT="$SERVER_BOOTSTRAP_PORT" \
  "$INSTALLER" --mode server --data-dir "$SERVER_DATA_DIR" \
  --manifest "$WORK/release-manifest-1.0.0.json" --signature "$WORK/release-manifest-1.0.0.sig" --dry-run >/dev/null
[[ ! -e "$SERVER_DATA_DIR" ]]
"$INSTALLER" --mode worker --data-dir "$SERVER_DATA_DIR" \
  --manifest "$WORK/release-manifest-1.0.0.json" --signature "$WORK/release-manifest-1.0.0.sig" --dry-run >/dev/null
[[ ! -e "$SERVER_DATA_DIR" ]]

printf 'Step 1/5: fresh install 0.1.0\n'
# Review regression (Required): a CLI bin dir that cannot be created
# (parent is a regular file) must warn and continue — never fail a
# healthy install after the pointer is written.
printf 'blocked\n' >"$WORK/cli-bin-blocker"
RED2PR_CLI_BIN_DIR="$WORK/cli-bin-blocker/bin" "${M010[@]}" 2>&1 | tee "$WORK/install-0.1.0.log"
health
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$DATA_DIR/current-release.json")" == 0.1.0 ]]
[[ -f "$DATA_DIR/worker-certs/ca.crt" ]]
# ADR-057: no worker container in local mode — the CA is consumed by the
# host-process red2pr-worker. The file is 0600 owned by container uid
# 10001, so read it back through a one-off control container as that uid.
docker run --rm --user 10001:10001 -v "$DATA_DIR/worker-certs:/w:ro" \
  --entrypoint head red2pr/control:rehearsal -n 1 /w/ca.crt \
  | grep -q '^-----BEGIN CERTIFICATE-----'
# Auditor Medium: transient 1777 around export must end tightened to 0755.
[[ "$(stat -c %a "$DATA_DIR/worker-certs")" == 755 ]]
# ADR-056 dual roles: runtime role must be non-superuser + non-BYPASSRLS.
[[ "$(docker exec red2pr-database psql -U red2pr_admin -d red2pr -tAc "SELECT rolsuper::text || '/' || rolbypassrls::text FROM pg_roles WHERE rolname = 'red2pr_app'")" == "false/false" ]]
# ADR-058: CLI venv installed from the staged wheels even though the
# PATH symlink was blocked above (warning logged, install still healthy).
[[ -x "$DATA_DIR/cli-venv/bin/red2pr" ]]
grep -Fq 'WARNING: could not create CLI bin dir' "$WORK/install-0.1.0.log"
# PAND-49: host worker venv provisioned, both venvs version-tracked, and
# the verified manifest persisted per release + activated via symlink.
[[ -x "$DATA_DIR/worker-venv/bin/red2pr-worker" ]]
[[ "$(cat "$DATA_DIR/cli-venv/.red2pr-version")" == 0.1.0 ]]
[[ "$(cat "$DATA_DIR/worker-venv/.red2pr-version")" == 0.1.0 ]]
cmp -s "$DATA_DIR/releases/0.1.0/release-manifest.json" "$WORK/release-manifest-0.1.0.json"
cmp -s "$DATA_DIR/releases/current-release-manifest.json" "$WORK/release-manifest-0.1.0.json"
[[ ! -e "$WORK/cli-bin/red2pr" ]]
docker exec red2pr-database psql -U red2pr_admin -d red2pr -c \
  "CREATE TABLE IF NOT EXISTS rehearsal_marker(v text); INSERT INTO rehearsal_marker VALUES ('v010');" >/dev/null
master_before="$(sha256_of "$DATA_DIR/secrets/master.key")"
redis_pw_before="$(sha256_of "$DATA_DIR/secrets/redis_password")"
assert_no_dry_run_secrets

printf 'Step 1b/5: live backup + restore dry-run (claimed owner session)\n'
# The bootstrap claim is loopback-only over plain HTTP, and Docker port
# publishing NATs the host client to the bridge gateway — so the claim,
# workspace, step-up, and CLI backup/restore all run INSIDE the control
# container against its loopback listener (S6A precedent).
BOOT_TOKEN="$(python3 - "$WORK/install-0.1.0.log" <<'PY'
import re, sys, urllib.parse
from pathlib import Path
match = re.search(r"#bootstrap_token=([^\s]+)", Path(sys.argv[1]).read_text(encoding="utf-8"))
if not match:
    raise SystemExit("bootstrap setup link missing from fresh-install output")
print(urllib.parse.unquote(match.group(1)))
PY
)"
docker exec -i red2pr-control python3 - "$BOOT_TOKEN" >"$WORK/backup-session.json" <<'PY'
import http.cookiejar, json, sys, urllib.request

token = sys.argv[1]
base = "http://127.0.0.1:8080"
cookies = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookies))

def call(method, path, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(base + path, data=data, method=method, headers=headers or {})
    try:
        with opener.open(request, timeout=30) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", "replace")
        raise SystemExit(f"{method} {path} failed HTTP {error.code}: {detail}")

csrf = call("GET", "/api/v1/auth/csrf")["csrf_token"]
claim_headers = {"Content-Type": "application/json", "Origin": base, "X-CSRF-Token": csrf, "Cookie": f"red2pr_csrf={csrf}"}
claim = call("POST", "/api/v1/setup/claim", {
    "bootstrap_token": token,
    "display_name": "Rehearsal Owner",
    "email": "owner@rehearsal.local",
    "password": "Rehearsal-Password-40!",
}, claim_headers)
csrf = claim["csrf_token"]
workspace = call("POST", "/api/v1/workspaces", {"name": "Rehearsal", "slug": "rehearsal"},
                 {"Content-Type": "application/json", "Origin": base, "X-CSRF-Token": csrf})
stepped = call("POST", "/api/v1/auth/step-up", {"password": "Rehearsal-Password-40!"},
               {"Content-Type": "application/json", "Origin": base, "X-CSRF-Token": csrf})
csrf = stepped.get("csrf_token") or csrf
cookie = "; ".join(f"{c.name}={c.value}" for c in cookies)
print(json.dumps({"cookie": cookie, "csrf": csrf, "workspace_id": workspace["id"]}))
PY
SESSION_JSON="$WORK/backup-session.json"
docker exec \
  -e RED2PR_API_URL="http://127.0.0.1:8080" \
  -e RED2PR_SESSION_COOKIE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["cookie"])' "$SESSION_JSON")" \
  -e RED2PR_CSRF_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["csrf"])' "$SESSION_JSON")" \
  -e RED2PR_WORKSPACE_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["workspace_id"])' "$SESSION_JSON")" \
  red2pr-control red2pr backup >"$WORK/backup-receipt.json"
BACKUP_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$WORK/backup-receipt.json")"
[[ -n "$BACKUP_ID" ]]
docker exec \
  -e RED2PR_API_URL="http://127.0.0.1:8080" \
  -e RED2PR_SESSION_COOKIE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["cookie"])' "$SESSION_JSON")" \
  -e RED2PR_CSRF_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["csrf"])' "$SESSION_JSON")" \
  -e RED2PR_WORKSPACE_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["workspace_id"])' "$SESSION_JSON")" \
  red2pr-control red2pr restore --backup-id "$BACKUP_ID" --dry-run >"$WORK/restore-plan.json"
grep -q 'compatible' "$WORK/restore-plan.json"

printf 'Step 1c/5: unfetchable artifacts leave the running release untouched\n'
python3 - "$WORK/release-manifest-draft-1.0.0.json" "$WORK/bad-url-draft.json" <<'PY'
import json, pathlib, sys
doc = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
doc["version"] = "1.0.1"
doc.pop("key_id", None)
for artifact in doc["artifacts"]:
    artifact["url"] = f"https://releases.example.invalid/{artifact['name']}"
pathlib.Path(sys.argv[2]).write_text(json.dumps(doc), encoding="utf-8")
PY
python3 "$SIGNER" sign --input "$WORK/bad-url-draft.json" --key "$WORK/rehearsal-private.pem" \
  --output "$WORK/bad-url-manifest.json" --signature "$WORK/bad-url-manifest.sig"
if "$INSTALLER" --mode local --data-dir "$DATA_DIR" --manifest "$WORK/bad-url-manifest.json" --signature "$WORK/bad-url-manifest.sig" --upgrade >"$WORK/step1c-upgrade.log" 2>&1; then
  printf 'upgrade with unfetchable artifacts was accepted\n' >&2
  exit 1
fi
# PA C-1 proof: the un-pre-staged 1.0.1 release entered the DOWNLOAD
# branch (curl attempted and failed) — it must not fail as an
# already-staged incomplete dir, and must leave no release dir behind.
grep -Fq 'curl:' "$WORK/step1c-upgrade.log" || { printf 'step1c did not attempt artifact download\n' >&2; cat "$WORK/step1c-upgrade.log" >&2; exit 1; }
if grep -Fq 'staged release is incomplete' "$WORK/step1c-upgrade.log"; then
  printf 'step1c failed for the wrong reason (incomplete staged dir)\n' >&2
  exit 1
fi
health
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$DATA_DIR/current-release.json")" == 0.1.0 ]]
[[ ! -e "$DATA_DIR/previous-release.json" ]]
[[ ! -e "$DATA_DIR/releases/1.0.1" ]]
cmp -s "$DATA_DIR/releases/current-release-manifest.json" "$WORK/release-manifest-0.1.0.json"
[[ "$(marker)" == v010 ]]

printf 'Step 2/5: upgrade to 1.0.0 (snapshot + migrate + preserved data)\n'
"${M100[@]}" --upgrade
health
# The blocked Step-1 symlink lands now that the bin dir is writable.
[[ "$(readlink "$WORK/cli-bin/red2pr")" == "$DATA_DIR/cli-venv/bin/red2pr" ]]
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$DATA_DIR/previous-release.json")" == 0.1.0 ]]
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$DATA_DIR/current-release.json")" == 1.0.0 ]]
# PAND-49: upgrade refreshed both host venvs + persisted-manifest pointer.
[[ "$(cat "$DATA_DIR/cli-venv/.red2pr-version")" == 1.0.0 ]]
[[ "$(cat "$DATA_DIR/worker-venv/.red2pr-version")" == 1.0.0 ]]
cmp -s "$DATA_DIR/releases/1.0.0/release-manifest.json" "$WORK/release-manifest-1.0.0.json"
cmp -s "$DATA_DIR/releases/current-release-manifest.json" "$WORK/release-manifest-1.0.0.json"
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["head_at_snapshot"])' "$DATA_DIR/previous-release.json")" == 0030_record_run_trigger_function ]]
[[ "$(marker)" == v010 ]]
# ADR-058: zero dry-run-only container recreation — persisted secrets are
# byte-identical across upgrade and the running Redis still authenticates
# with the persisted password file.
[[ "$(sha256_of "$DATA_DIR/secrets/master.key")" == "$master_before" ]]
[[ "$(sha256_of "$DATA_DIR/secrets/redis_password")" == "$redis_pw_before" ]]
assert_no_dry_run_secrets
docker exec red2pr-redis sh -c 'export REDISCLI_AUTH="$(tr -d "\r\n" < /run/secrets/redis_password)"; redis-cli ping' | grep -q PONG

printf 'Step 3/5: rollback to 0.1.0 (schema-compat checked)\n'
# NFR-10 negative (Code Reviewer Required): an incompatible live schema
# head must fail the rollback closed and leave the pointer unchanged.
docker exec red2pr-database psql -U red2pr_admin -d red2pr -c \
  "UPDATE alembic_version SET version_num='0099_future_head';" >/dev/null
if "${M010[@]}" --rollback; then
  printf 'rollback accepted an incompatible live schema head\n' >&2
  exit 1
fi
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$DATA_DIR/current-release.json")" == 1.0.0 ]]
docker exec red2pr-database psql -U red2pr_admin -d red2pr -c \
  "UPDATE alembic_version SET version_num='0030_record_run_trigger_function';" >/dev/null
"${M010[@]}" --rollback
health
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$DATA_DIR/current-release.json")" == 0.1.0 ]]
# PAND-49: rollback refreshed both host venvs + persisted-manifest pointer.
[[ "$(cat "$DATA_DIR/cli-venv/.red2pr-version")" == 0.1.0 ]]
[[ "$(cat "$DATA_DIR/worker-venv/.red2pr-version")" == 0.1.0 ]]
cmp -s "$DATA_DIR/releases/current-release-manifest.json" "$WORK/release-manifest-0.1.0.json"
[[ "$(marker)" == v010 ]]
[[ "$(sha256_of "$DATA_DIR/secrets/redis_password")" == "$redis_pw_before" ]]
assert_no_dry_run_secrets

printf 'Step 4/5: uninstall preserves data and volumes\n'
# No further image pulls happen after rollback, so the loopback registry
# can go before the uninstall assertion below (its red2pr-* name would
# otherwise trip the product-containers check).
docker rm -f "$REGISTRY_NAME" >/dev/null 2>&1 || true
"${M010[@]}" --uninstall
if docker ps --format '{{.Names}}' | grep -q '^red2pr-'; then
  printf 'containers still running after uninstall\n' >&2
  exit 1
fi
[[ -f "$DATA_DIR/current-release.json" ]]
docker volume inspect red2pr-local_database_data >/dev/null

printf 'Step 5/5: purge --confirm-purge removes data dir and volumes\n'
"${M010[@]}" --uninstall --purge --confirm-purge
[[ ! -e "$DATA_DIR" ]]
if docker volume inspect red2pr-local_database_data >/dev/null 2>&1; then
  printf 'database volume still exists after purge\n' >&2
  exit 1
fi

printf 'installer rehearsal passed: manifest gen (dotfiles, installer kind, runner pins, SHA256SUMS 1:1) + fresh 0.1.0 (backup/restore, CLI venv) -> upgrade 1.0.0 -> rollback 0.1.0 -> uninstall (preserved) -> purge (clean)\n'
