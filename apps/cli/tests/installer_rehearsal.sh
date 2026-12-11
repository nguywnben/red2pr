#!/usr/bin/env bash
# PAND-24 containerized installer rehearsal (real Docker, no mocks):
# fresh 0.1.0 install -> healthy + DB marker -> upgrade to 1.0.0
# (migration, preserved secrets/data) -> rollback to 0.1.0 (schema-compat
# check, marker intact) -> uninstall (data preserved) -> purge (clean).
#
# Both manifests point at the same locally built control/worker images:
# this rehearsal proves the installer operations, pointer snapshots,
# migration-before-start ordering, and volume lifecycle. It does not prove
# a binary diff between releases.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
WORK="$(mktemp -d /tmp/red2pr-rehearsal.XXXXXX)"
DATA_DIR="/var/lib/red2pr/rehearsal-$$"
HTTP_PORT="$(python3 - <<'PY'
import socket
probe = socket.socket()
probe.bind(("127.0.0.1", 0))
print(probe.getsockname()[1])
probe.close()
PY
)"
export RED2PR_HTTP_PORT="$HTTP_PORT"

cleanup() {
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
    docker compose -f "$compose_file" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  if [[ -e "$DATA_DIR" ]]; then
    rm -rf -- "$DATA_DIR" 2>/dev/null || sudo rm -rf -- "$DATA_DIR"
  fi
  case "$WORK" in
    /tmp/red2pr-rehearsal.*) rm -rf -- "$WORK" ;;
    *) printf 'refusing to remove unexpected work path: %s\n' "$WORK" >&2 ;;
  esac
}
trap cleanup EXIT

docker compose version >/dev/null || { printf 'Docker Compose v2 is required\n' >&2; exit 1; }
if [[ ! -w /var/lib/red2pr && ! -w /var/lib ]]; then
  sudo install -d -o "$(id -un)" /var/lib/red2pr
elif [[ ! -d /var/lib/red2pr ]]; then
  sudo install -d -o "$(id -un)" /var/lib/red2pr
fi
[[ ! -e "$DATA_DIR" ]] || { printf 'rehearsal data path already exists: %s\n' "$DATA_DIR" >&2; exit 1; }

printf 'Building control and worker images (this takes a few minutes)...\n'
docker build -f "$ROOT/deploy/docker/control-plane.Dockerfile" -t red2pr/control:rehearsal "$ROOT" >/dev/null
docker build -f "$ROOT/deploy/docker/worker-supervisor.Dockerfile" -t red2pr/worker:rehearsal "$ROOT" >/dev/null
docker pull -q postgres:16-bookworm >/dev/null
docker pull -q redis:7 >/dev/null
docker pull -q caddy:2 >/dev/null

image_ref() { # image_ref REPOSITORY TAG_OR_IMAGE_ID_REFERENCE -> REPO@sha256:HEX
  local repository="$1" image="$2" id_hex
  id_hex="$(docker image inspect --format '{{.Id}}' "$image")"
  printf '%s@sha256:%s\n' "$repository" "${id_hex#sha256:}"
}
CONTROL_REF="$(image_ref red2pr/control red2pr/control:rehearsal)"
WORKER_REF="$(image_ref red2pr/worker red2pr/worker:rehearsal)"
DATABASE_REF="$(image_ref docker.io/library/postgres postgres:16-bookworm)"
REDIS_REF="$(image_ref docker.io/library/redis redis:7)"
CADDY_REF="$(image_ref docker.io/library/caddy caddy:2)"

mkdir -p -- "$WORK/deploy"
cp -R -- "$ROOT/deploy/install" "$ROOT/deploy/security" "$ROOT/deploy/compose" "$WORK/deploy/"
printf 'rehearsal cli artifact\n' >"$WORK/red2pr-cli-rehearsal"
ARTIFACT_SHA="$(python3 -c 'import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$WORK/red2pr-cli-rehearsal")"
mkdir -p -- "$DATA_DIR/releases/0.1.0" "$DATA_DIR/releases/1.0.0"
cp -- "$WORK/red2pr-cli-rehearsal" "$DATA_DIR/releases/0.1.0/red2pr-cli-rehearsal"
cp -- "$WORK/red2pr-cli-rehearsal" "$DATA_DIR/releases/1.0.0/red2pr-cli-rehearsal"

python3 - "$WORK" "$CONTROL_REF" "$WORKER_REF" "$DATABASE_REF" "$REDIS_REF" "$CADDY_REF" "$ARTIFACT_SHA" <<'PY'
import json, sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

work = Path(sys.argv[1])
control, worker, database, redis, caddy, artifact_sha = sys.argv[2:8]
key = Ed25519PrivateKey.generate()
(work / "rehearsal-private.pem").write_bytes(key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
public_pem = key.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
install = work / "deploy" / "install"
(install / "trust-root.pub").write_bytes(public_pem)
(install / "trust-root.revoked").write_text("", encoding="ascii")
minimums = {
    "linux": {"architectures": ["x86_64", "arm64"], "cpus": 1, "ram_bytes": 536870912, "disk_bytes": 1073741824},
    "macos": {"architectures": ["arm64"], "major_version": 15, "cpus": 1, "ram_bytes": 536870912, "disk_bytes": 1073741824},
    "windows": {"architectures": ["x86_64"], "build": 22000, "cpus": 1, "ram_bytes": 536870912, "disk_bytes": 1073741824},
}
refs = {"control": control, "worker": worker, "database": database, "redis": redis, "caddy": caddy}
for version in ("0.1.0", "1.0.0"):
    draft = {
        "schema_version": 1,
        "version": version,
        "artifacts": [{"name": "red2pr-cli-rehearsal", "kind": "cli",
                       "url": "https://releases.example.invalid/red2pr-cli-rehearsal",
                       "sha256": artifact_sha}],
        "images": [{"name": name, "reference": ref} for name, ref in refs.items()],
        "minimums": minimums,
    }
    (work / f"draft-{version}.json").write_text(json.dumps(draft), encoding="utf-8")
PY

INSTALLER="$WORK/deploy/install/install.sh"
SIGNER="$WORK/deploy/security/sign_release.py"
chmod 700 "$INSTALLER"
for version in 0.1.0 1.0.0; do
  python3 "$SIGNER" sign --input "$WORK/draft-$version.json" --key "$WORK/rehearsal-private.pem" \
    --output "$WORK/release-manifest-$version.json" --signature "$WORK/release-manifest-$version.sig"
done
M010=("$INSTALLER" --mode local --data-dir "$DATA_DIR" --manifest "$WORK/release-manifest-0.1.0.json" --signature "$WORK/release-manifest-0.1.0.sig")
M100=("$INSTALLER" --mode local --data-dir "$DATA_DIR" --manifest "$WORK/release-manifest-1.0.0.json" --signature "$WORK/release-manifest-1.0.0.sig")

health() { curl --fail --silent "http://127.0.0.1:$HTTP_PORT/api/v1/system/health" >/dev/null; }
marker() {
  docker exec red2pr-database psql -U red2pr_admin -d red2pr -tAc "SELECT v FROM rehearsal_marker ORDER BY v LIMIT 1"
}

printf 'Step 1/5: fresh install 0.1.0\n'
"${M010[@]}"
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
docker exec red2pr-database psql -U red2pr_admin -d red2pr -c \
  "CREATE TABLE IF NOT EXISTS rehearsal_marker(v text); INSERT INTO rehearsal_marker VALUES ('v010');" >/dev/null
master_before="$(python3 -c 'import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$DATA_DIR/secrets/master.key")"

printf 'Step 2/5: upgrade to 1.0.0 (snapshot + migrate + preserved data)\n'
"${M100[@]}" --upgrade
health
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$DATA_DIR/previous-release.json")" == 0.1.0 ]]
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$DATA_DIR/current-release.json")" == 1.0.0 ]]
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["head_at_snapshot"])' "$DATA_DIR/previous-release.json")" == 0027_retention_legal_hold ]]
[[ "$(marker)" == v010 ]]
master_after="$(python3 -c 'import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$DATA_DIR/secrets/master.key")"
[[ "$master_before" == "$master_after" ]]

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
  "UPDATE alembic_version SET version_num='0027_retention_legal_hold';" >/dev/null
"${M010[@]}" --rollback
health
[[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$DATA_DIR/current-release.json")" == 0.1.0 ]]
[[ "$(marker)" == v010 ]]

printf 'Step 4/5: uninstall preserves data and volumes\n'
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

printf 'installer rehearsal passed: fresh 0.1.0 -> upgrade 1.0.0 -> rollback 0.1.0 -> uninstall (preserved) -> purge (clean)\n'
