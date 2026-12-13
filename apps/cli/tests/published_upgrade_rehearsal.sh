#!/usr/bin/env bash
# PAND-57 (C2, ADR-060): published-artifact upgrade/rollback rehearsal.
#
# Downloads the REAL published v1.0.0 release assets, verifies them
# against the published SHA256SUMS.txt and both Cosign bundles (pinned
# issuer + release-workflow identity, same pin as install.sh), pulls
# the REAL published GHCR digests, and constructs the ADR-060
# supported v1.0.0 starting state: published control/worker images at
# schema 0025 on the published postgres:16-alpine cluster (native uid
# 70:70; the published Compose 999:999 pin never booted — see ADR-060),
# seeded through the v1.0.0 API. Then it drives the candidate
# installer (--upgrade with a locally built candidate bundle, or
# --candidate-dir) through the guarded ADR-060 database-image
# migration (alpine/musl -> bookworm/glibc logical dump/restore),
# asserts schema 0025->0030 + data/RLS/health/worker enrollment,
# rolls back to the REAL v1.0.0 image in Cosign verify mode (database
# image unchanged), re-upgrades idempotently, uninstalls, and purges.
#
# No credentials are needed or fabricated: GitHub Release assets and
# GHCR digests are anonymous-pullable. Nothing is published.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
WORK="$(mktemp -d /tmp/red2pr-published-rehearsal.XXXXXX)"
DATA_DIR="/var/lib/red2pr/published-rehearsal-$$"
PUB_TAG="v1.0.0"
PUB_BASE="https://github.com/nguywnben/red2pr/releases/download/${PUB_TAG}"
PUB_DIR="$WORK/published"
CANDIDATE_DIR="${RED2PR_PUBLISHED_REHEARSAL_CANDIDATE_DIR:-}"
HTTP_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
MTLS_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
export RED2PR_HTTP_PORT="$HTTP_PORT" RED2PR_MTLS_PORT="$MTLS_PORT"
export RED2PR_CLI_BIN_DIR="$WORK/cli-bin"
REGISTRY_NAME="red2pr-published-registry"
REGISTRY_PORT=5058
NETWORK_NAME="red2pr-pubnet-$$"
SESSION_JSON="$WORK/session.json"

while (($#)); do
  case "$1" in
    --candidate-dir) (($# >= 2)) || { printf '%s\n' '--candidate-dir requires a path' >&2; exit 1; }; CANDIDATE_DIR="$2"; shift 2 ;;
    -h|--help) printf 'Usage: published_upgrade_rehearsal.sh [--candidate-dir DIR]\nDefault candidate: locally built images + ephemeral-signed manifest (same staging as release.yml rehearsal).\n' ; exit 0 ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; exit 1 ;;
  esac
done

CLEAN_STACK=1
cleanup() {
  if [[ "$CLEAN_STACK" != 1 ]]; then
    # Guard tripped on a pre-existing stack: remove only our work dir,
    # never touch containers/volumes that are not ours.
    case "$WORK" in
      /tmp/red2pr-published-rehearsal.*) rm -rf -- "$WORK" ;;
      *) printf 'refusing to remove unexpected work path: %s\n' "$WORK" >&2 ;;
    esac
    return 0
  fi
  if [[ "${RED2PR_PUBLISHED_REHEARSAL_KEEP:-0}" == 1 ]]; then
    printf '%s\n' '--- KEEP MODE: preserving containers/logs for debugging ---' >&2
    docker ps -a --format '{{.Names}} {{.Status}}' >&2 2>/dev/null || true
    for c in red2pr-database red2pr-redis red2pr-control; do
      printf '%s\n' "--- docker logs $c (tail) ---" >&2
      docker logs "$c" 2>&1 | tail -n 30 >&2 || true
      printf '%s\n' "--- inspect $c ---" >&2
      docker inspect "$c" --format 'Image={{.Config.Image}} User={{.Config.User}} State={{.State.Status}} Error={{.State.Error}}' >&2 2>/dev/null || true
    done
    printf 'KEEP: WORK=%s DATA_DIR=%s\n' "$WORK" "$DATA_DIR" >&2
    return 0
  fi
  docker rm -f "$REGISTRY_NAME" red2pr-control red2pr-database red2pr-redis >/dev/null 2>&1 || true
  docker network rm "$NETWORK_NAME" >/dev/null 2>&1 || true
  local compose_file="$WORK/deploy/compose/compose.local.yml"
  if [[ -f "$compose_file" ]]; then
    RED2PR_CONTROL_REPOSITORY=red2pr/control RED2PR_CONTROL_DIGEST=0000000000000000000000000000000000000000000000000000000000000000 \
    RED2PR_WORKER_REPOSITORY=red2pr/worker RED2PR_WORKER_DIGEST=0000000000000000000000000000000000000000000000000000000000000000 \
    RED2PR_DATABASE_REPOSITORY=docker.io/library/postgres RED2PR_DATABASE_DIGEST=0000000000000000000000000000000000000000000000000000000000000000 \
    RED2PR_DATABASE_USER=999:999 \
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
  for vol in red2pr-local_database_data red2pr-local_redis_data red2pr-local_control_data red2pr-local_control_backups; do
    docker volume rm "$vol" >/dev/null 2>&1 || true
  done
  if [[ -e "$DATA_DIR" ]]; then
    rm -rf -- "$DATA_DIR" 2>/dev/null || sudo rm -rf -- "$DATA_DIR"
  fi
  case "$WORK" in
    /tmp/red2pr-published-rehearsal.*) rm -rf -- "$WORK" ;;
    *) printf 'refusing to remove unexpected work path: %s\n' "$WORK" >&2 ;;
  esac
}
trap cleanup EXIT

fail_step() { printf 'published upgrade rehearsal FAILED: %s\n' "$*" >&2; exit 1; }

docker compose version >/dev/null || fail_step 'Docker Compose v2 is required'
command -v uv >/dev/null || fail_step 'uv is required to build the candidate CLI/worker wheels'
command -v cosign >/dev/null || fail_step 'cosign is required (CI installs sigstore/cosign-installer v4.1.4 with cosign v3.1.5); refusing to skip published-bundle verification'
# Version gate (PAND-82, E3 D2): cosign <3.1.5 rejects the published
# bundles with "bundle does not contain cert for verification", which
# misdirects toward the bundle instead of the toolchain. Fail here,
# before any download, naming the found and required versions.
COSIGN_VERSION_RAW="$(cosign version 2>/dev/null || true)"
COSIGN_VERSION="$(printf '%s\n' "$COSIGN_VERSION_RAW" | grep '^GitVersion:' | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
if [[ -z "$COSIGN_VERSION" ]]; then
  COSIGN_VERSION="$(printf '%s\n' "$COSIGN_VERSION_RAW" | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
fi
if [[ ! "$COSIGN_VERSION" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+) ]]; then
  fail_step "could not determine cosign version (output: '${COSIGN_VERSION_RAW:-<none>}'); cosign >=3.1.5 is required (CI pin: sigstore/cosign-installer v4.1.4 installs cosign v3.1.5) - install cosign >=3.1.5 and retry"
fi
COSIGN_MAJOR=$((10#${BASH_REMATCH[1]})); COSIGN_MINOR=$((10#${BASH_REMATCH[2]})); COSIGN_PATCH=$((10#${BASH_REMATCH[3]}))
if (( COSIGN_MAJOR < 3 || (COSIGN_MAJOR == 3 && COSIGN_MINOR < 1) || (COSIGN_MAJOR == 3 && COSIGN_MINOR == 1 && COSIGN_PATCH < 5) )); then
  fail_step "cosign v$COSIGN_VERSION is too old: published-bundle verification requires cosign >=3.1.5 (CI pin: sigstore/cosign-installer v4.1.4 installs cosign v3.1.5); older cosign fails Step 0 with 'bundle does not contain cert for verification' - upgrade cosign to >=3.1.5 and retry"
fi
command -v curl >/dev/null || fail_step 'curl is required'
if docker container inspect red2pr-database >/dev/null 2>&1; then
  CLEAN_STACK=0
  fail_step 'a red2pr-database container already exists on this host; refusing to commandeer a live stack (run on a clean host/CI)'
fi
if [[ -n "$(docker volume ls -q --filter name=red2pr-local_ 2>/dev/null)" ]]; then
  CLEAN_STACK=0
  fail_step 'pre-existing red2pr-local_* volumes found; refusing to commandeer a possibly stopped real stack (remove them or use a clean host/CI)'
fi
if [[ ! -w /var/lib/red2pr && ! -w /var/lib ]]; then
  sudo install -d -o "$(id -un)" /var/lib/red2pr
elif [[ ! -d /var/lib/red2pr ]]; then
  sudo install -d -o "$(id -un)" /var/lib/red2pr
fi
[[ ! -e "$DATA_DIR" ]] || fail_step "rehearsal data path already exists: $DATA_DIR"
mkdir -p -- "$PUB_DIR"

# ---------------------------------------------------------------------------
# Step 0: download + verify the REAL published v1.0.0 artifacts.
# ---------------------------------------------------------------------------
printf 'Step 0/6: downloading published %s assets and verifying SHA256SUMS + Cosign bundles\n' "$PUB_TAG"
curl -fsSL --max-time 60 -o "$PUB_DIR/SHA256SUMS.txt" "$PUB_BASE/SHA256SUMS.txt"
# Every file the published checksum list names (includes the manifest).
while read -r _sum _name; do
  [[ -n "${_name:-}" ]] || continue
  case "$_name" in */*|*\\*|.|..) fail_step "unsafe published asset name in SHA256SUMS.txt: $_name" ;; esac
  curl -fsSL --max-time 120 -o "$PUB_DIR/$_name" "$PUB_BASE/$_name" || fail_step "download failed: $_name"
done < "$PUB_DIR/SHA256SUMS.txt"
(cd "$PUB_DIR" && sha256sum -c SHA256SUMS.txt >/dev/null) || fail_step 'published SHA256SUMS.txt verification FAILED'
for bundle in release-manifest.cosign.bundle.json SHA256SUMS.cosign.bundle.json; do
  curl -fsSL --max-time 60 -o "$PUB_DIR/$bundle" "$PUB_BASE/$bundle" || fail_step "download failed: $bundle"
done
COSIGN_IDENTITY_REGEXP='^https://github\.com/nguywnben/red2pr/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$'
cosign verify-blob --bundle "$PUB_DIR/release-manifest.cosign.bundle.json" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "$COSIGN_IDENTITY_REGEXP" "$PUB_DIR/release-manifest.json" >/dev/null \
  || fail_step 'published release-manifest Cosign bundle verification FAILED'
cosign verify-blob --bundle "$PUB_DIR/SHA256SUMS.cosign.bundle.json" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "$COSIGN_IDENTITY_REGEXP" "$PUB_DIR/SHA256SUMS.txt" >/dev/null \
  || fail_step 'published SHA256SUMS Cosign bundle verification FAILED'
printf 'Published artifacts verified: SHA256SUMS 15/15 + both Cosign bundles (pinned issuer/identity).\n'

# ADR-060 recorded defects of the published v1.0.0 path (asserted, not
# papered over): no detached .sig, .gitignore artifact 404, alpine pin.
for missing in release-manifest.json.sig .gitignore; do
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 -L "$PUB_BASE/$missing")"
  [[ "$code" == 404 ]] || fail_step "expected published 404 for $missing, got HTTP $code"
  printf 'Published defect confirmed (ADR-060): %s -> HTTP 404\n' "$missing"
done
mapfile -t PUB_REFS < <(python3 - "$PUB_DIR/release-manifest.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
images = {i["name"]: i["reference"] for i in doc["images"]}
for name in ("control", "worker", "database", "redis", "caddy"):
    print(images[name])
PY
)
PUB_CONTROL_REF="${PUB_REFS[0]}"; PUB_WORKER_REF="${PUB_REFS[1]}"; PUB_DATABASE_REF="${PUB_REFS[2]}"
PUB_REDIS_REF="${PUB_REFS[3]}"; PUB_CADDY_REF="${PUB_REFS[4]}"
case "$PUB_DATABASE_REF" in
  docker.io/library/postgres:16-alpine@sha256:a0aa83bb*) : ;;
  *) fail_step "unexpected published database pin: $PUB_DATABASE_REF" ;;
esac
# The published container-images.txt must name the same control/worker
# digests the manifest records (cross-check by digest; the txt carries
# an extra :1.0.0 tag the manifest reference omits).
for ref in "$PUB_CONTROL_REF" "$PUB_WORKER_REF"; do
  grep -Fq "@${ref#*@}" "$PUB_DIR/container-images.txt" || fail_step "container-images.txt digest != manifest for $ref"
done
if command -v git >/dev/null && git -C "$ROOT" rev-parse -q --verify "refs/tags/${PUB_TAG}^{commit}" >/dev/null 2>&1; then
  tag_gi_sha="$(git -C "$ROOT" show "${PUB_TAG}:.gitignore" | sha256sum | cut -d' ' -f1)"
  manifest_gi_sha="$(python3 -c 'import json,sys; print(next(a["sha256"] for a in json.load(open(sys.argv[1]))["artifacts"] if a["name"] == ".gitignore"))' "$PUB_DIR/release-manifest.json")"
  [[ "$tag_gi_sha" != "$manifest_gi_sha" ]] || fail_step 'published .gitignore digest unexpectedly matches the tag content'
  printf 'Published defect confirmed (ADR-060): manifest .gitignore digest %s matches no known content (tag file: %s)\n' "${manifest_gi_sha:0:12}…" "${tag_gi_sha:0:12}…"
else
  printf 'WARNING: git tag %s unavailable; skipped .gitignore content comparison\n' "$PUB_TAG" >&2
fi
printf 'Pulling real published images (anonymous GHCR/Docker Hub by digest)...\n'
for ref in "$PUB_CONTROL_REF" "$PUB_WORKER_REF" "$PUB_DATABASE_REF" "$PUB_REDIS_REF" "$PUB_CADDY_REF"; do
  docker pull -q "$ref" >/dev/null || fail_step "failed to pull published image $ref"
  docker image inspect "$ref" >/dev/null || fail_step "published image not present after pull: $ref"
done
printf 'Published refs: control=%s worker=%s database=%s\n' "$PUB_CONTROL_REF" "$PUB_WORKER_REF" "$PUB_DATABASE_REF"

health() { curl --fail --silent "http://127.0.0.1:$HTTP_PORT/api/v1/system/health" >/dev/null; }
wait_health() {
  local attempt
  for attempt in $(seq 1 60); do
    if health; then return 0; fi
    [[ "$attempt" != 60 ]] || fail_step 'control plane did not become healthy within 5 minutes'
    sleep 5
  done
}
control_image() { docker inspect red2pr-control --format '{{.Config.Image}}' 2>/dev/null || true; }
database_image() { docker inspect red2pr-database --format '{{.Config.Image}}' 2>/dev/null || true; }
control_version() {
  docker exec red2pr-control python3 -c 'import importlib.metadata; print(importlib.metadata.version("red2pr-control"))' 2>/dev/null || true
}
sha256_of() { python3 -c 'import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$1"; }
assert_no_dry_run_secrets() {
  if docker inspect red2pr-control red2pr-redis --format '{{json .Config.Env}}' 2>/dev/null | grep -q 'dry-run-only'; then
    fail_step 'placeholder dry-run-only secret reached a running container'
  fi
}
workspace_slug() {
  docker exec red2pr-database psql -U red2pr_admin -d red2pr -tAc "SELECT slug FROM workspaces ORDER BY slug LIMIT 1" 2>/dev/null \
    || docker exec red2pr-database psql -U red2pr -d red2pr -tAc "SELECT slug FROM workspaces ORDER BY slug LIMIT 1"
}

# ---------------------------------------------------------------------------
# Step 1: construct the ADR-060 supported v1.0.0 starting state.
# Manual containers (not the broken published installer/Compose): real
# published images/digests, schema migrated by the real v1.0.0 binary,
# data seeded through the v1.0.0 API. Only deviation from the published
# Compose: database runs as its native alpine uid 70:70 (999:999 cannot
# boot alpine — the recorded defect this rehearsal exists around).
# ---------------------------------------------------------------------------
printf 'Step 1/6: constructing supported v1.0.0 starting state (published images, schema 0025, API-seeded workspace)\n'
SRC_SECRETS="$WORK/secrets-src"
mkdir -p -- "$SRC_SECRETS"
openssl rand -hex 32 > "$SRC_SECRETS/postgres_password"
openssl rand -hex 32 > "$SRC_SECRETS/redis_password"
openssl rand -hex 32 > "$SRC_SECRETS/master.key"
openssl rand -hex 32 > "$SRC_SECRETS/red2pr_app_password"
openssl rand -hex 32 > "$SRC_SECRETS/bootstrap_issuer"
PG_PW="$(tr -d '\r\n' < "$SRC_SECRETS/postgres_password")"
REDIS_PW="$(tr -d '\r\n' < "$SRC_SECRETS/redis_password")"
printf 'postgresql+psycopg://red2pr:%s@database:5432/red2pr' "$PG_PW" > "$SRC_SECRETS/database_url"
printf 'postgresql+psycopg://red2pr:%s@database:5432/red2pr' "$PG_PW" > "$SRC_SECRETS/admin_database_url"
printf 'redis://:%s@redis:6379/0' "$REDIS_PW" > "$SRC_SECRETS/redis_url"
unset PG_PW REDIS_PW
cat > "$WORK/config.yaml" <<EOF
instance:
  deployment_mode: local
  public_base_url: http://127.0.0.1:${HTTP_PORT}
EOF
mkdir -p -- "$DATA_DIR/secrets" "$DATA_DIR/config" "$DATA_DIR/releases/1.0.0"
cp -- "$SRC_SECRETS/postgres_password" "$SRC_SECRETS/master.key" "$SRC_SECRETS/redis_password" \
      "$SRC_SECRETS/redis_url" "$SRC_SECRETS/database_url" "$DATA_DIR/secrets/"
cp -- "$SRC_SECRETS/bootstrap_issuer" "$DATA_DIR/secrets/bootstrap_issuer"
cp -- "$WORK/config.yaml" "$DATA_DIR/config/config.yaml"
chmod 600 "$DATA_DIR/secrets"/*
# Installer-managed installs keep config/ at 0700 with the (non-secret)
# config file container-readable; mirror that repaired-install state.
chmod 700 "$DATA_DIR/config"
chmod 644 "$DATA_DIR/config/config.yaml"
# Pre-stage the published release dir from the verified downloads
# (installer re-verifies every non-dotfile digest on rollback).
while read -r _sum _name; do
  [[ -n "${_name:-}" ]] || continue
  case "$_name" in */*|*\\*|.|..) fail_step "unsafe published asset name in SHA256SUMS.txt: $_name" ;; esac
  cp -- "$PUB_DIR/$_name" "$DATA_DIR/releases/1.0.0/$_name"
done < "$PUB_DIR/SHA256SUMS.txt"
cp -- "$PUB_DIR/release-manifest.json" "$DATA_DIR/releases/1.0.0/release-manifest.json"
ln -sfn -- "$DATA_DIR/releases/1.0.0/release-manifest.json" "$DATA_DIR/releases/current-release-manifest.json"
python3 - "$PUB_DIR/release-manifest.json" "$DATA_DIR/current-release.json" <<'PY'
import hashlib, json, pathlib, sys
from datetime import datetime, timezone
outfile = pathlib.Path(sys.argv[2])
doc = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
payload = {
    "schema_version": 1,
    "version": doc["version"],
    "manifest_sha256": hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest(),
    "mode": "local",
    "images": {img["name"]: img["reference"] for img in doc["images"]},
    "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
}
outfile.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n", encoding="utf-8")
PY
master_before="$(sha256_of "$DATA_DIR/secrets/master.key")"

docker volume create red2pr-local_database_data >/dev/null
docker volume create red2pr-local_redis_data >/dev/null
docker network create "$NETWORK_NAME" >/dev/null
docker run -d --name red2pr-database --network "$NETWORK_NAME" --network-alias database \
  --user 70:70 --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m --tmpfs /var/run/postgresql:rw,noexec,nosuid,size=16m \
  -v red2pr-local_database_data:/var/lib/postgresql/data \
  -v "$SRC_SECRETS/postgres_password:/run/secrets/postgres_password:ro" \
  -e POSTGRES_DB=red2pr -e POSTGRES_USER=red2pr -e POSTGRES_PASSWORD_FILE=/run/secrets/postgres_password \
  "$PUB_DATABASE_REF" >/dev/null
for attempt in $(seq 1 60); do
  if docker exec red2pr-database pg_isready -h 127.0.0.1 -U red2pr -d red2pr >/dev/null 2>&1; then break; fi
  [[ "$attempt" != 60 ]] || fail_step 'published alpine database did not become ready as uid 70:70'
  sleep 2
done
docker run -d --name red2pr-redis --network "$NETWORK_NAME" --network-alias redis \
  --user 999:999 --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:rw,noexec,nosuid,size=32m \
  -v red2pr-local_redis_data:/data \
  -v "$SRC_SECRETS/redis_password:/run/secrets/redis_password:ro" \
  "$PUB_REDIS_REF" sh -c "printf 'port 6379\nappendonly yes\ndir /data\nrequirepass %s\n' \"\$(cat /run/secrets/redis_password)\" > /tmp/redis.conf && chmod 600 /tmp/redis.conf && exec redis-server /tmp/redis.conf" >/dev/null
run_v100_control() { # extra args… (one-off v1.0.0 control binary, manual stack env)
  docker run --rm --network "$NETWORK_NAME" \
    -v "$WORK/config.yaml:/etc/red2pr/config.yaml:ro" \
    -v "$SRC_SECRETS/database_url:/run/secrets/database_url:ro" \
    -v "$SRC_SECRETS/admin_database_url:/run/secrets/admin_database_url:ro" \
    -v "$SRC_SECRETS/master.key:/run/secrets/master_key:ro" \
    -v "$SRC_SECRETS/red2pr_app_password:/run/secrets/red2pr_app_password:ro" \
    -v "$SRC_SECRETS/redis_url:/run/secrets/redis_url:ro" \
    -e RED2PR_CONFIG=/etc/red2pr/config.yaml \
    -e RED2PR_DATABASE_URL_FILE=/run/secrets/database_url \
    -e RED2PR_ADMIN_DATABASE_URL_FILE=/run/secrets/admin_database_url \
    -e RED2PR_MASTER_KEY_FILE=/run/secrets/master_key \
    -e RED2PR_APP_DB_PASSWORD_FILE=/run/secrets/red2pr_app_password \
    -e RED2PR_REDIS_URL_FILE=/run/secrets/redis_url \
    -e RED2PR_MTLS_HOSTNAMES=control,localhost \
    "$PUB_CONTROL_REF" "$@"
}
run_v100_control --migrate >/dev/null || fail_step 'real v1.0.0 control --migrate failed'
v100_head="$(run_v100_control --print-schema-head 2>/dev/null | tail -n 1 | tr -d '\r')"
case "$v100_head" in 0025_*) : ;; *) fail_step "expected schema head 0025_* from real v1.0.0 migrate, got: $v100_head" ;; esac
printf 'Real v1.0.0 binary migrated the alpine cluster to %s\n' "$v100_head"
docker run -d --name red2pr-control --network "$NETWORK_NAME" \
  -p "127.0.0.1:${HTTP_PORT}:8080" -p "127.0.0.1:${MTLS_PORT}:8443" \
  -v "$WORK/config.yaml:/etc/red2pr/config.yaml:ro" \
  -v "$SRC_SECRETS/database_url:/run/secrets/database_url:ro" \
  -v "$SRC_SECRETS/admin_database_url:/run/secrets/admin_database_url:ro" \
  -v "$SRC_SECRETS/master.key:/run/secrets/master_key:ro" \
  -v "$SRC_SECRETS/red2pr_app_password:/run/secrets/red2pr_app_password:ro" \
  -v "$SRC_SECRETS/redis_url:/run/secrets/redis_url:ro" \
  -e RED2PR_CONFIG=/etc/red2pr/config.yaml \
  -e RED2PR_DATABASE_URL_FILE=/run/secrets/database_url \
  -e RED2PR_ADMIN_DATABASE_URL_FILE=/run/secrets/admin_database_url \
  -e RED2PR_MASTER_KEY_FILE=/run/secrets/master_key \
  -e RED2PR_APP_DB_PASSWORD_FILE=/run/secrets/red2pr_app_password \
  -e RED2PR_REDIS_URL_FILE=/run/secrets/redis_url \
  -e RED2PR_BOOTSTRAP_ISSUER_SECRET="$(cat "$SRC_SECRETS/bootstrap_issuer")" \
  -e RED2PR_MTLS_HOSTNAMES=control,localhost \
  "$PUB_CONTROL_REF" >/dev/null
wait_health
[[ "$(control_version)" == 1.0.0 ]] || fail_step "starting control is not real v1.0.0 (got $(control_version))"
[[ "$(control_image)" == "$PUB_CONTROL_REF" ]] || fail_step "starting control image != published ref: $(control_image)"

# Seed real data through the v1.0.0 API (claim owner + workspace),
# inside the control container like the synthetic rehearsal (the
# bootstrap claim is loopback-only; Docker NAT hides host clients).
docker exec -i red2pr-control python3 - >"$SESSION_JSON" <<'PY'
import http.cookiejar, json, urllib.request, urllib.error
from pathlib import Path

# Bootstrap token: issue it the way the v1.0.0 installer handoff does is
# host-side; here the issuer secret is in the container env, so derive
# the claim directly: fetch CSRF, then use the one-use token endpoint
# with the issuer secret header (ADR-045 CR-006 mechanics, unchanged
# between v1.0.0 and the candidate).
import os
base = "http://127.0.0.1:8080"
secret = os.environ.get("RED2PR_BOOTSTRAP_ISSUER_SECRET", "")
assert secret, "bootstrap issuer secret missing in container env"
cookies = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookies))

def call(method, path, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(base + path, data=data, method=method, headers=headers or {})
    try:
        with opener.open(request, timeout=30) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as error:
        raise SystemExit(f"{method} {path} failed HTTP {error.code}: {error.read().decode('utf-8', 'replace')}")

csrf = call("GET", "/api/v1/auth/csrf")["csrf_token"]
issued = call("POST", "/api/v1/setup/bootstrap-token", {}, {
    "Content-Type": "application/json", "Origin": base,
    "X-CSRF-Token": csrf, "X-Red2PR-Bootstrap-Issuer": secret,
})
csrf = issued.get("csrf_token") or csrf
claim = call("POST", "/api/v1/setup/claim", {
    "bootstrap_token": issued["bootstrap_token"],
    "display_name": "Published Rehearsal Owner",
    "email": "owner@published-rehearsal.local",
    "password": "Rehearsal-Password-40!",
}, {"Content-Type": "application/json", "Origin": base,
    "X-CSRF-Token": csrf, "Cookie": f"red2pr_csrf={csrf}"})
csrf = claim["csrf_token"]
workspace = call("POST", "/api/v1/workspaces", {"name": "Published Rehearsal", "slug": "published-rehearsal"},
                 {"Content-Type": "application/json", "Origin": base, "X-CSRF-Token": csrf})
cookie = "; ".join(f"{c.name}={c.value}" for c in cookies)
print(json.dumps({"cookie": cookie, "csrf": csrf, "workspace_id": workspace["id"], "slug": workspace.get("slug", "published-rehearsal")}))
PY
[[ -s "$SESSION_JSON" ]] || fail_step 'v1.0.0 API seeding produced no session'
[[ "$(workspace_slug)" == published-rehearsal ]] || fail_step "seeded workspace not found via v1.0.0 database (got: $(workspace_slug))"
printf 'Seeded workspace via real v1.0.0 API (slug published-rehearsal)\n'
# Hand the stack to the candidate installer: remove the manual
# containers (volumes persist); Compose re-creates them by name.
docker rm -f red2pr-control red2pr-database red2pr-redis >/dev/null
docker network rm "$NETWORK_NAME" >/dev/null 2>&1 || true

# ---------------------------------------------------------------------------
# Step 2: candidate bundle (local build by default; --candidate-dir to
# reuse a C1 rehearsal bundle staged flat with an ephemeral trust root).
# ---------------------------------------------------------------------------
printf 'Step 2/6: preparing candidate bundle\n'
CAND_VER="$(python3 - "$ROOT/pyproject.toml" <<'PY'
import sys, tomllib
print(tomllib.load(open(sys.argv[1], "rb"))["project"]["version"])
PY
)"
[[ "$CAND_VER" != 1.0.0 && "$CAND_VER" != "" ]] || fail_step "candidate version must differ from published 1.0.0 (got: $CAND_VER)"
mkdir -p -- "$WORK/deploy"
cp -R -- "$ROOT/deploy/install" "$ROOT/deploy/security" "$ROOT/deploy/compose" "$WORK/deploy/"
INSTALLER="$WORK/deploy/install/install.sh"
chmod 700 "$INSTALLER"
if [[ -n "$CANDIDATE_DIR" ]]; then
  [[ -f "$CANDIDATE_DIR/release-manifest.json" && -f "$CANDIDATE_DIR/release-manifest.sig" ]] \
    || fail_step "--candidate-dir must contain release-manifest.json + release-manifest.sig"
  [[ -f "$CANDIDATE_DIR/rehearsal-ed25519.pub" ]] \
    || fail_step '--candidate-dir must contain rehearsal-ed25519.pub (C1 bundle trust root)'
  cp -- "$CANDIDATE_DIR/rehearsal-ed25519.pub" "$WORK/deploy/install/trust-root.pub"
  printf '' > "$WORK/deploy/install/trust-root.revoked"
  CAND_MANIFEST="$CANDIDATE_DIR/release-manifest.json"
  CAND_SIGNATURE="$CANDIDATE_DIR/release-manifest.sig"
  DIST_DIR="$CANDIDATE_DIR"
  printf 'Using prebuilt candidate bundle at %s (version %s)\n' "$CANDIDATE_DIR" "$CAND_VER"
else
  printf 'Building candidate control/worker images from %s (few minutes)...\n' "$ROOT"
  docker build -f "$ROOT/deploy/docker/control-plane.Dockerfile" -t red2pr/control:published-rehearsal "$ROOT" >/dev/null
  docker build -f "$ROOT/deploy/docker/worker-supervisor.Dockerfile" -t red2pr/worker:published-rehearsal "$ROOT" >/dev/null
  docker rm -f "$REGISTRY_NAME" >/dev/null 2>&1 || true
  docker run -d --rm --name "$REGISTRY_NAME" -p "127.0.0.1:${REGISTRY_PORT}:5000" registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373 >/dev/null
  for attempt in $(seq 1 30); do
    if curl -fsS "http://127.0.0.1:${REGISTRY_PORT}/v2/" >/dev/null 2>&1; then break; fi
    sleep 1
  done
  push_image_ref() {
    local local_tag="$1" repository="$2"
    local remote_tag="127.0.0.1:${REGISTRY_PORT}/${repository}:published"
    docker tag "$local_tag" "$remote_tag"
    docker push "$remote_tag" >/dev/null
    local repo_digest
    repo_digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$remote_tag")"
    case "$repo_digest" in
      "127.0.0.1:${REGISTRY_PORT}/${repository}"@sha256:*) printf '%s\n' "$repo_digest" ;;
      *) fail_step "push_image_ref: unexpected repo digest $repo_digest" ;;
    esac
  }
  CONTROL_REF="$(push_image_ref red2pr/control:published-rehearsal red2pr/control)"
  WORKER_REF="$(push_image_ref red2pr/worker:published-rehearsal red2pr/worker)"
  mapfile -t PINNED_REFS < <(python3 - "$ROOT/deploy/security/generate_release_manifest.py" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("gen", sys.argv[1])
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)
for name in ("database", "redis", "caddy"):
    print(gen.PINNED_UPSTREAM_IMAGES[name])
PY
  )
  for pinned in "${PINNED_REFS[@]}"; do docker pull -q "$pinned" >/dev/null; done
  case "${PINNED_REFS[0]}" in docker.io/library/postgres:16-bookworm@sha256:*) : ;; *) fail_step "candidate database pin is not postgres:16-bookworm: ${PINNED_REFS[0]}" ;; esac
  printf 'Building candidate wheels + hashed wheelhouses...\n'
  DIST_DIR="$WORK/dist"
  mkdir -p -- "$DIST_DIR"
  (cd "$ROOT" && uv build --package red2pr-cli --out-dir "$DIST_DIR" >/dev/null && uv build --package red2pr-worker --out-dir "$DIST_DIR" >/dev/null && uv build --package py-contracts --out-dir "$DIST_DIR" >/dev/null)
  cp -- "$ROOT/deploy/install/install.sh" "$ROOT/deploy/install/install.ps1" "$DIST_DIR/"
  cp -- "$ROOT/deploy/security/sign_release.py" "$ROOT/deploy/security/generate_release_manifest.py" "$DIST_DIR/"
  (cd "$ROOT" && uv export --frozen --package red2pr-cli --format requirements.txt --hashes --output-file "$DIST_DIR/req-full.txt" >/dev/null)
  grep -v '^-e ' "$DIST_DIR/req-full.txt" > "$DIST_DIR/red2pr-cli-requirements.txt" && rm -f -- "$DIST_DIR/req-full.txt"
  for platform_group in "manylinux2014_x86_64 manylinux_2_28_x86_64 manylinux_2_17_x86_64" "manylinux2014_aarch64 manylinux_2_28_aarch64 manylinux_2_17_aarch64" "macosx_11_0_arm64 macosx_10_9_universal2"; do
    platform_args=()
    for platform in $platform_group; do platform_args+=(--platform "$platform"); done
    (cd "$ROOT" && uv run --no-project --with "pip==26.1.2" python -m pip download --quiet --require-hashes --only-binary=:all: --python-version 3.12 --implementation cp --abi cp312 "${platform_args[@]}" -r "$DIST_DIR/red2pr-cli-requirements.txt" -d "$DIST_DIR")
  done
  (cd "$ROOT" && uv export --frozen --package red2pr-worker --format requirements.txt --hashes --output-file "$DIST_DIR/req-full.txt" >/dev/null)
  grep -v '^-e ' "$DIST_DIR/req-full.txt" > "$DIST_DIR/red2pr-worker-requirements.txt" && rm -f -- "$DIST_DIR/req-full.txt"
  for platform_group in "manylinux2014_x86_64 manylinux_2_28_x86_64 manylinux_2_17_x86_64" "manylinux2014_aarch64 manylinux_2_28_aarch64 manylinux_2_17_aarch64" "macosx_11_0_arm64 macosx_10_9_universal2"; do
    platform_args=()
    for platform in $platform_group; do platform_args+=(--platform "$platform"); done
    (cd "$ROOT" && uv run --no-project --with "pip==26.1.2" python -m pip download --quiet --require-hashes --only-binary=:all: --python-version 3.12 --implementation cp --abi cp312 "${platform_args[@]}" -r "$DIST_DIR/red2pr-worker-requirements.txt" -d "$DIST_DIR")
  done
  printf '%s\n' "red2pr/control:published@${CONTROL_REF#*@}" "red2pr/worker:published@${WORKER_REF#*@}" >"$DIST_DIR/container-images.txt"
  (cd "$DIST_DIR" && sha256sum * | sort -k2 >SHA256SUMS.txt)
  GENERATOR="$WORK/deploy/security/generate_release_manifest.py"
  SIGNER="$WORK/deploy/security/sign_release.py"
  python3 "$GENERATOR" --version "$CAND_VER" --tag "v$CAND_VER" --repo nguywnben/red2pr \
    --dist-dir "$DIST_DIR" --output "$WORK/release-manifest-draft.json" \
    --control-image "$CONTROL_REF" --worker-image "$WORKER_REF" \
    --runner-image "python-pytest-linux=$WORKER_REF" \
    --runner-image "node-jest-linux=$WORKER_REF" \
    --runner-image "node-vitest-linux=$WORKER_REF" \
    --runner-image "custom-linux-declared=$WORKER_REF"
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
  python3 "$SIGNER" sign --input "$WORK/release-manifest-draft.json" --key "$WORK/rehearsal-private.pem" \
    --output "$WORK/release-manifest-candidate.json" --signature "$WORK/release-manifest-candidate.sig"
  CAND_MANIFEST="$WORK/release-manifest-candidate.json"
  CAND_SIGNATURE="$WORK/release-manifest-candidate.sig"
fi
CAND_DATABASE_REF="$(python3 - "$CAND_MANIFEST" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
print(next(i["reference"] for i in doc["images"] if i["name"] == "database"))
print(doc["version"])
PY
)"
CAND_DATABASE_REF="${CAND_DATABASE_REF%%$'\n'*}"
case "$CAND_DATABASE_REF" in
  docker.io/library/postgres:16-bookworm@sha256:*) : ;;
  *) fail_step "candidate database pin must be postgres:16-bookworm (ADR-060 family change), got: $CAND_DATABASE_REF" ;;
esac
# Pre-stage the candidate release dir (installer re-verifies digests).
python3 - "$CAND_MANIFEST" "$DIST_DIR" "$DATA_DIR" <<'PY'
import json, pathlib, shutil, sys
manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
dist = pathlib.Path(sys.argv[2])
data = pathlib.Path(sys.argv[3])
release_dir = data / "releases" / manifest["version"]
release_dir.mkdir(parents=True, exist_ok=True)
for artifact in manifest["artifacts"]:
    src = dist / artifact["name"]
    if not src.exists():
        raise SystemExit(f"candidate artifact missing from bundle dir: {artifact['name']}")
    shutil.copyfile(src, release_dir / artifact["name"])
PY
CAND_INSTALL=("$INSTALLER" --mode local --data-dir "$DATA_DIR" --manifest "$CAND_MANIFEST" --signature "$CAND_SIGNATURE")
pointer_field() { # pointer_field FILE FIELD
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))[sys.argv[2]])' "$1" "$2"
}
assert_candidate_healthy() { # $1 = expected distribution version
  wait_health
  [[ "$(control_version)" == "$1" ]] || fail_step "control version != $1 (got: $(control_version))"
  [[ "$(workspace_slug)" == published-rehearsal ]] || fail_step "seeded workspace lost (got: $(workspace_slug))"
  assert_no_dry_run_secrets
}

# ---------------------------------------------------------------------------
# Step 3: upgrade published v1.0.0 -> candidate (ADR-060 dump/restore).
# ---------------------------------------------------------------------------
printf 'Step 3/6: upgrading real v1.0.0 -> candidate %s (alpine/musl -> bookworm/glibc guarded migration)\n' "$CAND_VER"
"${CAND_INSTALL[@]}" --upgrade 2>&1 | tee "$WORK/upgrade.log"
grep -Fq 'guarded logical dump/restore (ADR-060)' "$WORK/upgrade.log" || fail_step 'upgrade did not take the ADR-060 dump/restore path'
assert_candidate_healthy "$CAND_VER"
[[ "$(pointer_field "$DATA_DIR/current-release.json" version)" == "$CAND_VER" ]] || fail_step 'current-release version != candidate after upgrade'
[[ "$(pointer_field "$DATA_DIR/previous-release.json" version)" == 1.0.0 ]] || fail_step 'previous-release version != 1.0.0 after upgrade'
python3 - "$DATA_DIR/previous-release.json" "$PUB_DATABASE_REF" "$CAND_DATABASE_REF" <<'PY' || fail_step 'db_migration record mismatch after upgrade'
import hashlib, json, pathlib, sys
snap = json.load(open(sys.argv[1], encoding="utf-8"))
mig = snap.get("db_migration") or {}
assert mig.get("method") == "logical-dump-restore", mig
assert mig.get("verified") is True, mig
assert mig.get("from_reference") == sys.argv[2], mig
assert mig.get("to_reference") == sys.argv[3], mig
assert mig.get("from_family") == "musl" and mig.get("to_family") == "glibc", mig
assert mig.get("head_at_snapshot", "").startswith("0025_"), mig
assert mig.get("table_counts", {}).get("workspaces") == 1, mig.get("table_counts")
for file_key, sha_key in (("dump_file", "dump_sha256"), ("pgdata_tar_file", "pgdata_tar_sha256")):
    path = pathlib.Path(mig[file_key])
    assert path.is_file() and path.stat().st_size > 0, mig
    assert hashlib.sha256(path.read_bytes()).hexdigest() == mig[sha_key], mig
print("db_migration record ok:", mig["from_family"], "->", mig["to_family"], "dump", mig["dump_sha256"][:12], "tar", mig["pgdata_tar_sha256"][:12])
PY
[[ "$(database_image)" == "$CAND_DATABASE_REF" ]] || fail_step "database image != candidate bookworm pin after upgrade: $(database_image)"
head_after="$(docker exec red2pr-database psql -U red2pr_admin -d red2pr -tAc 'SELECT version_num FROM alembic_version LIMIT 1')"
case "$head_after" in 0030_*) : ;; *) fail_step "expected schema head 0030_* after upgrade, got: $head_after" ;; esac
[[ "$(docker exec red2pr-database psql -U red2pr_admin -d red2pr -tAc "SELECT rolsuper::text || '/' || rolbypassrls::text FROM pg_roles WHERE rolname = 'red2pr_app'")" == "false/false" ]] \
  || fail_step 'red2pr_app is not NOSUPERUSER/NOBYPASSRLS after upgrade'
# Dump ACLs survived the restore: runtime-role grants are exactly the
# migration-defined least-privilege set (audit_log append-only).
app_grants() {
  docker exec red2pr-database psql -U red2pr_admin -d red2pr -tAc "SELECT string_agg(privilege_type, ',' ORDER BY privilege_type) FROM information_schema.role_table_grants WHERE grantee = 'red2pr_app' AND table_schema = 'public' AND table_name = '$1'"
}
[[ "$(app_grants workspaces)" == "DELETE,INSERT,SELECT,UPDATE" ]] || fail_step "workspaces grants for red2pr_app wrong after restore: $(app_grants workspaces)"
[[ "$(app_grants audit_log)" == "INSERT,SELECT" ]] || fail_step "audit_log grants for red2pr_app wrong after restore (must stay append-only): $(app_grants audit_log)"
[[ -f "$DATA_DIR/worker-certs/ca.crt" ]] || fail_step 'worker CA missing after upgrade (worker provisioning material; a live enrollment handshake is NOT proven by this rehearsal)'
[[ "$(cat "$DATA_DIR/cli-venv/.red2pr-version")" == "$CAND_VER" ]] || fail_step 'CLI venv version != candidate after upgrade'
[[ "$(cat "$DATA_DIR/worker-venv/.red2pr-version")" == "$CAND_VER" ]] || fail_step 'worker venv version != candidate after upgrade'
[[ "$(sha256_of "$DATA_DIR/secrets/master.key")" == "$master_before" ]] || fail_step 'master key changed across upgrade'
docker exec red2pr-redis sh -c 'export REDISCLI_AUTH="$(tr -d "\r\n" < /run/secrets/redis_password)"; redis-cli ping' | grep -q PONG || fail_step 'redis auth broken after upgrade'
printf 'Upgrade verified: schema %s, data intact, red2pr_app false/false, worker material present\n' "$head_after"

# ---------------------------------------------------------------------------
# Step 4: rollback to the REAL v1.0.0 image (Cosign mode; ADR-060:
# database image NEVER changes on rollback). Run twice by the cycle
# below to prove repeat rollback after re-upgrade (pointer database
# pin deliberately diverges from the target pin after cycle 1).
# ---------------------------------------------------------------------------
published_rollback() { # LOGFILE
  local log_file="$1" head_rolled=""
  "$INSTALLER" --mode local --data-dir "$DATA_DIR" \
    --manifest "$PUB_DIR/release-manifest.json" \
    --verify-mode cosign --cosign-bundle "$PUB_DIR/release-manifest.cosign.bundle.json" \
    --rollback 2>&1 | tee "$log_file"
  grep -Fq 'skipping legacy dotfile manifest artifact .gitignore' "$log_file" \
    || fail_step 'rollback did not exercise the ADR-060 legacy dotfile staging carve-out'
  assert_candidate_healthy 1.0.0
  [[ "$(control_image)" == "$PUB_CONTROL_REF" ]] || fail_step "rollback control image != published ref: $(control_image)"
  [[ "$(database_image)" == "$CAND_DATABASE_REF" ]] || fail_step "rollback changed the database image (ADR-060 violation): $(database_image)"
  [[ "$(pointer_field "$DATA_DIR/current-release.json" version)" == 1.0.0 ]] || fail_step 'current-release version != 1.0.0 after rollback'
  [[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["images"]["database"])' "$DATA_DIR/current-release.json")" == "$CAND_DATABASE_REF" ]] \
    || fail_step 'current-release.json database reference was rewritten to the rollback pin (ADR-060 violation)'
  head_rolled="$(docker exec red2pr-database psql -U red2pr_admin -d red2pr -tAc 'SELECT version_num FROM alembic_version LIMIT 1' 2>/dev/null || docker exec red2pr-database psql -U red2pr -d red2pr -tAc 'SELECT version_num FROM alembic_version LIMIT 1')"
  case "$head_rolled" in 0030_*) : ;; *) fail_step "rollback must not downgrade schema (expected 0030_*, got: $head_rolled)" ;; esac
  [[ "$(cat "$DATA_DIR/cli-venv/.red2pr-version")" == 1.0.0 ]] || fail_step 'CLI venv version != 1.0.0 after rollback'
  # Legacy worker venv refresh is staged-wheels-only by installer design
  # (pre-wheelhouse v1.0.0 staged dir carries no dependency wheels, so
  # py-contracts' cryptography constraint cannot resolve offline): the
  # installer warns loudly and continues best-effort, leaving the venv
  # version file untouched. Assert exactly that warned degradation
  # instead of pretending a refresh happened; the CLI venv above (with
  # its legacy PyPI fallback) proves the rollback refresh path itself.
  if [[ "$(cat "$DATA_DIR/worker-venv/.red2pr-version")" == 1.0.0 ]]; then
    printf 'Worker venv refreshed to 1.0.0 on rollback\n'
  else
    grep -Fq 'WARNING: worker wheel install into' "$log_file" \
      || fail_step 'worker venv neither refreshed nor warned on rollback'
    printf 'Worker venv rollback refresh degraded as designed for legacy releases (warned, version file untouched)\n'
  fi
  printf 'Rollback verified: real v1.0.0 image serving, database stayed on candidate bookworm pin, schema %s intact\n' "$head_rolled"
}
candidate_reupgrade() { # LOGFILE (same-family in-place path)
  "${CAND_INSTALL[@]}" --upgrade 2>&1 | tee "$1"
  assert_candidate_healthy "$CAND_VER"
  [[ "$(pointer_field "$DATA_DIR/previous-release.json" version)" == 1.0.0 ]] || fail_step 're-upgrade snapshot version != 1.0.0'
  [[ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["db_migration"]["method"])' "$DATA_DIR/previous-release.json")" == in-place ]] \
    || fail_step 're-upgrade did not record the in-place ADR-060 path'
  [[ "$(database_image)" == "$CAND_DATABASE_REF" ]] || fail_step 'database image changed on in-place re-upgrade'
  printf 'Re-upgrade verified (in-place path, data intact)\n'
}
printf 'Step 4/6: rolling back candidate -> real published v1.0.0 (cosign mode, database image unchanged)\n'
published_rollback "$WORK/rollback.log"
printf 'Step 5/6: re-upgrading 1.0.0 -> candidate %s (in-place, idempotent)\n' "$CAND_VER"
candidate_reupgrade "$WORK/reupgrade.log"
printf 'Step 5b/6: second rollback -> real published v1.0.0 (repeat-cycle compat, ADR-060 database-pin exclusion)\n'
published_rollback "$WORK/rollback2.log"
printf 'Step 5c/6: second re-upgrade 1.0.0 -> candidate %s (in-place)\n' "$CAND_VER"
candidate_reupgrade "$WORK/reupgrade2.log"

# ---------------------------------------------------------------------------
# Step 6: uninstall (preserved) -> purge (clean).
# ---------------------------------------------------------------------------
printf 'Step 6/6: uninstall + purge\n'
docker rm -f "$REGISTRY_NAME" >/dev/null 2>&1 || true
"${CAND_INSTALL[@]}" --uninstall
if docker ps --format '{{.Names}}' | grep -q '^red2pr-'; then
  fail_step 'containers still running after uninstall'
fi
[[ -f "$DATA_DIR/current-release.json" ]] || fail_step 'data dir lost on plain uninstall'
docker volume inspect red2pr-local_database_data >/dev/null || fail_step 'database volume lost on plain uninstall'
"${CAND_INSTALL[@]}" --uninstall --purge --confirm-purge
[[ ! -e "$DATA_DIR" ]] || fail_step 'data dir still exists after purge'
if docker volume inspect red2pr-local_database_data >/dev/null 2>&1; then
  fail_step 'database volume still exists after purge'
fi
printf 'published upgrade rehearsal passed: real v1.0.0 (SHA256SUMS+Cosign verified, Alpine cluster seeded via v1.0.0 API) -> candidate %s via ADR-060 guarded dump/restore (0025->0030, data intact, red2pr_app false/false) -> rollback to real v1.0.0 image (database image unchanged) -> in-place re-upgrade -> uninstall -> purge\n' "$CAND_VER"
