#!/usr/bin/env python3
"""Generate the keyless-Cosign ``release-manifest.json`` for a Red2PR release.

The release workflow builds the artifacts, pushes the control/worker images
to GHCR, then runs this generator to emit a schema_version-1 manifest whose
artifact SHA-256s and image digests are exactly the pushed set. The manifest
is validated with ``sign_release.py validate`` and then signed keylessly with
``cosign sign-blob --bundle``; the installer's default Ed25519 mode does not
apply to it (see the ``key_id`` semantics in ``sign_release.py``).

Upstream ``database``/``redis``/``caddy`` images are pinned here by immutable
digest. They were resolved from the ``postgres:16-bookworm`` (ADR-056: glibc
image so the Compose `user: "999:999"` matches the in-image `postgres` uid and
collations stay upgrade-compatible), ``redis:7-alpine`` and ``caddy:2-alpine``
tags with ``docker buildx imagetools inspect`` (database re-resolved
2026-12-11). Bump them deliberately (minor-version upgrade + full installer
rehearsal), never by floating tag at release time.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import sys
from pathlib import Path
from typing import Any

SIGNER_PATH = Path(__file__).resolve().parent / "sign_release.py"
_SIGNER_SPEC = importlib.util.spec_from_file_location("red2pr_release_signer", SIGNER_PATH)
assert _SIGNER_SPEC is not None and _SIGNER_SPEC.loader is not None
SIGNER = importlib.util.module_from_spec(_SIGNER_SPEC)
_SIGNER_SPEC.loader.exec_module(SIGNER)

# Manifest-list digests (multi-arch index), resolved 2026-12-10 (database
# re-resolved 2026-12-11 for postgres:16-bookworm, ADR-056). The tag part
# is documentation only; the digest is what the installer enforces.
PINNED_UPSTREAM_IMAGES: dict[str, str] = {
    "database": (
        "docker.io/library/postgres:16-bookworm"
        "@sha256:cd0e9518bda5f2ea667ff84d22795d089720c883f288e215d97ce57437e8ef37"
    ),
    "redis": (
        "docker.io/library/redis:7-alpine"
        "@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe"
    ),
    "caddy": (
        "docker.io/library/caddy:2-alpine"
        "@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"
    ),
}

# Files in the artifact directory that are release furniture, not manifest
# artifacts: the manifest itself, its checksum list, the human-readable image
# list, and Cosign bundles produced after manifest generation.
EXCLUDED_ARTIFACT_NAMES = {
    "release-manifest.json",
    "SHA256SUMS.txt",
    "container-images.txt",
}

MINIMUMS: dict[str, dict[str, Any]] = {
    "linux": {
        "architectures": ["x86_64", "arm64"],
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
}


def workflow_identity(repo: str, tag: str) -> str:
    """The exact Fulcio subject the tagged release workflow signs with."""
    return f"https://github.com/{repo}/.github/workflows/release.yml@refs/tags/{tag}"


def artifact_kind(name: str) -> str:
    # The CLI wheel/sdist is the one artifact class the schema requires; the
    # installer stages and checksum-verifies every listed artifact.
    if "red2pr_cli" in name or "red2pr-cli" in name:
        return "cli"
    return "support"


def _is_excluded(name: str) -> bool:
    return name in EXCLUDED_ARTIFACT_NAMES or name.endswith(".cosign.bundle.json")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def collect_artifacts(dist_dir: Path, repo: str, tag: str) -> list[dict[str, str]]:
    artifacts: list[dict[str, str]] = []
    for path in sorted(dist_dir.iterdir()):
        if not path.is_file() or _is_excluded(path.name):
            continue
        artifacts.append(
            {
                "name": path.name,
                "kind": artifact_kind(path.name),
                "url": f"https://github.com/{repo}/releases/download/{tag}/{path.name}",
                "sha256": _sha256_file(path),
            }
        )
    return artifacts


def build_manifest(
    *,
    version: str,
    tag: str,
    repo: str,
    dist_dir: Path,
    control_image: str,
    worker_image: str,
    database_image: str | None = None,
    redis_image: str | None = None,
    caddy_image: str | None = None,
) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "version": version,
        "key_id": SIGNER.keyless_key_id(workflow_identity(repo, tag)),
        "artifacts": collect_artifacts(dist_dir, repo, tag),
        "images": [
            {"name": "control", "reference": control_image},
            {"name": "worker", "reference": worker_image},
            {"name": "database", "reference": database_image or PINNED_UPSTREAM_IMAGES["database"]},
            {"name": "redis", "reference": redis_image or PINNED_UPSTREAM_IMAGES["redis"]},
            {"name": "caddy", "reference": caddy_image or PINNED_UPSTREAM_IMAGES["caddy"]},
        ],
        "minimums": MINIMUMS,
    }
    SIGNER.validate_manifest(manifest, require_key_id=True)
    return manifest


def write_manifest(manifest: dict[str, Any], output_path: Path) -> None:
    payload = SIGNER.canonical_json(manifest)
    with output_path.open("xb") as handle:
        handle.write(payload)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="release version without the v prefix")
    parser.add_argument("--tag", required=True, help="exact git tag, e.g. v1.0.0")
    parser.add_argument("--repo", default="nguywnben/red2pr", help="owner/repo for artifact URLs")
    parser.add_argument("--dist-dir", type=Path, required=True, help="built release artifacts")
    parser.add_argument("--output", type=Path, required=True, help="release-manifest.json to write")
    parser.add_argument(
        "--control-image", required=True, help="control reference as repo@sha256:<hex>"
    )
    parser.add_argument(
        "--worker-image", required=True, help="worker reference as repo@sha256:<hex>"
    )
    parser.add_argument("--database-image", help="override the pinned database reference")
    parser.add_argument("--redis-image", help="override the pinned redis reference")
    parser.add_argument("--caddy-image", help="override the pinned caddy reference")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        manifest = build_manifest(
            version=args.version,
            tag=args.tag,
            repo=args.repo,
            dist_dir=args.dist_dir,
            control_image=args.control_image,
            worker_image=args.worker_image,
            database_image=args.database_image,
            redis_image=args.redis_image,
            caddy_image=args.caddy_image,
        )
        write_manifest(manifest, args.output)
    except (SIGNER.ManifestError, OSError) as exc:
        print(f"release manifest generation rejected: {exc}", file=sys.stderr)
        return 2
    print("Release manifest generated.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
