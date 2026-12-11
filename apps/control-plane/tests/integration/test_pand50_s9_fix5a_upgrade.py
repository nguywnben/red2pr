"""PAND-50 (S9-Fix5A) PG16 release-upgrade profile sync regression.

Proves on a real PostgreSQL 16 instance that, with
`RED2PR_RELEASE_MANIFEST` active, `sync_profiles_to_db` survives a
release upgrade (`v1.1.0` digest -> `v1.1.1` refreshed digest, git
profile `revision` unchanged) and a clean rollback to the earlier
release digest with zero `409 profile_revision_digest_conflict`
errors, never mutating immutable rows. Git-pin mode (env unset)
preserves the exact `(profile_id, revision)` tamper conflict.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from urllib.parse import urlparse, urlunparse

import pgserver
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from red2pr_control.core.errors import ConflictError
from red2pr_control.db.base import ProfileRevisionModel
from red2pr_control.db.engine import (
    create_app_engine,
    create_session_factory,
    ensure_compatible_event_loop,
    run_alembic_downgrade,
    run_alembic_upgrade,
)
from red2pr_control.db.rls import instance_rls_session
from red2pr_control.orchestrator.reproducer import RunnerProfileRegistry

APP_ROLE_NAME = "red2pr_app"
APP_ROLE_PASSWORD = "red2pr_app_local_test_pw_50"


def _build_role_url(base_uri: str, *, username: str, password: str) -> str:
    parsed = urlparse(base_uri)
    host = parsed.hostname or "127.0.0.1"
    port_part = f":{parsed.port}" if parsed.port else ""
    netloc = f"{username}:{password}@{host}{port_part}"
    return urlunparse(
        (
            "postgresql+psycopg",
            netloc,
            parsed.path or "/postgres",
            parsed.params,
            parsed.query,
            parsed.fragment,
        )
    )


@pytest.fixture(scope="module")
def pg_urls() -> Iterator[tuple[str, str]]:
    ensure_compatible_event_loop()
    external_admin = os.environ.get("RED2PR_TEST_ADMIN_DATABASE_URL")
    if external_admin:
        app_url = os.environ.get("RED2PR_TEST_APP_DATABASE_URL") or _build_role_url(
            external_admin,
            username=APP_ROLE_NAME,
            password=APP_ROLE_PASSWORD,
        )
        yield external_admin, app_url
        return
    with (
        tempfile.TemporaryDirectory(prefix="red2pr_p50_pg16_") as tmp_dir,
        pgserver.get_server(tmp_dir, cleanup_mode="delete") as server,
    ):
        raw_uri = server.get_uri()
        parsed = urlparse(raw_uri)
        admin_url = urlunparse(
            (
                "postgresql+psycopg",
                parsed.netloc,
                parsed.path,
                parsed.params,
                parsed.query,
                parsed.fragment,
            )
        )
        app_url = _build_role_url(
            raw_uri,
            username=APP_ROLE_NAME,
            password=APP_ROLE_PASSWORD,
        )
        yield admin_url, app_url


@pytest.fixture
async def session_factory(
    pg_urls: tuple[str, str],
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    admin_url, app_url = pg_urls
    run_alembic_downgrade(admin_url, "base", app_role_name=APP_ROLE_NAME)
    run_alembic_upgrade(
        admin_url,
        "head",
        app_role_name=APP_ROLE_NAME,
        app_role_password=APP_ROLE_PASSWORD,
    )
    engine = create_app_engine(app_url, pool_size=4, max_overflow=4)
    factory = create_session_factory(engine)
    try:
        yield factory
    finally:
        await engine.dispose()


def _release_digests(label: str, profile_ids: list[str]) -> dict[str, str]:
    return {
        profile_id: hashlib.sha256(f"{label}-{profile_id}".encode()).hexdigest()
        for profile_id in profile_ids
    }


def _registry_for_release(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, label: str, profile_ids: list[str]
) -> tuple[RunnerProfileRegistry, dict[str, str]]:
    digests = _release_digests(label, profile_ids)
    manifest_path = tmp_path / f"release-{label}.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "images": {},
                "runner_images": {
                    profile_id: {"digest": f"sha256:{digest}"}
                    for profile_id, digest in digests.items()
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("RED2PR_RELEASE_MANIFEST", str(manifest_path))
    return RunnerProfileRegistry(), digests


async def _rows_by_profile(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, list[ProfileRevisionModel]]:
    rows: dict[str, list[ProfileRevisionModel]] = {}
    async with instance_rls_session(session_factory, mode="instance_only") as db:
        result = await db.scalars(
            select(ProfileRevisionModel).order_by(
                ProfileRevisionModel.profile_id, ProfileRevisionModel.revision
            )
        )
        for row in result.all():
            rows.setdefault(row.profile_id, []).append(row)
    return rows


async def test_release_upgrade_and_rollback_sync_without_conflict(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.delenv("RED2PR_RELEASE_MANIFEST", raising=False)
    git_registry = RunnerProfileRegistry()
    git_manifests = {m.profile_id: m for m in git_registry.list_manifests()}
    profile_ids = sorted(git_manifests)
    assert profile_ids

    # v1.1.0 release digests: first sync inserts at the git revision.
    registry_v110, digests_v110 = _registry_for_release(
        monkeypatch, tmp_path, "v1.1.0", profile_ids
    )
    synced_v110 = await registry_v110.sync_profiles_to_db(session_factory)
    rows = await _rows_by_profile(session_factory)
    for profile_id in profile_ids:
        assert [row.revision for row in rows[profile_id]] == [git_manifests[profile_id].revision]
        assert rows[profile_id][0].image_digest == digests_v110[profile_id]
        assert rows[profile_id][0].id == synced_v110[profile_id]

    # v1.1.1 refreshed digests (git revision still 2): zero 409s, new
    # immutable rows at the next monotonic DB revision; the effective
    # manifest revision is untouched.
    registry_v111, digests_v111 = _registry_for_release(
        monkeypatch, tmp_path, "v1.1.1", profile_ids
    )
    for manifest in registry_v111.list_manifests():
        assert manifest.revision == git_manifests[manifest.profile_id].revision
        assert manifest.image_digest == digests_v111[manifest.profile_id]
    synced_v111 = await registry_v111.sync_profiles_to_db(session_factory)
    rows = await _rows_by_profile(session_factory)
    for profile_id in profile_ids:
        git_revision = git_manifests[profile_id].revision
        assert [row.revision for row in rows[profile_id]] == [git_revision, git_revision + 1]
        assert rows[profile_id][0].image_digest == digests_v110[profile_id]
        assert rows[profile_id][1].image_digest == digests_v111[profile_id]
        assert rows[profile_id][1].id == synced_v111[profile_id]
        assert rows[profile_id][1].manifest_json["revision"] == git_revision
        assert synced_v111[profile_id] != synced_v110[profile_id]

    # Steady state: re-syncing v1.1.1 reuses the same rows.
    synced_v111_again = await registry_v111.sync_profiles_to_db(session_factory)
    assert synced_v111_again == synced_v111

    # Clean rollback to v1.1.0 digests reuses the original rows.
    registry_rollback, _digests = _registry_for_release(
        monkeypatch, tmp_path, "v1.1.0", profile_ids
    )
    synced_rollback = await registry_rollback.sync_profiles_to_db(session_factory)
    assert synced_rollback == synced_v110
    rows = await _rows_by_profile(session_factory)
    for profile_id in profile_ids:
        assert len(rows[profile_id]) == 2

    # Git-pin mode preserves the tamper conflict: the git digest differs
    # from the release row occupying (profile_id, git revision).
    monkeypatch.delenv("RED2PR_RELEASE_MANIFEST")
    git_registry = RunnerProfileRegistry()
    with pytest.raises(ConflictError) as excinfo:
        await git_registry.sync_profiles_to_db(session_factory)
    assert excinfo.value.code == "profile_revision_digest_conflict"
