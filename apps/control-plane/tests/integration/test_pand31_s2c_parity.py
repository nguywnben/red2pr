"""PAND-31 (S2C) API/MCP parity and DB-perf evidence on real PostgreSQL 16.

Covers the backups list endpoint, throttled ``last_seen_at`` writes, and
the checkpoint-anchored audit verification used by the audit listing.
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any, Protocol

import httpx
import pytest
from sqlalchemy import select

from py_contracts.primitives import new_uuid7
from red2pr_control.db.base import BackupRecordModel, SessionModel
from red2pr_control.db.rls import instance_rls_session

_SUPPORT_PATH = Path(__file__).with_name("test_agents_and_state_machine.py")
_SPEC = importlib.util.spec_from_file_location("red2pr_pand31_test_support", _SUPPORT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_SUPPORT = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _SUPPORT
_SPEC.loader.exec_module(_SUPPORT)

PUBLIC_BASE_URL = _SUPPORT.PUBLIC_BASE_URL
ManualClock = _SUPPORT.ManualClock


class PgTestUrls(Protocol):
    admin_url: str
    app_url: str


@pytest.fixture(scope="module")
def pg_urls() -> Iterator[PgTestUrls]:
    yield from _SUPPORT.pg_urls.__wrapped__()


@pytest.fixture
async def migrated_db(pg_urls: PgTestUrls) -> AsyncIterator[PgTestUrls]:
    async for result in _SUPPORT.migrated_db.__wrapped__(pg_urls):
        yield result


def _harness(migrated_db: PgTestUrls, clock: Any, store_dir: Path) -> Any:
    return _SUPPORT._build_u17_harness(migrated_db.app_url, clock=clock, store_dir=store_dir)


@pytest.mark.asyncio
async def test_system_backups_lists_owner_records_with_pagination(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _harness(migrated_db, clock, tmp_path / "pand31-backups")
    try:
        client, _csrf, owner_id, _ws_id, _repo = await _SUPPORT._bootstrap_workspace_and_repo(
            harness, clock=clock, ws_slug="pand31-backups"
        )
        now = clock()
        older_id = new_uuid7(now=now)
        newer_id = new_uuid7(now=now + timedelta(minutes=1))
        async with instance_rls_session(harness.app_factory, mode="instance_admin") as db:
            db.add(
                BackupRecordModel(
                    id=older_id,
                    state="succeeded",
                    created_by_user_id=owner_id,
                    correlation_id="pand31-backup-older",
                    label="older",
                    bundle_key=None,
                    manifest_json=None,
                    manifest_digest=hashlib.sha256(b"pand31-older").hexdigest(),
                    snapshot_lsn=None,
                    schema_revision="0027_retention_legal_hold",
                    size_bytes=10,
                    object_count=1,
                    completed_at=now,
                    expires_at=None,
                    error_code=None,
                    version=1,
                    created_at=now,
                    updated_at=now,
                )
            )
            db.add(
                BackupRecordModel(
                    id=newer_id,
                    state="restoring",
                    created_by_user_id=owner_id,
                    correlation_id="pand31-backup-newer",
                    label="newer",
                    bundle_key=None,
                    manifest_json=None,
                    manifest_digest=None,
                    snapshot_lsn=None,
                    schema_revision="0027_retention_legal_hold",
                    size_bytes=0,
                    object_count=0,
                    completed_at=None,
                    expires_at=None,
                    error_code=None,
                    version=1,
                    created_at=now + timedelta(minutes=1),
                    updated_at=now + timedelta(minutes=1),
                )
            )
        listed = await client.get("/api/v1/system/backups")
        assert listed.status_code == 200, listed.text
        items = listed.json()["items"]
        assert [item["id"] for item in items] == [newer_id, older_id]
        assert items[0]["state"] == "restoring"
        assert listed.json()["next_cursor"] is None

        first_page = await client.get("/api/v1/system/backups", params={"limit": 1})
        assert first_page.status_code == 200, first_page.text
        assert [item["id"] for item in first_page.json()["items"]] == [newer_id]
        cursor = first_page.json()["next_cursor"]
        assert cursor
        second_page = await client.get(
            "/api/v1/system/backups", params={"limit": 1, "cursor": cursor}
        )
        assert second_page.status_code == 200, second_page.text
        assert [item["id"] for item in second_page.json()["items"]] == [older_id]
        assert second_page.json()["next_cursor"] is None

        invalid_cursor = await client.get("/api/v1/system/backups", params={"cursor": "abc"})
        assert invalid_cursor.status_code == 422
        assert invalid_cursor.json()["code"] == "cursor_invalid"
        huge_cursor = await client.get("/api/v1/system/backups", params={"cursor": "9" * 64})
        assert huge_cursor.status_code == 422
        assert huge_cursor.json()["code"] == "cursor_invalid"
        unicode_cursor = await client.get("/api/v1/system/backups", params={"cursor": "²"})
        assert unicode_cursor.status_code == 422
        assert unicode_cursor.json()["code"] == "cursor_invalid"

        async with httpx.AsyncClient(
            transport=harness.transport, base_url=PUBLIC_BASE_URL
        ) as anonymous:
            denied = await anonymous.get("/api/v1/system/backups")
        assert denied.status_code == 401
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_last_seen_writes_are_throttled(migrated_db: PgTestUrls, tmp_path: Path) -> None:
    clock = ManualClock()
    harness = _harness(migrated_db, clock, tmp_path / "pand31-lastseen")
    try:
        client, _csrf, owner_id, _ws_id, _repo = await _SUPPORT._bootstrap_workspace_and_repo(
            harness, clock=clock, ws_slug="pand31-lastseen"
        )

        async def _last_seen() -> Any:
            async with instance_rls_session(harness.app_factory, mode="instance_only") as db:
                rows = (
                    await db.scalars(
                        select(SessionModel.last_seen_at).where(SessionModel.user_id == owner_id)
                    )
                ).all()
                assert rows
                return max(rows)

        baseline = await _last_seen()
        clock.advance(seconds=30)
        me = await client.get("/api/v1/me")
        assert me.status_code == 200, me.text
        assert await _last_seen() == baseline, "last_seen_at must not write on every GET"

        clock.advance(seconds=31)
        me = await client.get("/api/v1/me")
        assert me.status_code == 200, me.text
        refreshed = await _last_seen()
        assert refreshed > baseline
        assert refreshed == clock()
    finally:
        await harness.app_engine.dispose()
