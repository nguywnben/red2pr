"""Shared disposable-PostgreSQL fixtures for C4b dress rehearsals.

Mirrors the lab-database pattern from the W-10/OIDC integration
suite: a module-scoped pgserver, downgraded to base and re-upgraded
to head per test so each dress walk starts from a pristine schema.
"""

from __future__ import annotations

import os
import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse, urlunparse

import pgserver
import pytest

from red2pr_control.db.engine import run_alembic_downgrade, run_alembic_upgrade

APP_ROLE = "red2pr_app"


@dataclass(frozen=True)
class LabDatabase:
    admin_url: str
    app_url: str
    app_role_password: str


def _lab_database_urls(parsed: Any, admin_url: str) -> LabDatabase:
    role_password = secrets.token_urlsafe(32)
    host = parsed.hostname or "127.0.0.1"
    port = f":{parsed.port}" if parsed.port else ""
    app_url = urlunparse(
        (
            "postgresql+psycopg",
            f"{APP_ROLE}:{role_password}@{host}{port}",
            parsed.path or "/postgres",
            parsed.params,
            parsed.query,
            parsed.fragment,
        )
    )
    return LabDatabase(admin_url, app_url, role_password)


@pytest.fixture(scope="module")
def lab_database(tmp_path_factory: pytest.TempPathFactory) -> Iterator[LabDatabase]:
    external_admin = os.environ.get("RED2PR_TEST_ADMIN_DATABASE_URL")
    if external_admin:
        parsed = urlparse(external_admin)
        yield _lab_database_urls(parsed, external_admin)
        return
    directory = str(tmp_path_factory.mktemp("red2pr_c4b_pg16_"))
    with pgserver.get_server(directory, cleanup_mode="delete") as server:
        parsed = urlparse(server.get_uri())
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
        yield _lab_database_urls(parsed, admin_url)


@pytest.fixture
def migrated_database(lab_database: LabDatabase) -> Iterator[LabDatabase]:
    run_alembic_downgrade(lab_database.admin_url, "base", app_role_name=APP_ROLE)
    run_alembic_upgrade(
        lab_database.admin_url,
        "head",
        app_role_name=APP_ROLE,
        app_role_password=lab_database.app_role_password,
    )
    yield lab_database
