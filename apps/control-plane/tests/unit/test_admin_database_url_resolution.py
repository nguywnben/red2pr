"""PAND-24: --migrate admin URL resolves FILE first, env fallback, fail closed."""

from __future__ import annotations

from pathlib import Path

import pytest

from red2pr_control.runtime import _resolve_admin_database_url


def test_file_takes_precedence_over_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    secret = tmp_path / "admin_url"
    secret.write_text("postgresql+psycopg://red2pr:file-secret@database:5432/red2pr\n")
    monkeypatch.setenv("RED2PR_ADMIN_DATABASE_URL_FILE", str(secret))
    monkeypatch.setenv("RED2PR_ADMIN_DATABASE_URL", "postgresql+psycopg://env-wins@db/red2pr")
    assert _resolve_admin_database_url().endswith("@database:5432/red2pr")


def test_env_fallback_when_file_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RED2PR_ADMIN_DATABASE_URL_FILE", raising=False)
    monkeypatch.setenv("RED2PR_ADMIN_DATABASE_URL", "postgresql+psycopg://env-only@db/red2pr")
    assert "@db/red2pr" in _resolve_admin_database_url()


def test_missing_everywhere_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RED2PR_ADMIN_DATABASE_URL_FILE", raising=False)
    monkeypatch.delenv("RED2PR_ADMIN_DATABASE_URL", raising=False)
    with pytest.raises(RuntimeError, match="RED2PR_ADMIN_DATABASE_URL_FILE"):
        _resolve_admin_database_url()


def test_empty_file_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    secret = tmp_path / "admin_url"
    secret.write_text("\n")
    monkeypatch.setenv("RED2PR_ADMIN_DATABASE_URL_FILE", str(secret))
    monkeypatch.setenv("RED2PR_ADMIN_DATABASE_URL", "postgresql+psycopg://env-only@db/red2pr")
    with pytest.raises(RuntimeError, match="is empty"):
        _resolve_admin_database_url()


def test_unreadable_file_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("RED2PR_ADMIN_DATABASE_URL_FILE", str(tmp_path / "missing"))
    monkeypatch.setenv("RED2PR_ADMIN_DATABASE_URL", "postgresql+psycopg://env-only@db/red2pr")
    with pytest.raises(OSError):
        _resolve_admin_database_url()
