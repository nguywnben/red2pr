"""PAND-39 (S6A, ADR-056): dual-role resolution + fail-closed RLS gate defaults."""

from __future__ import annotations

from pathlib import Path

import pytest

from red2pr_control.operations.backup_restore import _resolve_backup_admin_database_url
from red2pr_control.runtime import (
    _non_bypassrls_enforced,
    _resolve_app_role_password,
    _resolve_redis_url,
)


def test_non_bypassrls_gate_is_fail_closed_by_default_outside_dev_test(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RED2PR_ENFORCE_NON_BYPASSRLS", raising=False)
    monkeypatch.delenv("RED2PR_ENV", raising=False)
    assert _non_bypassrls_enforced() is True
    monkeypatch.setenv("RED2PR_ENV", "production")
    assert _non_bypassrls_enforced() is True


def test_non_bypassrls_gate_dev_test_exemption_and_explicit_overrides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RED2PR_ENFORCE_NON_BYPASSRLS", raising=False)
    for dev_env in ("test", "dev", "local"):
        monkeypatch.setenv("RED2PR_ENV", dev_env)
        assert _non_bypassrls_enforced() is False, dev_env
        # Explicit truthy wins even in dev/test.
        monkeypatch.setenv("RED2PR_ENFORCE_NON_BYPASSRLS", "1")
        assert _non_bypassrls_enforced() is True, dev_env
        monkeypatch.delenv("RED2PR_ENFORCE_NON_BYPASSRLS", raising=False)
    # Explicit opt-out wins in production-like envs.
    monkeypatch.setenv("RED2PR_ENV", "production")
    for disabled in ("0", "false", "no", "off"):
        monkeypatch.setenv("RED2PR_ENFORCE_NON_BYPASSRLS", disabled)
        assert _non_bypassrls_enforced() is False, disabled


def test_redis_url_file_takes_precedence_over_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = tmp_path / "redis_url"
    secret.write_text("redis://:file-pw@redis:6379/0\n", encoding="utf-8")
    monkeypatch.setenv("RED2PR_REDIS_URL_FILE", str(secret))
    monkeypatch.setenv("RED2PR_REDIS_URL", "redis://env-pw@redis:6379/0")
    assert _resolve_redis_url() == "redis://:file-pw@redis:6379/0"


def test_redis_url_env_fallback_and_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RED2PR_REDIS_URL_FILE", raising=False)
    monkeypatch.setenv("RED2PR_REDIS_URL", "redis://env-only@redis:6379/0")
    assert _resolve_redis_url() == "redis://env-only@redis:6379/0"
    monkeypatch.delenv("RED2PR_REDIS_URL", raising=False)
    assert _resolve_redis_url() is None


def test_redis_url_missing_or_empty_file_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("RED2PR_REDIS_URL_FILE", str(tmp_path / "missing"))
    with pytest.raises(RuntimeError, match="RED2PR_REDIS_URL_FILE"):
        _resolve_redis_url()
    empty = tmp_path / "redis_url"
    empty.write_text("\n", encoding="utf-8")
    monkeypatch.setenv("RED2PR_REDIS_URL_FILE", str(empty))
    with pytest.raises(RuntimeError, match="is empty"):
        _resolve_redis_url()


def test_app_role_password_file_precedence_and_fallbacks(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = tmp_path / "app_pw"
    secret.write_text("file-app-pw\n", encoding="utf-8")
    monkeypatch.setenv("RED2PR_APP_DB_PASSWORD_FILE", str(secret))
    monkeypatch.setenv("RED2PR_APP_DB_PASSWORD", "env-app-pw")
    assert _resolve_app_role_password() == "file-app-pw"
    monkeypatch.delenv("RED2PR_APP_DB_PASSWORD_FILE", raising=False)
    assert _resolve_app_role_password() == "env-app-pw"
    monkeypatch.delenv("RED2PR_APP_DB_PASSWORD", raising=False)
    assert _resolve_app_role_password() is None


def test_app_role_password_empty_file_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = tmp_path / "app_pw"
    secret.write_text("", encoding="utf-8")
    monkeypatch.setenv("RED2PR_APP_DB_PASSWORD_FILE", str(secret))
    with pytest.raises(RuntimeError, match="RED2PR_APP_DB_PASSWORD_FILE is empty"):
        _resolve_app_role_password()


def test_app_role_password_missing_file_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("RED2PR_APP_DB_PASSWORD_FILE", str(tmp_path / "missing"))
    with pytest.raises(RuntimeError, match="RED2PR_APP_DB_PASSWORD_FILE could not be read"):
        _resolve_app_role_password()


def test_backup_admin_url_file_precedence_and_fallbacks(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = tmp_path / "admin_url"
    secret.write_text("postgresql+psycopg://red2pr_admin:file-pw@database:5432/red2pr\n")
    monkeypatch.setenv("RED2PR_ADMIN_DATABASE_URL_FILE", str(secret))
    monkeypatch.setenv("RED2PR_ADMIN_DATABASE_URL", "postgresql+psycopg://env@db/red2pr")
    assert "red2pr_admin:file-pw@" in _resolve_backup_admin_database_url()
    monkeypatch.delenv("RED2PR_ADMIN_DATABASE_URL_FILE", raising=False)
    assert _resolve_backup_admin_database_url() == "postgresql+psycopg://env@db/red2pr"
    monkeypatch.delenv("RED2PR_ADMIN_DATABASE_URL", raising=False)
    assert _resolve_backup_admin_database_url() == ""


def test_backup_admin_url_bad_file_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("RED2PR_ADMIN_DATABASE_URL_FILE", str(tmp_path / "missing"))
    with pytest.raises(RuntimeError, match="backup_database_or_directory_not_configured"):
        _resolve_backup_admin_database_url()
    empty = tmp_path / "admin_url"
    empty.write_text("", encoding="utf-8")
    monkeypatch.setenv("RED2PR_ADMIN_DATABASE_URL_FILE", str(empty))
    with pytest.raises(RuntimeError, match="backup_database_or_directory_not_configured"):
        _resolve_backup_admin_database_url()
