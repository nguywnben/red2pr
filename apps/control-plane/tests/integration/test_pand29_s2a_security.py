"""PAND-29 (S2A) PostgreSQL 16 negative security evidence.

CSRF on report-export creation, notification destination owner filtering,
workspace-token instance-route denial, admin-token repository grants,
Telegram confirm-intent TOCTOU single execution, OIDC local-admin anchor,
NFR-05 per-user rate limiting, and 0026 migration reversibility.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any, Protocol, cast

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from py_contracts.primitives import new_uuid7
from red2pr_control.db.base import (
    AuthRateLimitModel,
    ConsentModel,
    MembershipModel,
    NotificationDestinationModel,
    OidcMembershipGrantModel,
    OidcProviderModel,
    RepositoryModel,
    TelegramLinkChallengeModel,
    TelegramLinkModel,
    UserModel,
)
from red2pr_control.db.engine import (
    create_admin_engine,
    create_session_factory,
    run_alembic_downgrade,
    run_alembic_upgrade,
)
from red2pr_control.db.rls import instance_rls_session, workspace_rls_session
from red2pr_control.iam.passwords import hash_password
from red2pr_control.notifications.telegram.adapter import TelegramApiResult
from red2pr_control.notifications.telegram.commands import TelegramBotSettings
from red2pr_control.notifications.telegram.poller import TelegramBotService
from red2pr_control.notifications.telegram.router import _token_hash

_SUPPORT_PATH = Path(__file__).with_name("test_agents_and_state_machine.py")
_SPEC = importlib.util.spec_from_file_location("red2pr_pand29_test_support", _SUPPORT_PATH)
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


class _BotApi:
    async def call(
        self, method: str, payload: dict[str, object], **_kwargs: object
    ) -> TelegramApiResult:
        return TelegramApiResult(
            ok=True, result={"message_id": 7} if method == "sendMessage" else True
        )

    async def aclose(self) -> None:
        return None


def _telegram_settings() -> TelegramBotSettings:
    return TelegramBotSettings(
        bot_id="primary",
        username="red2pr_test_bot",
        mode="webhook",
        public_base_url="https://red2pr.example.invalid",
        token="12345:" + "A" * 32,
        webhook_secret="B" * 40,
    )


async def _seed_workspace_member(
    harness: Any, *, workspace_id: str, owner_id: str, clock: Any, role: str = "viewer"
) -> str:
    user_id = new_uuid7(now=clock())
    async with instance_rls_session(harness.app_factory, mode="instance_admin") as db:
        db.add(
            UserModel(
                id=user_id,
                username=f"pand29-user-{user_id[-8:]}",
                email=None,
                display_name="PAND-29 second member",
                password_hash=hash_password("test-only-password-not-used"),
                is_instance_owner=False,
                status="active",
                mfa_enabled=False,
                grant_epoch=1,
                version=1,
                created_at=clock(),
                updated_at=clock(),
            )
        )
    async with workspace_rls_session(harness.app_factory, workspace_id=workspace_id) as db:
        db.add(
            MembershipModel(
                id=new_uuid7(now=clock()),
                workspace_id=workspace_id,
                user_id=user_id,
                role=role,
                invited_by_user_id=owner_id,
                version=1,
                created_at=clock(),
                updated_at=clock(),
            )
        )
    return user_id


def _harness(migrated_db: PgTestUrls, clock: Any, store_dir: Path) -> Any:
    return _SUPPORT._build_u17_harness(migrated_db.app_url, clock=clock, store_dir=store_dir)


@pytest.mark.asyncio
async def test_export_creation_requires_csrf(migrated_db: PgTestUrls, tmp_path: Path) -> None:
    clock = ManualClock()
    harness = _harness(migrated_db, clock, tmp_path / "s2a-export")
    try:
        client, csrf, _owner, _ws_id, _repo = await _SUPPORT._bootstrap_workspace_and_repo(
            harness, clock=clock, ws_slug="pand29-export"
        )
        body = {
            "kind": "proof_summary",
            "format": "csv",
            "range_start": (clock() - timedelta(days=1)).isoformat(),
            "range_end": clock().isoformat(),
            "filters": {},
        }
        idem = {"Idempotency-Key": new_uuid7(now=clock())}
        missing = await client.post(
            "/api/v1/workspaces/pand29-export/exports",
            headers={**idem, "Origin": PUBLIC_BASE_URL},
            json=body,
        )
        assert missing.status_code == 403, missing.text
        ok = await client.post(
            "/api/v1/workspaces/pand29-export/exports",
            headers=_SUPPORT._csrf_headers(csrf, extra=idem),
            json=body,
        )
        assert ok.status_code == 201, ok.text
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_destination_list_hides_other_users_private_destinations(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _harness(migrated_db, clock, tmp_path / "s2a-destinations")
    try:
        client, _csrf, owner_id, workspace_id, _repo = await _SUPPORT._bootstrap_workspace_and_repo(
            harness, clock=clock, ws_slug="pand29-destinations"
        )
        other_id = await _seed_workspace_member(
            harness, workspace_id=workspace_id, owner_id=owner_id, clock=clock
        )
        consent_id = new_uuid7(now=clock())
        now = clock()
        ids = {
            "workspace": new_uuid7(now=now),
            "owner": new_uuid7(now=now),
            "other": new_uuid7(now=now),
        }
        async with workspace_rls_session(harness.app_factory, workspace_id=workspace_id) as db:
            db.add(
                ConsentModel(
                    id=consent_id,
                    purpose="notification",
                    scope="workspace",
                    workspace_id=workspace_id,
                    repository_id=None,
                    destination="https://hooks.example.invalid/pand29",
                    data_classes_json=["workspace_internal"],
                    granted_by_user_id=owner_id,
                    granted_at=now,
                    revoked_by_user_id=None,
                    revoked_at=None,
                    revoke_reason=None,
                    policy_version=1,
                    version=1,
                    created_at=now,
                    updated_at=now,
                )
            )
            for key, (user_id, scope) in {
                "workspace": (None, "workspace"),
                "owner": (owner_id, "user"),
                "other": (other_id, "user"),
            }.items():
                db.add(
                    NotificationDestinationModel(
                        id=ids[key],
                        workspace_id=workspace_id,
                        user_id=user_id,
                        channel="webhook",
                        scope=scope,
                        address=f"https://hooks.example.invalid/{key}",
                        secret_ref=None,
                        consent_id=consent_id,
                        status="ready",
                        verified_at=now,
                        version=1,
                        created_at=now,
                        updated_at=now,
                    )
                )
        listed = await client.get(
            "/api/v1/workspaces/pand29-destinations/notification-destinations"
        )
        assert listed.status_code == 200, listed.text
        visible_ids = {item["id"] for item in listed.json()["items"]}
        assert visible_ids == {ids["workspace"], ids["owner"]}
        assert ids["other"] not in visible_ids
        own_destination = await client.get(
            f"/api/v1/workspaces/pand29-destinations/notification-destinations/{ids['owner']}"
        )
        assert own_destination.status_code == 200, own_destination.text
        assert own_destination.json()["id"] == ids["owner"]
        other_destination = await client.get(
            f"/api/v1/workspaces/pand29-destinations/notification-destinations/{ids['other']}"
        )
        assert other_destination.status_code == 404
        assert other_destination.json()["code"] == "notification_destination_not_found"
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_api_token_instance_route_denial_and_admin_repo_grants(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _harness(migrated_db, clock, tmp_path / "s2a-tokens")
    try:
        client, csrf, _owner, workspace_id, repo_id = await _SUPPORT._bootstrap_workspace_and_repo(
            harness, clock=clock, ws_slug="pand29-tokens"
        )
        (
            ci_run_id,
            _ci_job_id,
            _artifact_id,
            _fingerprint,
        ) = await _SUPPORT._seed_ci_run_job_and_log_artifact(
            harness,
            workspace_id=workspace_id,
            repository_id=repo_id,
            head_sha="a" * 40,
            job_name="pytest",
            ci_failure_log="FAILED tests/test_example.py::test_case - AssertionError",
            now=clock(),
        )
        repair_id, _budget_id = await _SUPPORT._create_repair_session_with_budget(
            harness,
            workspace_id=workspace_id,
            repository_id=repo_id,
            ci_run_id=ci_run_id,
            base_sha="a" * 40,
            semantic_key="pand29-admin-token-repair",
            now=clock(),
        )

        async def mint(repository_ids: list[str]) -> str:
            resp = await client.post(
                "/api/v1/workspaces/pand29-tokens/api-tokens",
                headers=_SUPPORT._csrf_headers(csrf),
                json={
                    "name": "pand29-probe",
                    "scopes": ["notifications:read", "repairs:read"],
                    "repository_ids": repository_ids,
                    "expires_at": (clock() + timedelta(days=30)).isoformat(),
                },
            )
            assert resp.status_code == 201, resp.text
            return str(resp.json()["token"])

        workspace_token = await mint([])
        async with httpx.AsyncClient(
            transport=harness.transport,
            base_url=PUBLIC_BASE_URL,
            headers={"Authorization": f"Bearer {workspace_token}"},
        ) as api_client:
            listed = await api_client.get("/api/v1/workspaces")
            assert listed.status_code == 403, listed.text
            assert listed.json()["code"] == "api_token_endpoint_denied"
            created = await api_client.post(
                "/api/v1/workspaces", json={"name": "Nope", "slug": "pand29-nope"}
            )
            assert created.status_code == 403, created.text
            accepted = await api_client.post("/api/v1/invitations/accept", json={"token": "x" * 32})
            assert accepted.status_code == 403, accepted.text
            assert accepted.json()["code"] == "api_token_endpoint_denied"
            destinations = await api_client.get(
                "/api/v1/workspaces/pand29-tokens/notification-destinations"
            )
            assert destinations.status_code == 200, destinations.text
            empty_repairs = await api_client.get("/api/v1/workspaces/pand29-tokens/repairs")
            assert empty_repairs.status_code == 200, empty_repairs.text
            assert empty_repairs.json()["items"] == []

        scoped_token = await mint([repo_id])
        async with httpx.AsyncClient(
            transport=harness.transport,
            base_url=PUBLIC_BASE_URL,
            headers={"Authorization": f"Bearer {scoped_token}"},
        ) as api_client:
            repairs = await api_client.get("/api/v1/workspaces/pand29-tokens/repairs")
            assert repairs.status_code == 200, repairs.text
            repair_ids = {item["id"] for item in repairs.json()["items"]}
            assert repair_id in repair_ids
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_telegram_confirm_intent_concurrent_execution_is_single(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _harness(migrated_db, clock, tmp_path / "s2a-telegram")
    try:
        service = TelegramBotService(
            settings=_telegram_settings(),
            session_factory=harness.app_factory,
            api=cast(Any, _BotApi()),
            clock=clock,
        )
        harness.api_app.state.telegram_bot_service = service
        (
            client,
            csrf,
            owner_id,
            workspace_id,
            repo_id,
        ) = await _SUPPORT._bootstrap_workspace_and_repo(
            harness, clock=clock, ws_slug="pand29-telegram"
        )
        now = clock()
        raw_token = "pand29-intent-token-" + "a" * 24
        async with instance_rls_session(harness.app_factory, mode="instance_admin") as db:
            db.add(
                TelegramLinkModel(
                    id=new_uuid7(now=now),
                    bot_id="primary",
                    user_id=owner_id,
                    telegram_user_id="90210",
                    private_chat_id="90210",
                    linked_at=now,
                    revoked_at=None,
                    version=1,
                )
            )
        challenge_id = new_uuid7(now=now)
        async with instance_rls_session(harness.app_factory, mode="instance_admin") as db:
            db.add(
                TelegramLinkChallengeModel(
                    id=challenge_id,
                    bot_id="primary",
                    user_id=owner_id,
                    token_hash=_token_hash(raw_token),
                    scope="action",
                    workspace_id=workspace_id,
                    action="pause",
                    target_id=repo_id,
                    used_at=None,
                    result_json=None,
                    created_at=now,
                    expires_at=now + timedelta(minutes=10),
                )
            )
        from red2pr_control.repositories.router import (
            _resolve_repository_catalog_service,
        )

        class _FakeRequest:
            app = harness.api_app

        catalog = _resolve_repository_catalog_service(cast(Any, _FakeRequest()))
        original_update = catalog.update_repository
        entered = asyncio.Event()
        release = asyncio.Event()
        update_calls: list[str] = []

        async def gated_update(*args: Any, **kwargs: Any) -> Any:
            update_calls.append("call")
            entered.set()
            await release.wait()
            return await original_update(*args, **kwargs)

        catalog.update_repository = gated_update  # type: ignore[method-assign]
        base_headers = _SUPPORT._csrf_headers(csrf)

        async def confirm(idem_key: str) -> httpx.Response:
            return cast(
                httpx.Response,
                await client.post(
                    "/api/v1/me/telegram-intents/confirm",
                    headers={**base_headers, "Idempotency-Key": idem_key},
                    json={"token": raw_token, "confirmed": True},
                ),
            )

        async with workspace_rls_session(harness.app_factory, workspace_id=workspace_id) as db:
            seeded_repo = await db.scalar(
                select(RepositoryModel).where(RepositoryModel.id == repo_id)
            )
            assert seeded_repo is not None
            initial_version = seeded_repo.version
        first = asyncio.create_task(confirm("pand29-confirm-a"))
        await asyncio.wait_for(entered.wait(), timeout=10)
        second = asyncio.create_task(confirm("pand29-confirm-b"))
        try:
            second_resp = await asyncio.wait_for(second, timeout=10)
            assert second_resp.status_code == 409, second_resp.text
            assert second_resp.json()["code"] in {
                "idempotency_mismatch",
                "telegram_intent_in_progress",
            }
        finally:
            release.set()
        first_resp = await asyncio.wait_for(first, timeout=10)
        assert first_resp.status_code == 200, first_resp.text
        assert len(update_calls) == 1
        async with workspace_rls_session(harness.app_factory, workspace_id=workspace_id) as db:
            repo = await db.scalar(select(RepositoryModel).where(RepositoryModel.id == repo_id))
            assert repo is not None
            assert repo.paused is True
            assert repo.version == initial_version + 1
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_oidc_admin_group_mapping_requires_local_admin_anchor(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _harness(migrated_db, clock, tmp_path / "s2a-oidc")
    from red2pr_control.secrets.broker import SecretBrokerOidcAdapter

    harness.api_app.state.oidc_secret_broker = SecretBrokerOidcAdapter(harness.secret_broker)
    try:
        client, csrf, owner_id, workspace_id, _repo = await _SUPPORT._bootstrap_workspace_and_repo(
            harness, clock=clock, ws_slug="pand29-oidc"
        )
        now = clock()
        async with instance_rls_session(harness.app_factory, mode="instance_admin") as db:
            db.add(
                OidcProviderModel(
                    id="pand29-idp",
                    issuer="https://idp.example.invalid",
                    client_id="pand29-client",
                    client_secret_ref="oidc-client-pand29",
                    authorization_endpoint="https://idp.example.invalid/authorize",
                    token_endpoint="https://idp.example.invalid/token",
                    jwks_uri="https://idp.example.invalid/jwks",
                    scopes_json=["openid", "email", "profile"],
                    status="enabled",
                    probed_at=now,
                    created_at=now,
                    updated_at=now,
                )
            )
        async with workspace_rls_session(harness.app_factory, workspace_id=workspace_id) as db:
            membership = await db.scalar(
                select(MembershipModel).where(
                    MembershipModel.workspace_id == workspace_id,
                    MembershipModel.user_id == owner_id,
                )
            )
            assert membership is not None
            db.add(
                OidcMembershipGrantModel(
                    id=new_uuid7(now=now),
                    workspace_id=workspace_id,
                    provider_id="pand29-idp",
                    user_id=owner_id,
                    membership_id=membership.id,
                    group_name="idp-admins",
                    granted_role="admin",
                    membership_version=membership.version,
                )
            )
        denied = await client.post(
            "/api/v1/workspaces/pand29-oidc/oidc-mappings",
            headers=_SUPPORT._csrf_headers(csrf),
            json={
                "provider_id": "pand29-idp",
                "group_name": "idp-admins",
                "role": "admin",
                "enabled": True,
            },
        )
        assert denied.status_code == 409, denied.text
        assert denied.json()["code"] == "last_admin"
        allowed = await client.post(
            "/api/v1/workspaces/pand29-oidc/oidc-mappings",
            headers=_SUPPORT._csrf_headers(csrf),
            json={
                "provider_id": "pand29-idp",
                "group_name": "idp-viewers",
                "role": "viewer",
                "enabled": True,
            },
        )
        assert allowed.status_code == 200, allowed.text
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_nfr05_mutation_rate_limit_returns_429_with_retry_after(
    migrated_db: PgTestUrls, tmp_path: Path
) -> None:
    clock = ManualClock()
    harness = _harness(migrated_db, clock, tmp_path / "s2a-ratelimit")
    try:
        client, csrf, _owner, _ws_id, _repo = await _SUPPORT._bootstrap_workspace_and_repo(
            harness, clock=clock, ws_slug="pand29-ratelimit"
        )
        current_csrf = csrf
        blocked_status: int | None = None
        retry_after: str | None = None
        for _attempt in range(40):
            resp = await client.post(
                "/api/v1/auth/step-up",
                headers=_SUPPORT._csrf_headers(current_csrf),
                json={"password": _SUPPORT.OWNER_CREDENTIAL},
            )
            if resp.status_code == 429:
                blocked_status = resp.status_code
                retry_after = resp.headers.get("retry-after")
                break
            assert resp.status_code == 200, resp.text
            current_csrf = str(resp.json().get("csrf_token") or current_csrf)
        assert blocked_status == 429
        assert retry_after is not None and int(retry_after) >= 1
        read_resp = await client.get("/api/v1/me")
        assert read_resp.status_code == 200, read_resp.text
        clock.advance(seconds=61)
        after_window = await client.post(
            "/api/v1/auth/step-up",
            headers=_SUPPORT._csrf_headers(current_csrf),
            json={"password": _SUPPORT.OWNER_CREDENTIAL},
        )
        assert after_window.status_code == 200, after_window.text
        async with instance_rls_session(harness.app_factory, mode="instance_only") as db:
            remaining = (
                await db.scalars(
                    select(AuthRateLimitModel).where(
                        AuthRateLimitModel.action == "api_mutate",
                        AuthRateLimitModel.bucket_key == f"api_mutate:{_owner}",
                    )
                )
            ).all()
            assert len(remaining) == 1
    finally:
        await harness.app_engine.dispose()


@pytest.mark.asyncio
async def test_migration_0026_rate_limit_actions_reversible(
    migrated_db: PgTestUrls,
) -> None:
    admin_engine = create_admin_engine(migrated_db.admin_url)
    factory = create_session_factory(admin_engine)
    try:
        run_alembic_downgrade(migrated_db.admin_url, "0025_fleet_attestation_and_mcp")
        async with factory() as db, db.begin():
            with pytest.raises(IntegrityError):
                await db.execute(
                    text(
                        "INSERT INTO public.auth_rate_limits "
                        "(id, action, bucket_key, attempted_at, expires_at) VALUES "
                        "(:id, 'api_mutate', 'pand29-test', now(), now() + interval '1 minute')"
                    ),
                    {"id": new_uuid7()},
                )
        run_alembic_upgrade(migrated_db.admin_url, "head")
        async with factory() as db, db.begin():
            await db.execute(
                text(
                    "INSERT INTO public.auth_rate_limits "
                    "(id, action, bucket_key, attempted_at, expires_at) VALUES "
                    "(:id, 'api_mutate', 'pand29-test', now(), now() + interval '1 minute')"
                ),
                {"id": new_uuid7()},
            )
            await db.execute(
                text("DELETE FROM public.auth_rate_limits WHERE bucket_key = 'pand29-test'")
            )
    finally:
        await admin_engine.dispose()
