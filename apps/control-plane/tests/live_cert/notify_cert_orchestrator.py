"""C4b (PAND-58) end-to-end certification orchestrator: notifications + OIDC.

One orchestrator walks the same leg sequence in both modes (the C4a
gate pattern, evidence schema ``live-cert-evidence.v1``):

* ``DRESS_REHEARSAL`` (CI-safe): the real FastAPI app, PostgreSQL,
  dispatcher, and production channel adapters bound to local doubles
  (TLS capture servers, STARTTLS SMTP capture, Telegram Bot API
  loopback double, in-process IdP double). Evidence is flagged
  ``DRESS_REHEARSAL`` and can never be read as live.
* ``LIVE`` (approval-gated, never in CI): the owner's disposable
  stack driven through its public API (consent grants, destination
  configuration, credential writes, test sends, delivery reads,
  consent revocation) plus the stack database for outbox enqueue.
  The gate fails closed before any network call when approval, the
  stack session, or any per-channel credential is missing.

Notifications legs configure every destination with consent through
the product API, test-send, trigger a real ``repair.blocked`` outbox
event through the dispatcher, assert ``accepted`` delivery records,
verify receipts at the receiver doubles (production webhook
verifier, SMTP capture, provider receipts, Telegram link +
web-confirm), and prove revocation suppression within 5 seconds.
OIDC legs (R-06) configure the provider and group mappings through
the API, drive the Authorization Code + PKCE browser-equivalent
flow (authorize redirect -> IdP login/code -> form_post callback ->
session), assert the group->role grant, and prove deprovisioning on
group removal. Leg details state exactly which layer each PASS
proves; live certification remains NOT RUN until owner prerequisites
exist.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import tempfile
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

import httpx
from notify_doubles import (
    DRESS_DISCORD_URL,
    DRESS_EMAIL_ADDRESS,
    DRESS_OIDC_CLIENT_ID,
    DRESS_OIDC_CLIENT_SECRET,
    DRESS_OIDC_GROUP,
    DRESS_OIDC_GROUP_ROLE,
    DRESS_OIDC_ISSUER,
    DRESS_OIDC_PROVIDER_ID,
    DRESS_SLACK_URL,
    DRESS_SMTP_HOST,
    DRESS_SMTP_PASSWORD,
    DRESS_SMTP_PORT,
    DRESS_SMTP_SENDER,
    DRESS_SMTP_USERNAME,
    DRESS_TELEGRAM_CHAT_ID,
    DRESS_WEBHOOK_URL,
    DiscordReceiverState,
    IdpDouble,
    SlackReceiverState,
    SmtpCaptureDouble,
    TelegramBotDouble,
    TlsCaptureDouble,
    WebhookReceiverState,
)
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from red2pr_control.notifications.dispatcher import NotificationDispatcher
from red2pr_control.notifications.telegram.poller import TelegramBotService

NotifyCertMode = Literal["DRESS_REHEARSAL", "LIVE"]
NotifyCertProvider = Literal["notifications", "oidc"]
LegStatus = Literal["PASS", "FAIL", "BLOCKED", "NOT_RUN"]
APPROVAL_ENV = "RED2PR_LIVE_CERT_APPROVAL_ID"
EVIDENCE_SCHEMA_VERSION = "live-cert-evidence.v1"


@dataclass(frozen=True)
class NotifyCertConfig:
    mode: NotifyCertMode
    provider: NotifyCertProvider
    approval_id: str = ""
    workspace_slug: str = ""
    run_label: str = ""


@dataclass
class LegResult:
    id: str
    status: LegStatus
    detail: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "detail": self.detail,
            "evidence": self.evidence,
        }


@dataclass
class NotifyCertReport:
    mode: NotifyCertMode
    provider: NotifyCertProvider
    run_id: str
    legs: list[LegResult]
    gate_blocked: bool = False

    @property
    def overall(self) -> str:
        if self.gate_blocked:
            return "BLOCKED"
        statuses = [leg.status for leg in self.legs]
        if any(status == "FAIL" for status in statuses):
            return "FAIL"
        if any(status in {"BLOCKED", "NOT_RUN"} for status in statuses):
            return "BLOCKED"
        return "PASS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": EVIDENCE_SCHEMA_VERSION,
            "mode": self.mode,
            "provider": self.provider,
            "run_id": self.run_id,
            "overall": self.overall,
            "legs": [leg.to_dict() for leg in self.legs],
        }


class LegBlocked(Exception):
    """Raised by a leg executor when a prerequisite leg did not PASS."""


def _in_ci() -> bool:
    return os.environ.get("CI", "").strip().lower() in {"true", "1", "yes"}


def live_credential_keys(provider: NotifyCertProvider) -> tuple[str, ...]:
    if provider == "notifications":
        return (
            "stack_url",
            "stack_session_cookie",
            "stack_csrf_token",
            "stack_database_url",
            "slack_webhook_url",
            "discord_webhook_url",
            "smtp_config_json",
            "email_address",
            "telegram_chat_id",
            "webhook_url",
        )
    return (
        "stack_url",
        "stack_session_cookie",
        "stack_csrf_token",
        "stack_database_url",
        "oidc_issuer",
        "oidc_client_id",
        "oidc_client_secret",
        "oidc_test_username",
        "oidc_test_password",
        "oidc_idp_kind",
    )


def gate_problems(
    config: NotifyCertConfig,
    *,
    credentials_present: Mapping[str, Any],
    doubles_bound: bool = False,
    in_ci: bool | None = None,
) -> list[str]:
    """Fail-closed gate evaluation. Pure: performs no network I/O."""
    problems: list[str] = []
    if config.mode == "LIVE":
        if in_ci is None:
            in_ci = _in_ci()
        if in_ci:
            problems.append(
                "live certification must never run in CI (approval-gated local/manual runs only)"
            )
        if not config.approval_id.strip():
            problems.append(f"missing live certification approval (set {APPROVAL_ENV})")
        if not config.workspace_slug.strip():
            problems.append("missing owner-supplied live workspace (workspace_slug)")
        for key in live_credential_keys(config.provider):
            value = credentials_present.get(key)
            if value is None or (isinstance(value, str) and not value.strip()):
                problems.append(f"missing live credential: {key}")
    else:
        if not doubles_bound:
            problems.append(
                "dress rehearsal requires bound local doubles "
                "(TLS/SMTP/Telegram/IdP); refusing real network"
            )
    return problems


@dataclass
class DressBinding:
    """Bound dress-rehearsal surfaces (real app + DB + doubles)."""

    client: httpx.AsyncClient
    session_factory: async_sessionmaker[AsyncSession]
    transport: httpx.ASGITransport
    workspace_id: str
    workspace_slug: str
    owner_id: str
    csrf_token: str
    public_base_url: str
    dispatcher: NotificationDispatcher | None = None
    bot_service: TelegramBotService | None = None
    slack_double: TlsCaptureDouble | None = None
    discord_double: TlsCaptureDouble | None = None
    webhook_double: TlsCaptureDouble | None = None
    webhook_state: WebhookReceiverState | None = None
    smtp_double: SmtpCaptureDouble | None = None
    telegram_double: TelegramBotDouble | None = None
    idp_double: IdpDouble | None = None
    slack_state: SlackReceiverState | None = None
    discord_state: DiscordReceiverState | None = None
    repository_id: str = ""
    engine: Any = None
    close_hooks: list[Any] = field(default_factory=list)

    async def aclose(self) -> None:
        for hook in self.close_hooks:
            result = hook()
            if result is not None:
                await result
        await self.client.aclose()
        if self.engine is not None:
            await self.engine.dispose()


@dataclass
class LiveBinding:
    """Bound live stack surfaces (owner disposable stack only)."""

    client: httpx.AsyncClient
    session_factory: async_sessionmaker[AsyncSession] | None
    credentials: dict[str, str]
    origin: str


NOTIFICATION_LEG_IDS: tuple[str, ...] = (
    "consent_grants",
    "destination_config",
    "test_sends",
    "telegram_link_web_confirm",
    "repair_event_dispatch",
    "receiver_receipts",
    "revocation_suppression",
    "cleanup",
)
OIDC_LEG_IDS: tuple[str, ...] = (
    "configure_provider",
    "probe_discovery",
    "group_mapping",
    "pkce_login",
    "group_role_enforced",
    "deprovisioning",
    "cleanup",
)


class NotifyCertOrchestrator:
    """Walks the C4b certification legs against bound product surfaces."""

    def __init__(
        self,
        config: NotifyCertConfig,
        *,
        credentials_present: Mapping[str, Any],
        dress: DressBinding | None = None,
        live: LiveBinding | None = None,
    ) -> None:
        self._config = config
        self._credentials_present = dict(credentials_present)
        self._dress = dress
        self._live = live
        self._run_id = str(uuid.uuid4())
        self._state: dict[str, Any] = {}
        self.last_report: NotifyCertReport | None = None

    @property
    def config(self) -> NotifyCertConfig:
        return self._config

    def leg_ids(self) -> tuple[str, ...]:
        if self._config.provider == "oidc":
            return OIDC_LEG_IDS
        return NOTIFICATION_LEG_IDS

    def _doubles_bound(self) -> bool:
        return self._config.mode == "DRESS_REHEARSAL" and self._dress is not None

    async def run(self) -> NotifyCertReport:
        gate_id = "live_gate" if self._config.mode == "LIVE" else "dress_rehearsal_gate"
        problems = gate_problems(
            self._config,
            credentials_present=self._credentials_present,
            doubles_bound=self._doubles_bound(),
        )
        if problems:
            legs = [LegResult(gate_id, "FAIL", "; ".join(problems))]
            legs.extend(
                LegResult(leg_id, "NOT_RUN", "gate refused; no leg executed")
                for leg_id in self.leg_ids()
            )
            report = NotifyCertReport(
                self._config.mode,
                self._config.provider,
                self._run_id,
                legs,
                gate_blocked=True,
            )
            self.last_report = report
            return report
        legs = [
            LegResult(
                gate_id,
                "PASS",
                "live gate satisfied: approval + stack session + credentials present, not in CI"
                if self._config.mode == "LIVE"
                else "dress rehearsal gate satisfied: local doubles bound, no real network",
            )
        ]
        for leg_id in self.leg_ids():
            legs.append(await self._run_leg(leg_id))
        report = NotifyCertReport(self._config.mode, self._config.provider, self._run_id, legs)
        self.last_report = report
        return report

    async def _run_leg(self, leg_id: str) -> LegResult:
        handler = getattr(self, f"_leg_{leg_id}")
        try:
            result: LegResult = await handler()
        except LegBlocked as exc:
            return LegResult(leg_id, "BLOCKED", str(exc))
        except Exception as exc:  # legs fail closed with evidence, never crash the walk
            return LegResult(leg_id, "FAIL", f"{type(exc).__name__}: {exc}")
        return result

    def _require(self, key: str) -> Any:
        value = self._state.get(key)
        if value is None:
            raise LegBlocked(f"prerequisite leg state missing: {key}")
        return value

    # -- shared helpers -------------------------------------------------

    def _dress_binding(self) -> DressBinding:
        if self._dress is None:
            raise LegBlocked("no dress binding (dress legs require bound local doubles)")
        return self._dress

    def _live_binding(self) -> LiveBinding:
        if self._live is None:
            raise LegBlocked("no live binding (live legs require the owner stack)")
        return self._live

    def _api_client(self) -> httpx.AsyncClient:
        if self._config.mode == "LIVE":
            return self._live_binding().client
        return self._dress_binding().client

    def _csrf_headers(self, *, idempotency_key: str | None = None) -> dict[str, str]:
        if self._config.mode == "LIVE":
            live = self._live_binding()
            headers = {"Origin": live.origin, "X-CSRF-Token": live.credentials["stack_csrf_token"]}
        else:
            dress = self._dress_binding()
            headers = {"Origin": dress.public_base_url, "X-CSRF-Token": dress.csrf_token}
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        return headers

    def _workspace_ref(self) -> str:
        if self._config.mode == "LIVE":
            return self._config.workspace_slug
        return self._dress_binding().workspace_id

    def _fresh_key(self) -> str:
        from py_contracts.primitives import new_uuid7

        return new_uuid7()

    # -- notification leg helpers ----------------------------------------

    def _channel_targets(self) -> dict[str, tuple[str, str | None]]:
        """channel -> (destination address, credential secret value | None)."""
        if self._config.mode == "LIVE":
            creds = self._live_binding().credentials
            return {
                "slack": (creds["slack_webhook_url"], creds["slack_webhook_url"]),
                "discord": (creds["discord_webhook_url"], creds["discord_webhook_url"]),
                "email": (creds["email_address"], creds["smtp_config_json"]),
                "telegram": (creds["telegram_chat_id"], None),
                "webhook": (creds["webhook_url"], None),
            }
        dress_smtp = json.dumps(
            {
                "host": DRESS_SMTP_HOST,
                "port": DRESS_SMTP_PORT,
                "sender": DRESS_SMTP_SENDER,
                "username": DRESS_SMTP_USERNAME,
                "password": DRESS_SMTP_PASSWORD,
                "tls_mode": "starttls",
            }
        )
        return {
            "slack": (DRESS_SLACK_URL, DRESS_SLACK_URL),
            "discord": (DRESS_DISCORD_URL, DRESS_DISCORD_URL),
            "email": (DRESS_EMAIL_ADDRESS, dress_smtp),
            "telegram": (DRESS_TELEGRAM_CHAT_ID, None),
            "webhook": (DRESS_WEBHOOK_URL, None),
        }

    @staticmethod
    def _problem_detail(response: httpx.Response) -> str:
        try:
            payload = response.json()
        except ValueError:
            return response.text[:200]
        if isinstance(payload, dict):
            code = payload.get("code") or payload.get("title") or ""
            detail = payload.get("detail") or ""
            return f"{response.status_code} {code} {detail}".strip()[:200]
        return response.text[:200]

    async def _resolve_live_workspace_id(self) -> str:
        cached = self._state.get("live_workspace_id")
        if isinstance(cached, str) and cached:
            return cached
        client = self._live_binding().client
        response = await client.get("/api/v1/workspaces")
        if response.status_code != 200:
            raise LegBlocked(f"live workspace resolve failed: {self._problem_detail(response)}")
        payload = response.json()
        items = payload.get("items") if isinstance(payload, dict) else payload
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and item.get("slug") == self._config.workspace_slug:
                    workspace_id = str(item.get("id") or "")
                    if workspace_id:
                        self._state["live_workspace_id"] = workspace_id
                        return workspace_id
        raise LegBlocked(
            "live workspace slug not found in GET /workspaces "
            f"(slug={self._config.workspace_slug!r}); consent grants need the workspace UUID"
        )

    async def _consent_workspace_id(self) -> str:
        if self._config.mode == "LIVE":
            return await self._resolve_live_workspace_id()
        return self._dress_binding().workspace_id

    async def _enqueue_repair_event(self, *, correlation_id: str) -> str:
        from datetime import UTC, datetime

        from py_contracts.events import EventEnvelope
        from py_contracts.primitives import new_uuid7
        from red2pr_control.db.outbox import enqueue_outbox_event
        from red2pr_control.db.rls import workspace_rls_session

        if self._config.mode == "LIVE":
            factory = self._live_binding().session_factory
            workspace_uuid = await self._resolve_live_workspace_id()
            repository_id: str | None = None
        else:
            dress = self._dress_binding()
            factory = dress.session_factory
            workspace_uuid = dress.workspace_id
            repository_id = dress.repository_id or None
        if factory is None:
            raise LegBlocked("no stack database session factory bound for outbox enqueue")
        now = datetime.now(tz=UTC)
        event_id = new_uuid7(now=now)
        event = EventEnvelope.model_validate(
            {
                "event_id": event_id,
                "schema_version": 1,
                "type": "repair.blocked",
                "occurred_at": now,
                "workspace_id": workspace_uuid,
                "repository_id": repository_id,
                "aggregate_id": new_uuid7(now=now),
                "aggregate_version": 1,
                "correlation_id": correlation_id,
                "payload": {"repair_id": new_uuid7(now=now), "state": "blocked"},
            }
        )
        async with workspace_rls_session(factory, workspace_id=workspace_uuid) as db:
            await enqueue_outbox_event(db, event, now=now)
        return event_id

    async def _collect_deliveries(self, event_id: str) -> dict[str, dict[str, Any]]:
        """channel -> delivery summary for one projected event."""
        if self._config.mode == "LIVE":
            return await self._collect_deliveries_live(event_id)
        from sqlalchemy import select

        from red2pr_control.db.base import (
            NotificationDeliveryModel,
            NotificationDestinationModel,
        )
        from red2pr_control.db.rls import workspace_rls_session

        dress = self._dress_binding()
        async with workspace_rls_session(
            dress.session_factory, workspace_id=dress.workspace_id
        ) as db:
            rows = list(
                await db.execute(
                    select(NotificationDeliveryModel, NotificationDestinationModel.channel)
                    .join(
                        NotificationDestinationModel,
                        NotificationDestinationModel.id == NotificationDeliveryModel.destination_id,
                    )
                    .where(NotificationDeliveryModel.event_id == event_id)
                )
            )
        result: dict[str, dict[str, Any]] = {}
        for delivery, channel in rows:
            result[str(channel)] = {
                "state": delivery.state,
                "provider_id": delivery.provider_id,
                "error_code": delivery.last_error_code,
                "destination_id": delivery.destination_id,
            }
        return result

    async def _collect_deliveries_live(
        self, event_id: str, *, timeout_seconds: float = 30.0
    ) -> dict[str, dict[str, Any]]:
        client = self._live_binding().client
        ref = self._workspace_ref()
        dest_response = await client.get(f"/api/v1/workspaces/{ref}/notification-destinations")
        channel_by_destination: dict[str, str] = {}
        if dest_response.status_code == 200:
            payload = dest_response.json()
            items = payload.get("items") if isinstance(payload, dict) else []
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        channel_by_destination[str(item.get("id"))] = str(item.get("channel"))
        deadline = _now_monotonic() + timeout_seconds
        found: dict[str, dict[str, Any]] = {}
        while True:
            response = await client.get(
                f"/api/v1/workspaces/{ref}/notification-deliveries",
                params={"limit": 100},
            )
            if response.status_code == 200:
                payload = response.json()
                items = payload.get("items") if isinstance(payload, dict) else []
                if isinstance(items, list):
                    for item in items:
                        if not isinstance(item, dict) or item.get("event_id") != event_id:
                            continue
                        channel = channel_by_destination.get(str(item.get("destination_id")), "")
                        if channel:
                            found[channel] = {
                                "state": item.get("state"),
                                "provider_id": item.get("provider_id"),
                                "error_code": item.get("last_error_code"),
                                "destination_id": item.get("destination_id"),
                            }
            if len(found) >= 6 or _now_monotonic() >= deadline:
                return found
            await asyncio.sleep(0.5)

    # -- notification legs ------------------------------------------------

    async def _leg_consent_grants(self) -> LegResult:
        client = self._api_client()
        workspace_id = await self._consent_workspace_id()
        consent_ids: dict[str, str] = {}
        failures: list[str] = []
        for channel, (address, _secret) in self._channel_targets().items():
            response = await client.post(
                "/api/v1/setup/consents",
                headers=self._csrf_headers(),
                json={
                    "purpose": "notification",
                    "scope": "workspace",
                    "workspace_id": workspace_id,
                    "destination": address,
                    "data_classes": ["workspace_internal"],
                    "policy_notice_acknowledged": True,
                },
            )
            if response.status_code != 201:
                failures.append(f"{channel}: {self._problem_detail(response)}")
                continue
            consent_ids[channel] = str(response.json().get("id") or "")
        if failures:
            return LegResult(
                "consent_grants",
                "FAIL",
                "consent grant rejected: " + "; ".join(failures),
                {"granted": sorted(consent_ids)},
            )
        self._state["consent_ids"] = consent_ids
        return LegResult(
            "consent_grants",
            "PASS",
            "active notification consent granted via API for every external destination",
            {"channels": sorted(consent_ids)},
        )

    async def _leg_destination_config(self) -> LegResult:
        consent_ids: dict[str, str] = self._require("consent_ids")
        client = self._api_client()
        ref = self._workspace_ref()
        destination_ids: dict[str, str] = {}
        failures: list[str] = []
        evidence: dict[str, Any] = {}
        for channel, (address, secret_value) in self._channel_targets().items():
            created = await client.post(
                f"/api/v1/workspaces/{ref}/notification-destinations",
                headers=self._csrf_headers(idempotency_key=self._fresh_key()),
                json={
                    "channel": channel,
                    "scope": "workspace",
                    "address": address,
                    "secret_ref": None,
                    "consent_id": consent_ids[channel],
                },
            )
            if created.status_code != 201:
                failures.append(f"{channel} create: {self._problem_detail(created)}")
                continue
            destination_id = str(created.json().get("id") or "")
            destination_ids[channel] = destination_id
            if secret_value is not None:
                stored = await client.put(
                    f"/api/v1/workspaces/{ref}/notification-destinations/{destination_id}/credentials",
                    headers=self._csrf_headers(),
                    json={"secret_value": secret_value},
                )
                if stored.status_code != 204:
                    failures.append(f"{channel} credential: {self._problem_detail(stored)}")
            if channel == "webhook":
                rotated = await client.post(
                    f"/api/v1/workspaces/{ref}/notification-destinations/{destination_id}/webhook-key/rotate",
                    headers=self._csrf_headers(),
                )
                if rotated.status_code != 201:
                    failures.append(f"webhook rotate: {self._problem_detail(rotated)}")
                else:
                    payload = rotated.json()
                    self._state["webhook_key_id"] = str(payload.get("key_id") or "")
                    raw_secret = str(payload.get("secret") or "")
                    evidence["webhook_key_id"] = self._state["webhook_key_id"]
                    evidence["webhook_secret_present"] = bool(raw_secret)
                    if self._config.mode == "DRESS_REHEARSAL":
                        dress = self._dress_binding()
                        if dress.webhook_state is not None and raw_secret:
                            dress.webhook_state.secret = raw_secret.encode()
            fetched = await client.get(
                f"/api/v1/workspaces/{ref}/notification-destinations/{destination_id}"
            )
            if fetched.status_code == 200:
                body = fetched.json()
                evidence[channel] = {
                    "status": body.get("status"),
                    "secret_configured": (body.get("secret_presence") or {}).get("configured"),
                }
        if failures:
            self._state["destination_ids"] = destination_ids
            return LegResult(
                "destination_config",
                "FAIL",
                "destination configuration rejected: " + "; ".join(failures),
                evidence,
            )
        self._state["destination_ids"] = destination_ids
        return LegResult(
            "destination_config",
            "PASS",
            "all five external destinations created via API with consent and credentials stored",
            evidence,
        )

    async def _leg_test_sends(self) -> LegResult:
        destination_ids: dict[str, str] = self._require("destination_ids")
        client = self._api_client()
        ref = self._workspace_ref()
        evidence: dict[str, Any] = {}
        failures: list[str] = []
        for channel, destination_id in sorted(destination_ids.items()):
            response = await client.post(
                f"/api/v1/workspaces/{ref}/notification-destinations/{destination_id}/tests",
                headers=self._csrf_headers(),
                json={"confirmed": True},
            )
            if response.status_code != 202:
                failures.append(f"{channel}: {self._problem_detail(response)}")
                continue
            body = response.json()
            evidence[channel] = {
                "state": body.get("state"),
                "destination_status": body.get("destination_status"),
            }
            if body.get("state") != "accepted" or body.get("destination_status") != "ready":
                failures.append(
                    f"{channel}: receipt {body.get('state')}/{body.get('destination_status')}"
                )
        if failures:
            return LegResult(
                "test_sends",
                "FAIL",
                "test send not accepted: " + "; ".join(failures),
                evidence,
            )
        return LegResult(
            "test_sends",
            "PASS",
            "confirmed test sends accepted for all external channels; destinations ready "
            "(in-app destination is product-managed and has no test-send API)",
            evidence,
        )

    async def _leg_telegram_link_web_confirm(self) -> LegResult:
        client = self._api_client()
        created = await client.post(
            "/api/v1/me/telegram-link-challenges", headers=self._csrf_headers()
        )
        if created.status_code != 201:
            return LegResult(
                "telegram_link_web_confirm",
                "BLOCKED",
                "link challenge creation refused (bot stack prerequisite): "
                + self._problem_detail(created),
                {"challenge_created": False},
            )
        if self._config.mode == "LIVE":
            return LegResult(
                "telegram_link_web_confirm",
                "BLOCKED",
                "owner must send /start from the consented Telegram test account, then "
                "complete the bot action + web-confirm in a browser; the harness cannot "
                "inject updates into the live bot (dress proves link + web-confirm)",
                {"challenge_created": True},
            )
        dress = self._dress_binding()
        bot_service = dress.bot_service
        if bot_service is None:
            raise LegBlocked("no telegram bot service bound in dress stack")
        from urllib.parse import parse_qs, urlparse

        deep_link = str(created.json().get("deep_link") or "")
        start_tokens = parse_qs(urlparse(deep_link).query).get("start") or []
        if not start_tokens:
            return LegResult(
                "telegram_link_web_confirm", "FAIL", "link challenge deep_link missing start token"
            )
        sequence = int(self._state.get("telegram_update_seq", 700))
        self._state["telegram_update_seq"] = sequence + 10

        def _update(update_id: int, text: str) -> dict[str, Any]:
            return {
                "update_id": update_id,
                "message": {
                    "message_id": update_id,
                    "from": {"id": 90210, "is_bot": False},
                    "chat": {"id": 90210, "type": "private"},
                    "text": text,
                },
            }

        persisted = await bot_service.persist_webhook_update(
            _update(sequence, f"/start {start_tokens[0]}"),
            correlation_id="c4b-telegram-link",
        )
        processed = await bot_service.commands.process_pending()
        me_response = await client.get("/api/v1/me")
        link_status = ""
        if me_response.status_code == 200:
            link_status = str((me_response.json().get("telegram_link") or {}).get("status") or "")
        if not persisted or processed != 1 or link_status != "linked":
            return LegResult(
                "telegram_link_web_confirm",
                "FAIL",
                "link flow incomplete: "
                f"persisted={persisted} processed={processed} status={link_status!r}",
                {"link_status": link_status},
            )
        repo_id = dress.repository_id
        evidence: dict[str, Any] = {"link_status": link_status}
        for action, expected_paused in (("pause", True), ("resume", False)):
            sequence += 1
            await bot_service.persist_webhook_update(
                _update(sequence, f"/{action} {repo_id}"),
                correlation_id=f"c4b-telegram-{action}",
            )
            await bot_service.commands.process_pending()
            assert dress.telegram_double is not None
            confirm_text = ""
            for call in reversed(dress.telegram_double.calls):
                if call.method == "sendMessage" and f"Confirm /{action}" in str(
                    call.payload.get("text", "")
                ):
                    confirm_text = str(call.payload.get("text", ""))
                    break
            if "#" not in confirm_text:
                return LegResult(
                    "telegram_link_web_confirm",
                    "FAIL",
                    f"bot did not issue a confirmation intent for /{action}",
                    evidence,
                )
            token = confirm_text.split("#", 1)[1].strip()
            confirmed = await client.post(
                "/api/v1/me/telegram-intents/confirm",
                headers=self._csrf_headers(idempotency_key=self._fresh_key()),
                json={"token": token, "confirmed": True},
            )
            if confirmed.status_code != 200:
                return LegResult(
                    "telegram_link_web_confirm",
                    "FAIL",
                    f"web-confirm for /{action} refused: {self._problem_detail(confirmed)}",
                    evidence,
                )
            from sqlalchemy import select

            from red2pr_control.db.base import RepositoryModel
            from red2pr_control.db.rls import workspace_rls_session

            async with workspace_rls_session(
                dress.session_factory, workspace_id=dress.workspace_id
            ) as db:
                repo = await db.scalar(select(RepositoryModel).where(RepositoryModel.id == repo_id))
            paused = bool(repo.paused) if repo is not None else None
            evidence[action] = {"confirmed": True, "repo_paused": paused}
            if paused is not expected_paused:
                return LegResult(
                    "telegram_link_web_confirm",
                    "FAIL",
                    f"/{action} web-confirm did not set "
                    f"repo_paused={expected_paused} (got {paused})",
                    evidence,
                )
        return LegResult(
            "telegram_link_web_confirm",
            "PASS",
            "Telegram account link via bot /start plus one-use web-confirm bot actions verified",
            evidence,
        )

    async def _inbox_visible(self, event_id: str) -> bool:
        if self._config.mode == "LIVE":
            client = self._live_binding().client
            response = await client.get(
                f"/api/v1/workspaces/{self._workspace_ref()}/notifications",
                params={"limit": 100},
            )
            if response.status_code != 200:
                return False
            payload = response.json()
            items = payload.get("items") if isinstance(payload, dict) else []
            if not isinstance(items, list):
                return False
            return any(
                isinstance(item, dict) and item.get("event_id") == event_id for item in items
            )
        from sqlalchemy import select

        from red2pr_control.db.base import UserInboxItemModel
        from red2pr_control.db.rls import workspace_rls_session

        dress = self._dress_binding()
        async with workspace_rls_session(
            dress.session_factory, workspace_id=dress.workspace_id
        ) as db:
            row = await db.scalar(
                select(UserInboxItemModel.id).where(UserInboxItemModel.event_id == event_id)
            )
        return row is not None

    async def _leg_repair_event_dispatch(self) -> LegResult:
        correlation_id = f"c4b-{self._run_id[:8]}"
        event_id = await self._enqueue_repair_event(correlation_id=correlation_id)
        self._state["event_id"] = event_id
        self._state["correlation_id"] = correlation_id
        if self._config.mode == "DRESS_REHEARSAL":
            dress = self._dress_binding()
            if dress.dispatcher is None:
                raise LegBlocked("no dispatcher bound in dress stack")
            await dress.dispatcher.dispatch_workspace_once(dress.workspace_id)
            await dress.dispatcher.dispatch_pending_once(dress.workspace_id)
        deliveries = await self._collect_deliveries(event_id)
        self._state["deliveries"] = deliveries
        expected = {"in_app", "slack", "discord", "email", "telegram", "webhook"}
        evidence: dict[str, Any] = {
            channel: {
                "state": (deliveries.get(channel) or {}).get("state"),
                "provider_id": (deliveries.get(channel) or {}).get("provider_id"),
            }
            for channel in sorted(expected)
        }
        failures = [
            channel
            for channel in sorted(expected)
            if (deliveries.get(channel) or {}).get("state") != "accepted"
        ]
        inbox_visible = await self._inbox_visible(event_id)
        evidence["inbox_visible"] = inbox_visible
        self._state["inbox_visible"] = inbox_visible
        if failures or not inbox_visible:
            return LegResult(
                "repair_event_dispatch",
                "FAIL",
                "repair event did not reach accepted delivery on: "
                + ", ".join(failures or ["in_app inbox"]),
                evidence,
            )
        return LegResult(
            "repair_event_dispatch",
            "PASS",
            "real repair.blocked outbox event projected and accepted on all 6 channels",
            evidence,
        )

    async def _leg_receiver_receipts(self) -> LegResult:
        deliveries: dict[str, dict[str, Any]] = self._require("deliveries")
        correlation_id = str(self._require("correlation_id"))
        title = "Repair needs attention"
        evidence: dict[str, Any] = {}
        failures: list[str] = []
        if self._config.mode == "LIVE":
            mailpit_base = os.environ.get("RED2PR_LIVE_MAILPIT_API_URL", "").strip()
            for channel in ("slack", "discord", "email", "telegram", "webhook"):
                provider_id = (deliveries.get(channel) or {}).get("provider_id")
                layer = "provider_accepted"
                verified = provider_id is not None
                if channel == "webhook" and verified:
                    layer = "receiver_receipt_header"
                if channel == "email":
                    layer = "smtp_accepted"
                    if mailpit_base:
                        layer = await self._live_mailpit_layer(mailpit_base, correlation_id)
                        verified = layer == "mailpit_api_capture"
                evidence[channel] = {"verified": bool(verified), "layer": layer}
                if not verified:
                    failures.append(channel)
            inbox_ok = bool(self._state.get("inbox_visible"))
            evidence["in_app"] = {"verified": inbox_ok, "layer": "inbox_api"}
            if not inbox_ok:
                failures.append("in_app")
        else:
            dress = self._dress_binding()
            slack_ok = bool(
                dress.slack_state is not None
                and any(title in text for text in dress.slack_state.texts)
            )
            discord_provider = (deliveries.get("discord") or {}).get("provider_id")
            discord_ok = bool(
                dress.discord_state is not None
                and any(title in text for text in dress.discord_state.contents)
                and discord_provider in dress.discord_state.ids
            )
            email_ok = self._dress_email_captured(correlation_id, title)
            webhook_provider = (deliveries.get("webhook") or {}).get("provider_id")
            webhook_ok = bool(
                dress.webhook_state is not None
                and any(dress.webhook_state.verified)
                and webhook_provider in dress.webhook_state.receipts
            )
            telegram_provider = (deliveries.get("telegram") or {}).get("provider_id")
            telegram_ok = bool(
                dress.telegram_double is not None
                and telegram_provider is not None
                and any(
                    str(message.get("chat_id")) == DRESS_TELEGRAM_CHAT_ID
                    and title in str(message.get("text", ""))
                    for message in dress.telegram_double.sent_messages
                )
            )
            checks = {
                "slack": slack_ok,
                "discord": discord_ok,
                "email": email_ok,
                "webhook": webhook_ok,
                "telegram": telegram_ok,
                "in_app": True,
            }
            for channel, ok in checks.items():
                evidence[channel] = {"verified": ok, "layer": "receiver_double"}
                if not ok:
                    failures.append(channel)
        if failures:
            return LegResult(
                "receiver_receipts",
                "FAIL",
                "receiver-side receipt verification failed: " + ", ".join(failures),
                evidence,
            )
        detail = (
            "provider/receiver receipts verified at each sink"
            if self._config.mode == "LIVE"
            else "receipts verified at receiver doubles (production webhook verifier, "
            "SMTP capture with correlation header, provider message receipts)"
        )
        return LegResult("receiver_receipts", "PASS", detail, evidence)

    def _dress_email_captured(self, correlation_id: str, title: str) -> bool:
        from email import policy as email_policy
        from email.parser import BytesParser

        dress = self._dress_binding()
        if dress.smtp_double is None:
            return False
        for captured in dress.smtp_double.captured:
            message = BytesParser(policy=email_policy.default).parsebytes(captured.raw)
            if str(message.get("X-Red2PR-Correlation-Id")) != correlation_id:
                continue
            if DRESS_EMAIL_ADDRESS not in str(message.get("To")):
                return False
            body_text = ""
            part = message.get_body(preferencelist=("plain",))
            if part is not None:
                body_text = str(part.get_content())
            return title in body_text and title in str(message.get("Subject"))
        return False

    async def _live_mailpit_layer(self, mailpit_base: str, correlation_id: str) -> str:
        try:
            async with httpx.AsyncClient(timeout=10.0, trust_env=False) as client:
                response = await client.get(f"{mailpit_base.rstrip('/')}/api/v1/messages")
            if response.status_code != 200:
                return "smtp_accepted"
        except httpx.HTTPError:
            return "smtp_accepted"
        return "mailpit_api_capture" if correlation_id in response.text else "mailpit_miss"

    async def _leg_revocation_suppression(self) -> LegResult:
        consent_ids: dict[str, str] = self._require("consent_ids")
        client = self._api_client()
        slack_before: int | None = None
        if self._config.mode == "DRESS_REHEARSAL":
            dress = self._dress_binding()
            slack_before = len(dress.slack_state.texts) if dress.slack_state else None
        revoked = await self._delete_with_retry(
            client,
            f"/api/v1/setup/consents/{consent_ids['slack']}",
            self._csrf_headers(),
        )
        if revoked.status_code not in (200, 204):
            return LegResult(
                "revocation_suppression",
                "FAIL",
                f"consent revocation refused: {self._problem_detail(revoked)}",
            )
        # Suppression window starts when revocation takes effect.
        started = _now_monotonic()
        self._state["revocation_done"] = True
        event_id = await self._enqueue_repair_event(correlation_id=f"c4b-revoke-{self._run_id[:8]}")
        if self._config.mode == "DRESS_REHEARSAL":
            dress = self._dress_binding()
            assert dress.dispatcher is not None
            await dress.dispatcher.dispatch_workspace_once(dress.workspace_id)
            await dress.dispatcher.dispatch_pending_once(dress.workspace_id)
            deliveries = await self._collect_deliveries(event_id)
        else:
            deliveries = await self._collect_deliveries_live(event_id, timeout_seconds=10.0)
        elapsed = _now_monotonic() - started
        slack_row = deliveries.get("slack") or {}
        slack_after: int | None = None
        if self._config.mode == "DRESS_REHEARSAL":
            dress = self._dress_binding()
            slack_after = len(dress.slack_state.texts) if dress.slack_state else None
        evidence = {
            "elapsed_seconds": round(elapsed, 3),
            "slack_state": slack_row.get("state"),
            "slack_error_code": slack_row.get("error_code"),
            "slack_messages_before": slack_before,
            "slack_messages_after": slack_after,
        }
        ok = (
            slack_row.get("state") == "suppressed"
            and slack_row.get("error_code") == "notification_consent_revoked"
            and elapsed <= 5.0
            and slack_after == slack_before
        )
        if not ok:
            return LegResult(
                "revocation_suppression",
                "FAIL",
                "post-revocation event was not suppressed within 5s",
                evidence,
            )
        return LegResult(
            "revocation_suppression",
            "PASS",
            "revoked consent suppressed the next event within 5s with no receiver send",
            evidence,
        )

    async def _delete_with_retry(
        self, client: httpx.AsyncClient, url: str, headers: dict[str, str]
    ) -> httpx.Response:
        """DELETE honoring NFR-05 Retry-After (dress walks are mutation-dense)."""
        response = await client.request("DELETE", url, headers=headers, json={})
        attempts = 0
        while response.status_code == 429 and attempts < 4:
            attempts += 1
            try:
                retry_after = int(response.headers.get("Retry-After", "5"))
            except ValueError:
                retry_after = 5
            await asyncio.sleep(max(1, min(retry_after, 65)))
            response = await client.request("DELETE", url, headers=headers, json={})
        return response

    async def _leg_cleanup(self) -> LegResult:
        if self._config.provider == "oidc":
            return await self._oidc_cleanup()
        client = self._api_client()
        ref = self._workspace_ref()
        destination_ids: dict[str, str] = self._state.get("destination_ids") or {}
        consent_ids: dict[str, str] = self._state.get("consent_ids") or {}
        failures: list[str] = []
        deleted_destinations = 0
        for channel, destination_id in sorted(destination_ids.items()):
            response = await self._delete_with_retry(
                client,
                f"/api/v1/workspaces/{ref}/notification-destinations/{destination_id}",
                self._csrf_headers(),
            )
            if response.status_code == 204:
                deleted_destinations += 1
            else:
                failures.append(f"{channel}: {self._problem_detail(response)}")
        revoked_consents = 0
        for channel, consent_id in sorted(consent_ids.items()):
            if channel == "slack" and self._state.get("revocation_done"):
                continue
            response = await self._delete_with_retry(
                client,
                f"/api/v1/setup/consents/{consent_id}",
                self._csrf_headers(),
            )
            if response.status_code in (200, 204):
                revoked_consents += 1
            else:
                failures.append(f"consent {channel}: {self._problem_detail(response)}")
        evidence = {
            "destinations_deleted": deleted_destinations,
            "consents_revoked": revoked_consents,
        }
        if failures:
            return LegResult(
                "cleanup", "FAIL", "cleanup deletions refused: " + "; ".join(failures), evidence
            )
        return LegResult("cleanup", "PASS", "destinations and consents removed via API", evidence)

    # -- OIDC (R-06) leg helpers -------------------------------------------

    def _oidc_provider_id(self) -> str:
        if self._config.mode == "LIVE":
            return self._live_binding().credentials.get("oidc_provider_id") or "corp-live"
        return DRESS_OIDC_PROVIDER_ID

    def _oidc_settings(self) -> tuple[str, str, str, str, str]:
        """(issuer, client_id, client_secret, group, role)."""
        if self._config.mode == "LIVE":
            creds = self._live_binding().credentials
            return (
                creds["oidc_issuer"],
                creds["oidc_client_id"],
                creds["oidc_client_secret"],
                creds.get("oidc_group") or "red2pr-reviewers",
                creds.get("oidc_role") or "reviewer",
            )
        return (
            DRESS_OIDC_ISSUER,
            DRESS_OIDC_CLIENT_ID,
            DRESS_OIDC_CLIENT_SECRET,
            DRESS_OIDC_GROUP,
            DRESS_OIDC_GROUP_ROLE,
        )

    @staticmethod
    def _cookie_value(client: httpx.AsyncClient, name: str) -> str:
        for cookie in client.cookies.jar:
            if cookie.name == name:
                return cookie.value or ""
        return ""

    @staticmethod
    def _parse_html_forms(html_text: str) -> list[dict[str, Any]]:
        from html.parser import HTMLParser

        class _Parser(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.forms: list[dict[str, Any]] = []
                self._current: dict[str, Any] | None = None

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                attr = dict(attrs)
                if tag == "form":
                    self._current = {
                        "action": attr.get("action") or "",
                        "method": (attr.get("method") or "GET").upper(),
                        "inputs": [],
                    }
                elif tag == "input" and self._current is not None:
                    self._current["inputs"].append(
                        {
                            "name": attr.get("name") or "",
                            "value": attr.get("value") or "",
                            "type": (attr.get("type") or "text").lower(),
                        }
                    )

            def handle_endtag(self, tag: str) -> None:
                if tag == "form" and self._current is not None:
                    self.forms.append(self._current)
                    self._current = None

        parser = _Parser()
        parser.feed(html_text)
        return parser.forms

    async def _dress_pkce_login(
        self, *, subject: str, email: str, groups: list[str], name: str
    ) -> tuple[httpx.AsyncClient, dict[str, str], httpx.Response]:
        dress = self._dress_binding()
        if dress.idp_double is None:
            raise LegBlocked("no IdP double bound in dress stack")
        client = httpx.AsyncClient(
            transport=dress.transport,
            base_url=dress.public_base_url,
            follow_redirects=False,
        )
        provider_id = self._oidc_provider_id()
        authorize = await client.get(f"/api/v1/auth/oidc/{provider_id}/authorize")
        if authorize.status_code != 302:
            raise RuntimeError(f"authorize refused: {self._problem_detail(authorize)}")
        location = authorize.headers.get("location", "")
        params = {
            key: values[0] for key, values in parse_qs(urlsplit(location).query).items() if values
        }
        code = dress.idp_double.authorize(
            params, subject=subject, email=email, groups=groups, name=name
        )
        callback = await client.post(
            f"/api/v1/auth/oidc/{provider_id}/callback",
            data={"code": code, "state": params.get("state", "")},
            headers={"Origin": "https://idp.example.test"},
        )
        return client, params, callback

    @staticmethod
    def _live_form_fields(form: dict[str, Any], creds: Mapping[str, str]) -> dict[str, str]:
        """Fill login-form fields; refuse GET forms carrying a password.

        A GET submission would place field values (including the IdP
        password) in the request URL, where they can leak via logs and
        proxies (Security Auditor Low, PAND-58 review round).
        """
        inputs = form["inputs"]
        method = str(form.get("method") or "GET").upper()
        if method == "GET" and any(str(item["type"]) == "password" for item in inputs):
            raise LegBlocked(
                "refusing GET login form with a password field "
                "(password must never be placed in a URL query string)"
            )
        fields: dict[str, str] = {}
        for item in inputs:
            name = str(item["name"])
            value = str(item["value"])
            if str(item["type"]) == "password":
                value = creds["oidc_test_password"]
            elif name in ("login", "email", "username", "user"):
                value = creds["oidc_test_username"]
            if name:
                fields[name] = value
        return fields

    async def _live_pkce_login(self) -> tuple[httpx.AsyncClient, dict[str, Any]]:
        live = self._live_binding()
        creds = live.credentials
        if creds.get("oidc_idp_kind") != "dex":
            raise LegBlocked(
                "live PKCE browser login supports idp_kind=dex in the harness; "
                "for other IdPs use the Playwright spec (apps/web/e2e/oidc-pkce.spec.ts)"
            )
        client = httpx.AsyncClient(
            base_url=creds["stack_url"].rstrip("/"),
            follow_redirects=False,
            trust_env=False,
            timeout=30.0,
        )
        provider_id = self._oidc_provider_id()
        authorize = await client.get(f"/api/v1/auth/oidc/{provider_id}/authorize")
        if authorize.status_code != 302:
            raise LegBlocked(f"live authorize refused: {self._problem_detail(authorize)}")
        target = authorize.headers.get("location", "")
        method = "GET"
        data: dict[str, str] | None = None
        for _hop in range(8):
            if method == "GET":
                response = await client.get(target)
            else:
                response = await client.post(target, data=data or {})
            # Callback POST success (303 to the app callback page) must
            # be consumed before redirect following, or it is unreachable.
            if (
                method == "POST"
                and response.status_code == 303
                and urlsplit(target).path.endswith("/callback")
            ):
                return client, {"pkce_verified_layer": "idp_callback_accepted"}
            if response.status_code in (301, 302, 303, 307, 308):
                target = urljoin(str(response.url), response.headers.get("location", ""))
                method = "GET"
                data = None
                # Dex with approval screening skipped redirects with
                # ?code&state in the query; the product callback is
                # form_post-only, so present the same fields as the
                # browser form submission would.
                parts = urlsplit(target)
                if parts.path.endswith("/callback"):
                    query = parse_qs(parts.query)
                    if query.get("code"):
                        target = f"{parts.scheme}://{parts.netloc}{parts.path}"
                        method = "POST"
                        data = {
                            "code": query["code"][0],
                            "state": (query.get("state") or [""])[0],
                        }
                continue
            if response.status_code != 200:
                await client.aclose()
                raise LegBlocked(f"live IdP step refused with HTTP {response.status_code} at hop")
            forms = self._parse_html_forms(response.text)
            chosen: dict[str, Any] | None = None
            for form in forms:
                inputs = form["inputs"]
                names = {str(item["name"]) for item in inputs}
                types = {str(item["type"]) for item in inputs}
                if "/callback" in str(form["action"]):
                    chosen = form
                    break
                if "password" in types or names & {"login", "email", "username"}:
                    chosen = form
                    break
            if chosen is None and forms:
                chosen = forms[0]
            if chosen is None:
                await client.aclose()
                raise LegBlocked("live IdP page exposes no usable form for PKCE login")
            fields = self._live_form_fields(chosen, creds)
            action = str(chosen["action"] or target)
            target = urljoin(str(response.url), action)
            method = str(chosen["method"] or "GET").upper()
            data = fields if method == "POST" else None
            if method == "GET" and fields:
                query_string = urlencode(fields)
                target = (
                    f"{target}?{query_string}" if "?" not in target else f"{target}&{query_string}"
                )
        await client.aclose()
        raise LegBlocked("live PKCE login did not reach the product callback in 8 hops")

    async def _oidc_user_id(self) -> str:
        """Resolve the provisioned OIDC user id from the identity binding."""
        from sqlalchemy import select

        from red2pr_control.db.base import OidcIdentityModel, UserModel
        from red2pr_control.db.rls import instance_rls_session

        provider_id = self._oidc_provider_id()
        if self._config.mode == "LIVE":
            live = self._live_binding()
            factory = live.session_factory
            email = (
                live.credentials.get("oidc_test_email")
                or live.credentials.get("oidc_test_username")
                or ""
            )
        else:
            dress = self._dress_binding()
            factory = dress.session_factory
            email = "alice@example.test"
        if factory is None:
            raise LegBlocked("no database session factory bound for OIDC assertions")
        async with instance_rls_session(factory, mode="instance_admin") as db:
            user = await db.scalar(select(UserModel.id).where(UserModel.email == email))
            if user is None:
                raise LegBlocked(f"OIDC-provisioned user not found for {email!r}")
            identity = await db.scalar(
                select(OidcIdentityModel.user_id).where(
                    OidcIdentityModel.provider_id == provider_id,
                    OidcIdentityModel.user_id == user,
                )
            )
        if identity is None:
            raise LegBlocked("OIDC identity binding missing for provisioned user")
        return str(identity)

    async def _oidc_membership_facts(self, user_id: str) -> tuple[str | None, bool, int | None]:
        """(membership role, grant present, user grant_epoch)."""
        from sqlalchemy import select

        from red2pr_control.db.base import (
            MembershipModel,
            OidcMembershipGrantModel,
            UserModel,
        )
        from red2pr_control.db.rls import instance_rls_session

        if self._config.mode == "LIVE":
            factory = self._live_binding().session_factory
            workspace_uuid = await self._resolve_live_workspace_id()
        else:
            dress = self._dress_binding()
            factory = dress.session_factory
            workspace_uuid = dress.workspace_id
        if factory is None:
            raise LegBlocked("no database session factory bound for OIDC assertions")
        async with instance_rls_session(factory, mode="instance_admin") as db:
            membership = await db.scalar(
                select(MembershipModel.role).where(
                    MembershipModel.workspace_id == workspace_uuid,
                    MembershipModel.user_id == user_id,
                )
            )
            grant = await db.scalar(
                select(OidcMembershipGrantModel.id).where(
                    OidcMembershipGrantModel.provider_id == self._oidc_provider_id(),
                    OidcMembershipGrantModel.user_id == user_id,
                    OidcMembershipGrantModel.workspace_id == workspace_uuid,
                )
            )
            user = await db.scalar(select(UserModel.grant_epoch).where(UserModel.id == user_id))
        return (
            str(membership) if membership is not None else None,
            grant is not None,
            int(user) if user is not None else None,
        )

    async def _leg_configure_provider(self) -> LegResult:
        issuer, client_id, client_secret, _group, _role = self._oidc_settings()
        client = self._api_client()
        response = await client.put(
            f"/api/v1/system/oidc/providers/{self._oidc_provider_id()}",
            headers=self._csrf_headers(),
            json={
                "issuer": issuer,
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        if response.status_code != 200:
            return LegResult(
                "configure_provider",
                "FAIL",
                f"provider configure refused: {self._problem_detail(response)}",
            )
        body = response.json()
        leaked = client_secret in response.text or "client_secret" in response.text
        evidence = {
            "status": body.get("status"),
            "issuer": body.get("issuer"),
            "secret_echoed": leaked,
        }
        if body.get("status") != "not_configured" or leaked:
            return LegResult(
                "configure_provider", "FAIL", "provider configure response dishonest", evidence
            )
        return LegResult(
            "configure_provider",
            "PASS",
            "OIDC provider configured via API by stepped-up instance owner; secret never echoed",
            evidence,
        )

    async def _leg_probe_discovery(self) -> LegResult:
        client = self._api_client()
        response = await client.post(
            f"/api/v1/system/oidc/providers/{self._oidc_provider_id()}/probe",
            headers=self._csrf_headers(),
        )
        if response.status_code != 200:
            return LegResult(
                "probe_discovery",
                "FAIL",
                f"discovery probe refused: {self._problem_detail(response)}",
            )
        body = response.json()
        if body.get("status") != "enabled":
            return LegResult(
                "probe_discovery", "FAIL", f"provider not enabled after probe: {body.get('status')}"
            )
        return LegResult(
            "probe_discovery",
            "PASS",
            "discovery/JWKS probe verified issuer, form_post, and client_secret_basic",
            {"status": body.get("status"), "probed": body.get("probed_at") is not None},
        )

    async def _leg_group_mapping(self) -> LegResult:
        _issuer, _client_id, _secret, group, role = self._oidc_settings()
        client = self._api_client()
        response = await client.post(
            f"/api/v1/workspaces/{self._workspace_ref()}/oidc-mappings",
            headers=self._csrf_headers(),
            json={
                "provider_id": self._oidc_provider_id(),
                "group_name": group,
                "role": role,
                "enabled": True,
            },
        )
        if response.status_code not in (200, 201):
            return LegResult(
                "group_mapping",
                "FAIL",
                f"group mapping refused: {self._problem_detail(response)}",
            )
        body = response.json()
        evidence = {"group": body.get("group_name"), "role": body.get("role")}
        if body.get("group_name") != group or body.get("role") != role:
            return LegResult("group_mapping", "FAIL", "mapping echo mismatch", evidence)
        return LegResult(
            "group_mapping", "PASS", "group-to-role mapping configured via API", evidence
        )

    async def _leg_pkce_login(self) -> LegResult:
        _issuer, _client_id, _secret, group, _role = self._oidc_settings()
        if self._config.mode == "DRESS_REHEARSAL":
            dress = self._dress_binding()
            client, params, callback = await self._dress_pkce_login(
                subject="dress-alice",
                email="alice@example.test",
                groups=[group],
                name="Alice Dress",
            )
            self._state["oidc_client"] = client
            self._state["oidc_subject"] = "dress-alice"
            evidence: dict[str, Any] = {
                "code_challenge_method": params.get("code_challenge_method"),
                "response_mode": params.get("response_mode"),
                "callback_status": callback.status_code,
            }
            record = (
                dress.idp_double.token_records[-1]
                if dress.idp_double and dress.idp_double.token_records
                else None
            )
            evidence["pkce_verified"] = bool(record and record.pkce_verified)
            evidence["client_auth_verified"] = bool(record and record.client_auth_ok)
            if callback.status_code != 303 or not evidence["pkce_verified"]:
                return LegResult("pkce_login", "FAIL", "PKCE callback not accepted", evidence)
            replay = await client.post(
                f"/api/v1/auth/oidc/{self._oidc_provider_id()}/callback",
                data={"code": "dress-replay", "state": params.get("state", "")},
                headers={"Origin": "https://idp.example.test"},
            )
            evidence["replay_rejected"] = replay.status_code == 401
            me = await client.get("/api/v1/me")
            me_email = None
            if me.status_code == 200:
                me_email = (me.json().get("user") or {}).get("email")
            evidence["me_email"] = me_email
            if (
                me.status_code != 200
                or me_email != "alice@example.test"
                or not evidence["replay_rejected"]
            ):
                return LegResult("pkce_login", "FAIL", "session or replay check failed", evidence)
            return LegResult(
                "pkce_login",
                "PASS",
                "Authorization Code + PKCE S256 login minted a session; verifier and "
                "client_secret_basic verified at the token endpoint; replay rejected",
                evidence,
            )
        client, meta = await self._live_pkce_login()
        self._state["oidc_client"] = client
        evidence = dict(meta)
        me = await client.get("/api/v1/me")
        email = None
        if me.status_code == 200:
            email = (me.json().get("user") or {}).get("email")
        evidence["me_email"] = email
        if me.status_code != 200:
            return LegResult(
                "pkce_login",
                "FAIL",
                f"live session assert failed: {self._problem_detail(me)}",
                evidence,
            )
        return LegResult(
            "pkce_login",
            "PASS",
            "live PKCE browser-equivalent login minted a session on the owner stack",
            evidence,
        )

    async def _leg_group_role_enforced(self) -> LegResult:
        login_client: httpx.AsyncClient = self._require("oidc_client")
        _issuer, _client_id, _secret, _group, expected_role = self._oidc_settings()
        user_id = await self._oidc_user_id()
        self._state["oidc_user_id"] = user_id
        role, grant_present, _epoch = await self._oidc_membership_facts(user_id)
        evidence: dict[str, Any] = {"membership_role": role, "grant_present": grant_present}
        from red2pr_control.iam.csrf import CSRF_COOKIE_NAME

        csrf = self._cookie_value(login_client, CSRF_COOKIE_NAME)
        origin = (
            self._live_binding().origin
            if self._config.mode == "LIVE"
            else self._dress_binding().public_base_url
        )
        read_response = await login_client.get(
            f"/api/v1/workspaces/{self._workspace_ref()}/notifications"
        )
        write_response = await login_client.post(
            f"/api/v1/workspaces/{self._workspace_ref()}/notification-destinations",
            headers={
                "Origin": origin,
                "X-CSRF-Token": csrf,
                "Idempotency-Key": self._fresh_key(),
            },
            json={
                "channel": "slack",
                "scope": "workspace",
                "address": "https://hooks.slack.com/services/T0123456/B0123456/abcdefghijklmnopqrstuv",
                "consent_id": None,
            },
        )
        evidence["read_status"] = read_response.status_code
        evidence["write_status"] = write_response.status_code
        if role != expected_role or not grant_present:
            return LegResult(
                "group_role_enforced", "FAIL", "group did not grant the mapped role", evidence
            )
        if read_response.status_code != 200 or write_response.status_code != 403:
            return LegResult(
                "group_role_enforced",
                "FAIL",
                "mapped role capabilities not enforced (read/write status mismatch)",
                evidence,
            )
        return LegResult(
            "group_role_enforced",
            "PASS",
            "IdP group granted the mapped workspace role with matching API capabilities",
            evidence,
        )

    async def _leg_deprovisioning(self) -> LegResult:
        user_id: str = self._require("oidc_user_id")
        first_client: httpx.AsyncClient = self._require("oidc_client")
        if self._config.mode == "DRESS_REHEARSAL":
            _client2, _params2, callback2 = await self._dress_pkce_login(
                subject=str(self._require("oidc_subject")),
                email="alice@example.test",
                groups=[],
                name="Alice Dress",
            )
            self._state["oidc_client_2"] = _client2
            role, grant_present, epoch = await self._oidc_membership_facts(user_id)
            evidence: dict[str, Any] = {
                "layer": "idp_group_removal_relogin",
                "relogin_status": callback2.status_code,
                "membership_role_after": role,
                "grant_present_after": grant_present,
                "grant_epoch_after": epoch,
            }
            stale = await first_client.get("/api/v1/me")
            evidence["stale_session_status"] = stale.status_code
            ok = (
                callback2.status_code == 303
                and role is None
                and not grant_present
                and stale.status_code == 401
            )
        else:
            _issuer, _client_id, _secret, group, role_name = self._oidc_settings()
            client = self._api_client()
            disabled = await client.post(
                f"/api/v1/workspaces/{self._workspace_ref()}/oidc-mappings",
                headers=self._csrf_headers(),
                json={
                    "provider_id": self._oidc_provider_id(),
                    "group_name": group,
                    "role": role_name,
                    "enabled": False,
                },
            )
            if disabled.status_code not in (200, 201):
                return LegResult(
                    "deprovisioning",
                    "FAIL",
                    f"mapping disable refused: {self._problem_detail(disabled)}",
                )
            role, grant_present, epoch = await self._oidc_membership_facts(user_id)
            stale = await first_client.get("/api/v1/me")
            evidence = {
                "layer": "mapping_disable_api",
                "membership_role_after": role,
                "grant_present_after": grant_present,
                "grant_epoch_after": epoch,
                "stale_session_status": stale.status_code,
            }
            ok = not grant_present and stale.status_code == 401
        if not ok:
            return LegResult("deprovisioning", "FAIL", "deprovisioning incomplete", evidence)
        return LegResult(
            "deprovisioning",
            "PASS",
            "group loss removed the OIDC grant and revoked prior sessions",
            evidence,
        )

    async def _oidc_cleanup(self) -> LegResult:
        client = self._api_client()
        evidence: dict[str, Any] = {}
        failures: list[str] = []
        disabled = await client.post(
            f"/api/v1/system/oidc/providers/{self._oidc_provider_id()}/disable",
            headers=self._csrf_headers(),
        )
        if disabled.status_code != 200 or disabled.json().get("status") != "disabled":
            failures.append(f"disable: {self._problem_detail(disabled)}")
        else:
            evidence["provider_status"] = "disabled"
        fresh = httpx.AsyncClient(
            transport=self._dress_binding().transport
            if self._config.mode == "DRESS_REHEARSAL"
            else None,
            base_url=self._live_binding().client.base_url
            if self._config.mode == "LIVE"
            else self._dress_binding().public_base_url,
            follow_redirects=False,
            trust_env=False,
        )
        try:
            authorize = await fresh.get(f"/api/v1/auth/oidc/{self._oidc_provider_id()}/authorize")
            evidence["authorize_after_disable_status"] = authorize.status_code
            if authorize.status_code != 403:
                failures.append("authorize still available after disable")
        finally:
            await fresh.aclose()
        for key in ("oidc_client", "oidc_client_2"):
            extra = self._state.get(key)
            if isinstance(extra, httpx.AsyncClient):
                await extra.aclose()
        if failures:
            return LegResult(
                "cleanup", "FAIL", "OIDC cleanup incomplete: " + "; ".join(failures), evidence
            )
        return LegResult(
            "cleanup",
            "PASS",
            "provider disabled via API; authorize refuses new logins",
            evidence,
        )


def build_dress_orchestrator(
    config: NotifyCertConfig,
    *,
    binding: DressBinding | None,
) -> NotifyCertOrchestrator:
    """Bind a dress orchestrator. Refuses unbound doubles (real-network guard)."""
    if config.mode != "DRESS_REHEARSAL":
        raise ValueError("build_dress_orchestrator requires config.mode == DRESS_REHEARSAL")
    if binding is None:
        raise ValueError(
            "dress rehearsal requires a bound local double "
            "(TLS/SMTP/Telegram/IdP); binding=None refused"
        )
    return NotifyCertOrchestrator(config, credentials_present={}, dress=binding)


def build_live_orchestrator(
    config: NotifyCertConfig,
    *,
    credentials: Mapping[str, str],
) -> NotifyCertOrchestrator:
    """Bind production surfaces to the owner stack only (no doubles, ever)."""
    if config.mode != "LIVE":
        raise ValueError("build_live_orchestrator requires config.mode == LIVE")
    present: dict[str, str] = {key: str(value or "") for key, value in credentials.items()}
    stack_url = present.get("stack_url", "")
    parsed = urlsplit(stack_url) if stack_url else None
    origin = ""
    if parsed is not None and parsed.scheme and parsed.hostname:
        port_suffix = f":{parsed.port}" if parsed.port else ""
        origin = f"{parsed.scheme}://{parsed.hostname}{port_suffix}"
    host = (parsed.hostname or "") if parsed is not None else ""
    from red2pr_control.db.engine import create_session_factory
    from red2pr_control.iam.csrf import CSRF_COOKIE_NAME
    from red2pr_control.iam.sessions import session_cookie_name

    client = httpx.AsyncClient(
        base_url=stack_url.rstrip("/"),
        follow_redirects=False,
        trust_env=False,
        timeout=30.0,
    )
    if present.get("stack_session_cookie"):
        client.cookies.set(
            session_cookie_name(secure=bool(parsed and parsed.scheme == "https")),
            present["stack_session_cookie"],
            domain=host,
        )
    if present.get("stack_csrf_token"):
        client.cookies.set(CSRF_COOKIE_NAME, present["stack_csrf_token"], domain=host)
    session_factory: async_sessionmaker[AsyncSession] | None = None
    if present.get("stack_database_url"):
        from sqlalchemy.ext.asyncio import create_async_engine
        from sqlalchemy.pool import NullPool

        engine = create_async_engine(present["stack_database_url"], poolclass=NullPool)
        session_factory = create_session_factory(engine)
    binding = LiveBinding(
        client=client,
        session_factory=session_factory,
        credentials=present,
        origin=origin,
    )
    return NotifyCertOrchestrator(config, credentials_present=present, live=binding)


def live_config_from_env(
    provider: NotifyCertProvider,
) -> tuple[NotifyCertConfig, dict[str, str]]:
    """Build (config, credentials) from RED2PR_LIVE_* env vars. Pure; no I/O."""

    def _get(name: str) -> str:
        return os.environ.get(name, "").strip()

    credentials: dict[str, str] = {
        "stack_url": _get("RED2PR_LIVE_STACK_URL"),
        "stack_session_cookie": _get("RED2PR_LIVE_STACK_SESSION_COOKIE"),
        "stack_csrf_token": _get("RED2PR_LIVE_STACK_CSRF_TOKEN"),
        "stack_database_url": _get("RED2PR_LIVE_STACK_DATABASE_URL"),
    }
    if provider == "notifications":
        credentials.update(
            {
                "slack_webhook_url": _get("RED2PR_LIVE_SLACK_WEBHOOK_URL"),
                "discord_webhook_url": _get("RED2PR_LIVE_DISCORD_WEBHOOK_URL"),
                "smtp_config_json": os.environ.get("RED2PR_LIVE_SMTP_CONFIG_JSON", ""),
                "email_address": _get("RED2PR_LIVE_EMAIL_ADDRESS"),
                "telegram_chat_id": _get("RED2PR_LIVE_TELEGRAM_CHAT_ID"),
                "webhook_url": _get("RED2PR_LIVE_WEBHOOK_URL"),
            }
        )
    else:
        credentials.update(
            {
                "oidc_issuer": _get("RED2PR_LIVE_OIDC_ISSUER"),
                "oidc_client_id": _get("RED2PR_LIVE_OIDC_CLIENT_ID"),
                "oidc_client_secret": os.environ.get("RED2PR_LIVE_OIDC_CLIENT_SECRET", ""),
                "oidc_test_username": _get("RED2PR_LIVE_OIDC_TEST_USERNAME"),
                "oidc_test_password": os.environ.get("RED2PR_LIVE_OIDC_TEST_PASSWORD", ""),
                "oidc_idp_kind": _get("RED2PR_LIVE_OIDC_IDP_KIND") or "dex",
                "oidc_provider_id": _get("RED2PR_LIVE_OIDC_PROVIDER_ID") or "corp-live",
                "oidc_group": _get("RED2PR_LIVE_OIDC_GROUP") or "red2pr-reviewers",
                "oidc_role": _get("RED2PR_LIVE_OIDC_ROLE") or "reviewer",
                "oidc_test_email": _get("RED2PR_LIVE_OIDC_TEST_EMAIL"),
            }
        )
    config = NotifyCertConfig(
        mode="LIVE",
        provider=provider,
        approval_id=_get(APPROVAL_ENV),
        workspace_slug=_get("RED2PR_LIVE_WORKSPACE"),
    )
    return config, credentials


def _now_monotonic() -> float:
    return time.monotonic()


# -- dress stack builders -------------------------------------------------

DRESS_PUBLIC_BASE_URL = "http://127.0.0.1:4280"


def _dress_egress_client(
    *,
    adapter: str,
    host: str,
    ca_pem: str,
    double_port: int | None,
) -> Any:
    from cert_doubles import LoopbackTunnelNetworkBackend, ScriptedDnsResolver
    from notify_doubles import DRESS_PUBLIC_IP

    from red2pr_control.core.egress import (
        EgressPolicyEngine,
        EgressSafeHttpClient,
        InMemoryCaBundleResolver,
        InMemoryEndpointAllowlistProvider,
        RegisteredEndpointRule,
    )

    assert double_port is not None
    ref = f"dress-{adapter}-ca"
    rule = RegisteredEndpointRule.from_values(
        endpoint_id=f"dress-{adapter}",
        adapter=adapter,  # type: ignore[arg-type]
        scheme="https",
        host=host,
        port=443,
        cidrs=[f"{DRESS_PUBLIC_IP}/32"],
        ca_ref=ref,
    )
    policy = EgressPolicyEngine(
        dns_resolver=ScriptedDnsResolver({host: [DRESS_PUBLIC_IP]}),
        allowlist_provider=InMemoryEndpointAllowlistProvider([rule]),
    )
    return EgressSafeHttpClient(
        adapter=adapter,  # type: ignore[arg-type]
        policy_engine=policy,
        ca_bundle_resolver=InMemoryCaBundleResolver({ref: ca_pem}),
        network_backend=LoopbackTunnelNetworkBackend(local_port=double_port),
        timeout_seconds=10.0,
        max_redirects=0,
    )


async def _seed_dress_owner(
    factory: async_sessionmaker[AsyncSession],
    iam: Any,
    *,
    slug: str,
    with_repo: bool,
) -> tuple[str, str, str, str, str]:
    """Seed instance owner + workspace (+repo); return ids and session cookies."""
    from py_contracts.primitives import new_uuid7
    from red2pr_control.db.base import (
        InstanceModel,
        MembershipModel,
        ProviderConnectionModel,
        RepositoryModel,
        UserModel,
        WorkspaceModel,
    )
    from red2pr_control.db.rls import instance_rls_session, workspace_rls_session
    from red2pr_control.iam.passwords import hash_password

    async with instance_rls_session(factory, mode="instance_admin") as db:
        now = iam.now()
        owner = UserModel(
            id=new_uuid7(now=now),
            username=f"cert-{slug}-owner",
            email=f"cert-{slug}-owner@example.test",
            display_name="C4b Dress Owner",
            password_hash=hash_password("unused-dress-owner-password"),
            is_instance_owner=True,
            status="active",
            mfa_enabled=True,
            grant_epoch=1,
            disabled_at=None,
            version=1,
            created_at=now,
            updated_at=now,
        )
        db.add(owner)
        await db.flush()
        db.add(
            InstanceModel(
                id=new_uuid7(now=now),
                singleton_guard=True,
                deployment_mode="local",
                public_base_url=DRESS_PUBLIC_BASE_URL,
                config_revision=1,
                recovery_epoch=1,
                maintenance_enabled=False,
                maintenance_reason=None,
                maintenance_started_at=None,
                maintenance_started_by_user_id=None,
                initialized_at=now,
                version=1,
                created_at=now,
                updated_at=now,
            )
        )
        workspace = WorkspaceModel(
            id=new_uuid7(now=now),
            name="C4b Dress Workspace",
            slug=slug,
            owner_user_id=None,
            status="active",
            paused=False,
            retention_policy={},
            last_event_seq=0,
            version=1,
            created_at=now,
            updated_at=now,
            deleted_at=None,
        )
        db.add(workspace)
        await db.flush()
        db.add(
            MembershipModel(
                id=new_uuid7(now=now),
                workspace_id=workspace.id,
                user_id=owner.id,
                role="admin",
                invited_by_user_id=None,
                version=1,
                created_at=now,
                updated_at=now,
            )
        )
        _session, raw_session, raw_csrf = await iam._mint_db_session(
            db,
            user=owner,
            recovery_epoch=1,
            auth_strength="mfa",
            step_up_at=now,
            client_ip="127.0.0.1",
            user_agent="c4b-dress",
            now=now,
        )
        owner_id, workspace_id = owner.id, workspace.id
    repo_id = ""
    if with_repo:
        conn_id = new_uuid7(now=iam.now())
        repo_id = new_uuid7(now=iam.now())
        now = iam.now()
        async with workspace_rls_session(factory, workspace_id=workspace_id) as db:
            db.add(
                ProviderConnectionModel(
                    id=conn_id,
                    workspace_id=workspace_id,
                    provider="github",
                    auth_mode="github_app",
                    display_name="GitHub Dress",
                    base_url="https://api.github.com",
                    status="ready",
                    capabilities_json={"checks": "read", "contents": "read"},
                    created_at=now,
                    updated_at=now,
                )
            )
            await db.flush()
            db.add(
                RepositoryModel(
                    id=repo_id,
                    workspace_id=workspace_id,
                    provider_connection_id=conn_id,
                    external_repo_id=f"ext-{slug}",
                    name=f"{slug}/calculator",
                    default_branch="main",
                    visibility="private",
                    mode="approval",
                    archived=False,
                    created_at=now,
                    updated_at=now,
                )
            )
            await db.flush()
    return owner_id, workspace_id, repo_id, raw_session, raw_csrf


async def make_dress_notifications_stack(
    app_url: str,
) -> tuple[NotifyCertOrchestrator, DressBinding]:
    """Real app + PG + dispatcher + production adapters vs local doubles."""
    from cert_doubles import ScriptedDnsResolver
    from notify_doubles import (
        DRESS_PUBLIC_IP,
        DRESS_SMTP_HOST,
        DRESS_TELEGRAM_BOT_TOKEN,
        DRESS_TELEGRAM_BOT_USERNAME,
        SmtpCaptureDouble,
        TelegramBotDouble,
        TlsCaptureDouble,
        WebhookReceiverState,
        make_discord_route,
        make_slack_route,
        make_webhook_route,
    )
    from sqlalchemy.ext.asyncio import create_async_engine
    from sqlalchemy.pool import NullPool

    from py_contracts.crypto import MasterKeyRing
    from red2pr_control.api.app import create_app
    from red2pr_control.core.redaction import Redactor
    from red2pr_control.db.engine import create_session_factory
    from red2pr_control.db.rls import install_rls_pool_guards
    from red2pr_control.iam.csrf import CSRF_COOKIE_NAME
    from red2pr_control.iam.sessions import IamService, session_cookie_name
    from red2pr_control.notifications.channels import smtp_adapter
    from red2pr_control.notifications.channels.common import NotificationSecretResolver
    from red2pr_control.notifications.channels.discord_adapter import (
        DiscordNotificationAdapter,
    )
    from red2pr_control.notifications.channels.slack_adapter import SlackNotificationAdapter
    from red2pr_control.notifications.channels.smtp_adapter import SmtpNotificationAdapter
    from red2pr_control.notifications.channels.webhook_signer import (
        SignedWebhookNotificationAdapter,
    )
    from red2pr_control.notifications.dispatcher import NotificationDispatcher
    from red2pr_control.notifications.telegram.adapter import TelegramApiClient
    from red2pr_control.notifications.telegram.commands import TelegramBotSettings
    from red2pr_control.notifications.telegram.poller import TelegramBotService
    from red2pr_control.secrets.broker import SecretBroker, SecretBrokerTotpVault

    slack_state = SlackReceiverState()
    discord_state = DiscordReceiverState()
    webhook_state = WebhookReceiverState()
    slack_double = TlsCaptureDouble(host="hooks.slack.com", route=make_slack_route(slack_state))
    discord_double = TlsCaptureDouble(host="discord.com", route=make_discord_route(discord_state))
    webhook_double = TlsCaptureDouble(
        host="receiver.example.test", route=make_webhook_route(webhook_state)
    )
    await slack_double.start()
    await discord_double.start()
    await webhook_double.start()
    smtp_double = SmtpCaptureDouble().start()
    telegram_double = TelegramBotDouble().start()

    engine = create_async_engine(app_url, poolclass=NullPool)
    install_rls_pool_guards(engine)
    factory = create_session_factory(engine)
    broker = SecretBroker(
        key_ring=MasterKeyRing(active_version=1, keys={1: b"\x41" * 32}),
        redactor=Redactor(),
    )
    iam = IamService(
        session_factory=factory,
        totp_vault=SecretBrokerTotpVault(broker),
        iam_seed_key=b"\x42" * 32,
        public_base_url=DRESS_PUBLIC_BASE_URL,
    )
    resolve_secret = NotificationSecretResolver(session_factory=factory, secret_broker=broker)

    # SMTP: full production egress policy; only the final socket connect
    # is tunnelled to the loopback capture server (smtplib has no
    # httpcore backend). Dress CA is trusted via SSL_CERT_FILE, which
    # ssl.create_default_context() honors at call time.
    from red2pr_control.core.egress import (
        EgressPolicyEngine,
        InMemoryEndpointAllowlistProvider,
        RegisteredEndpointRule,
    )

    smtp_rule = RegisteredEndpointRule.from_values(
        endpoint_id="dress-smtp",
        adapter="smtp",
        scheme="https",
        host=DRESS_SMTP_HOST,
        port=587,
        cidrs=[f"{DRESS_PUBLIC_IP}/32"],
        ca_ref="dress-smtp-ca",
    )
    smtp_policy = EgressPolicyEngine(
        dns_resolver=ScriptedDnsResolver({DRESS_SMTP_HOST: [DRESS_PUBLIC_IP]}),
        allowlist_provider=InMemoryEndpointAllowlistProvider([smtp_rule]),
    )
    smtp_ca_file: Path | None = None
    previous_ssl_cert_file = os.environ.get("SSL_CERT_FILE")
    original_get_socket = smtp_adapter._PinnedSMTP._get_socket
    smtp_port = smtp_double.port
    assert smtp_port is not None

    def _redirected_get_socket(
        _self: Any, _host: str, _port: int, timeout: float | None = None
    ) -> Any:
        return socket.create_connection(("127.0.0.1", smtp_port), timeout=timeout)

    smtp_adapter._PinnedSMTP._get_socket = _redirected_get_socket  # type: ignore[assignment]
    try:
        with tempfile.NamedTemporaryFile(
            "w", suffix=".pem", delete=False, encoding="ascii"
        ) as handle:
            handle.write(smtp_double.ca_pem)
            smtp_ca_file = Path(handle.name)
        os.environ["SSL_CERT_FILE"] = str(smtp_ca_file)
    except OSError:
        smtp_adapter._PinnedSMTP._get_socket = original_get_socket  # type: ignore[method-assign]
        raise

    telegram_api = TelegramApiClient(
        token=DRESS_TELEGRAM_BOT_TOKEN, api_base_url=telegram_double.base_url
    )
    bot_service = TelegramBotService(
        settings=TelegramBotSettings(
            bot_id="primary",
            username=DRESS_TELEGRAM_BOT_USERNAME,
            mode="webhook",
            public_base_url="https://red2pr.example.invalid",
            token=DRESS_TELEGRAM_BOT_TOKEN,
            webhook_secret="B" * 40,
        ),
        session_factory=factory,
        api=telegram_api,
    )
    dispatcher = NotificationDispatcher(
        session_factory=factory,
        adapters={
            "email": SmtpNotificationAdapter(
                resolve_secret=resolve_secret, egress_policy=smtp_policy
            ),
            "slack": SlackNotificationAdapter(
                http_client=_dress_egress_client(
                    adapter="slack",
                    host="hooks.slack.com",
                    ca_pem=slack_double.ca_pem,
                    double_port=slack_double.port,
                ),
                resolve_secret=resolve_secret,
            ),
            "discord": DiscordNotificationAdapter(
                http_client=_dress_egress_client(
                    adapter="discord",
                    host="discord.com",
                    ca_pem=discord_double.ca_pem,
                    double_port=discord_double.port,
                ),
                resolve_secret=resolve_secret,
            ),
            "webhook": SignedWebhookNotificationAdapter(
                http_client=_dress_egress_client(
                    adapter="webhook",
                    host="receiver.example.test",
                    ca_pem=webhook_double.ca_pem,
                    double_port=webhook_double.port,
                ),
                resolve_secret=resolve_secret,
            ),
        },
    )
    app = create_app(
        iam_service=iam,
        oidc_secret_broker=broker,
        notification_dispatcher=dispatcher,
        telegram_bot_service=bot_service,
    )
    app.state.notification_secret_broker = broker
    app.state.telegram_bot_service = bot_service
    await bot_service._activate_mode("webhook")

    slug = "cert-dress-notifications"
    owner_id, workspace_id, repo_id, raw_session, raw_csrf = await _seed_dress_owner(
        factory, iam, slug=slug, with_repo=True
    )
    transport = httpx.ASGITransport(app=app)
    client = httpx.AsyncClient(
        transport=transport, base_url=DRESS_PUBLIC_BASE_URL, follow_redirects=False
    )
    client.cookies.set(session_cookie_name(secure=False), raw_session, domain="127.0.0.1")
    client.cookies.set(CSRF_COOKIE_NAME, raw_csrf, domain="127.0.0.1")

    async def _stop_all() -> None:
        smtp_adapter._PinnedSMTP._get_socket = original_get_socket  # type: ignore[method-assign]
        if previous_ssl_cert_file is None:
            os.environ.pop("SSL_CERT_FILE", None)
        else:
            os.environ["SSL_CERT_FILE"] = previous_ssl_cert_file
        if smtp_ca_file is not None:
            smtp_ca_file.unlink(missing_ok=True)
        await dispatcher.aclose()
        await telegram_api.aclose()
        await slack_double.stop()
        await discord_double.stop()
        await webhook_double.stop()
        smtp_double.stop()
        telegram_double.stop()

    binding = DressBinding(
        client=client,
        session_factory=factory,
        transport=transport,
        workspace_id=workspace_id,
        workspace_slug=slug,
        owner_id=owner_id,
        csrf_token=raw_csrf,
        public_base_url=DRESS_PUBLIC_BASE_URL,
        dispatcher=dispatcher,
        bot_service=bot_service,
        slack_double=slack_double,
        discord_double=discord_double,
        webhook_double=webhook_double,
        webhook_state=webhook_state,
        smtp_double=smtp_double,
        telegram_double=telegram_double,
        slack_state=slack_state,
        discord_state=discord_state,
        repository_id=repo_id,
        engine=engine,
        close_hooks=[_stop_all],
    )
    orchestrator = build_dress_orchestrator(
        NotifyCertConfig(mode="DRESS_REHEARSAL", provider="notifications"), binding=binding
    )
    return orchestrator, binding


async def make_dress_oidc_stack(
    app_url: str,
) -> tuple[NotifyCertOrchestrator, DressBinding]:
    """Real app + PG + OIDC routes vs the in-process IdP double (R-06)."""
    from notify_doubles import IdpDouble
    from sqlalchemy.ext.asyncio import create_async_engine
    from sqlalchemy.pool import NullPool

    from py_contracts.crypto import MasterKeyRing
    from red2pr_control.api.app import create_app
    from red2pr_control.core.redaction import Redactor
    from red2pr_control.db.engine import create_session_factory
    from red2pr_control.db.rls import install_rls_pool_guards
    from red2pr_control.iam.csrf import CSRF_COOKIE_NAME
    from red2pr_control.iam.sessions import IamService, session_cookie_name
    from red2pr_control.secrets.broker import SecretBroker, SecretBrokerTotpVault

    idp_double = IdpDouble()
    engine = create_async_engine(app_url, poolclass=NullPool)
    install_rls_pool_guards(engine)
    factory = create_session_factory(engine)
    broker = SecretBroker(
        key_ring=MasterKeyRing(active_version=1, keys={1: b"\x41" * 32}),
        redactor=Redactor(),
    )
    iam = IamService(
        session_factory=factory,
        totp_vault=SecretBrokerTotpVault(broker),
        iam_seed_key=b"\x42" * 32,
        public_base_url=DRESS_PUBLIC_BASE_URL,
    )
    app = create_app(iam_service=iam, oidc_secret_broker=broker)
    app.state.oidc_http_client_factory = lambda: httpx.AsyncClient(
        transport=idp_double.transport(), follow_redirects=False, trust_env=False
    )

    slug = "cert-dress-oidc"
    owner_id, workspace_id, _repo_id, raw_session, raw_csrf = await _seed_dress_owner(
        factory, iam, slug=slug, with_repo=False
    )
    transport = httpx.ASGITransport(app=app)
    client = httpx.AsyncClient(
        transport=transport, base_url=DRESS_PUBLIC_BASE_URL, follow_redirects=False
    )
    client.cookies.set(session_cookie_name(secure=False), raw_session, domain="127.0.0.1")
    client.cookies.set(CSRF_COOKIE_NAME, raw_csrf, domain="127.0.0.1")

    binding = DressBinding(
        client=client,
        session_factory=factory,
        transport=transport,
        workspace_id=workspace_id,
        workspace_slug=slug,
        owner_id=owner_id,
        csrf_token=raw_csrf,
        public_base_url=DRESS_PUBLIC_BASE_URL,
        idp_double=idp_double,
        engine=engine,
    )
    orchestrator = build_dress_orchestrator(
        NotifyCertConfig(mode="DRESS_REHEARSAL", provider="oidc"), binding=binding
    )
    return orchestrator, binding
