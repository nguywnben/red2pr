"""C4b (PAND-58) notification dress rehearsal: 6 channels through the
product API and dispatcher against local doubles.

Drives the real FastAPI app + PostgreSQL + NotificationDispatcher +
production channel adapters: consent grants and destination
configuration via API, confirmed test sends, Telegram link +
web-confirm, a real repair.blocked outbox event accepted on all six
channels, receiver-verified receipts, and revocation suppression
within 5 seconds. Flagged DRESS_REHEARSAL; no real network.
"""

from __future__ import annotations

import json

from dress_db import LabDatabase, lab_database, migrated_database
from notify_cert_orchestrator import make_dress_notifications_stack
from notify_doubles import DRESS_SMTP_PASSWORD

__all__ = ["LabDatabase", "lab_database", "migrated_database"]


async def test_dress_notifications_walk_all_six_channels(
    migrated_database: LabDatabase,
) -> None:
    orch, binding = await make_dress_notifications_stack(migrated_database.app_url)
    try:
        report = await orch.run()
        failures = [(leg.id, leg.status, leg.detail) for leg in report.legs if leg.status != "PASS"]
        assert report.overall == "PASS", failures
        payload = report.to_dict()
        assert payload["schema_version"] == "live-cert-evidence.v1"
        assert payload["mode"] == "DRESS_REHEARSAL"
        assert payload["provider"] == "notifications"
        blob = json.dumps(payload)
        assert "DRESS_REHEARSAL" in blob
        assert DRESS_SMTP_PASSWORD not in blob
        assert "abcdefghijklmnopqrstuv" not in blob

        by_id = {leg["id"]: leg for leg in payload["legs"]}
        dispatch = by_id["repair_event_dispatch"]["evidence"]
        for channel in ("in_app", "slack", "discord", "email", "telegram", "webhook"):
            assert dispatch[channel]["state"] == "accepted", channel
        assert dispatch["inbox_visible"] is True

        receipts = by_id["receiver_receipts"]["evidence"]
        for channel in ("in_app", "slack", "discord", "email", "telegram", "webhook"):
            assert receipts[channel]["verified"] is True, channel

        telegram = by_id["telegram_link_web_confirm"]["evidence"]
        assert telegram["link_status"] == "linked"
        assert telegram["pause"]["repo_paused"] is True
        assert telegram["resume"]["repo_paused"] is False

        revocation = by_id["revocation_suppression"]["evidence"]
        assert revocation["slack_state"] == "suppressed"
        assert revocation["slack_error_code"] == "notification_consent_revoked"
        assert revocation["elapsed_seconds"] <= 5.0
        assert revocation["slack_messages_after"] == revocation["slack_messages_before"]
    finally:
        await binding.aclose()
