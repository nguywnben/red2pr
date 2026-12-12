"""C4b (PAND-58) R-06 OIDC dress rehearsal against the in-process IdP double.

Configures the provider and group mapping through the product API,
drives the Authorization Code + PKCE flow (authorize redirect ->
IdP code -> form_post callback -> session), asserts the
group->role grant, and proves deprovisioning on group removal.
Flagged DRESS_REHEARSAL; no real network.
"""

from __future__ import annotations

import json

from dress_db import LabDatabase, lab_database, migrated_database
from notify_cert_orchestrator import make_dress_oidc_stack
from notify_doubles import DRESS_OIDC_CLIENT_SECRET

__all__ = ["LabDatabase", "lab_database", "migrated_database"]


async def test_dress_oidc_pkce_group_role_deprovisioning(
    migrated_database: LabDatabase,
) -> None:
    orch, binding = await make_dress_oidc_stack(migrated_database.app_url)
    try:
        report = await orch.run()
        failures = [(leg.id, leg.status, leg.detail) for leg in report.legs if leg.status != "PASS"]
        assert report.overall == "PASS", failures
        payload = report.to_dict()
        assert payload["schema_version"] == "live-cert-evidence.v1"
        assert payload["mode"] == "DRESS_REHEARSAL"
        assert payload["provider"] == "oidc"
        blob = json.dumps(payload)
        assert DRESS_OIDC_CLIENT_SECRET not in blob

        by_id = {leg["id"]: leg for leg in payload["legs"]}
        assert by_id["configure_provider"]["evidence"]["secret_echoed"] is False
        assert by_id["probe_discovery"]["evidence"]["status"] == "enabled"

        login = by_id["pkce_login"]["evidence"]
        assert login["code_challenge_method"] == "S256"
        assert login["response_mode"] == "form_post"
        assert login["pkce_verified"] is True
        assert login["client_auth_verified"] is True
        assert login["replay_rejected"] is True
        assert login["me_email"] == "alice@example.test"

        role = by_id["group_role_enforced"]["evidence"]
        assert role["membership_role"] == "reviewer"
        assert role["grant_present"] is True
        assert role["read_status"] == 200
        assert role["write_status"] == 403

        deprovisioned = by_id["deprovisioning"]["evidence"]
        assert deprovisioned["layer"] == "idp_group_removal_relogin"
        assert deprovisioned["membership_role_after"] is None
        assert deprovisioned["grant_present_after"] is False
        assert deprovisioned["stale_session_status"] == 401

        cleanup = by_id["cleanup"]["evidence"]
        assert cleanup["provider_status"] == "disabled"
        assert cleanup["authorize_after_disable_status"] == 403
    finally:
        await binding.aclose()
