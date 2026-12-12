"""C4a (PAND-56) orchestrator gates: live fail-closed, evidence schema honesty.

These tests never touch the network. They prove the LIVE path refuses
before any transport call when approval, credentials, or the approved
spend cap are missing, refuses inside CI unconditionally, and that the
evidence schema always distinguishes DRESS_REHEARSAL from LIVE.
"""

from __future__ import annotations

import json
from decimal import Decimal

import pytest
from cert_doubles import DRESS_WEBHOOK_SECRET, GitHubDouble, make_dress_github_stack
from cert_orchestrator import (
    CertConfig,
    build_dress_orchestrator,
    build_live_orchestrator,
    gate_problems,
)

FULL_LIVE_CREDS = {
    "github_app_pem": "-----BEGIN RSA PRIVATE KEY-----\nfake\n-----END RSA PRIVATE KEY-----\n",
    "github_app_id": "123456",
    "github_installation_id": "99001",
    "webhook_secret": "live-webhook-secret-0123456789abcdef",
    "meta_api_key": "live-meta-key-fixture",
}


def _live_config(**overrides: object) -> CertConfig:
    kwargs: dict[str, object] = {
        "mode": "LIVE",
        "provider": "github",
        "approval_id": "owner-ticket-56",
        "spend_cap_usd": Decimal("5.00"),
        "base_url": "https://api.github.com",
        "repo_full_name": "cert-owner/cert-repo",
        "required_checks": ("cert-ci",),
    }
    kwargs.update(overrides)
    return CertConfig(**kwargs)  # type: ignore[arg-type]


def test_live_gate_requires_approval() -> None:
    problems = gate_problems(_live_config(approval_id=""), credentials_present=FULL_LIVE_CREDS)
    assert any("approval" in p for p in problems), problems


@pytest.mark.parametrize(
    "missing",
    ["github_app_pem", "github_app_id", "github_installation_id", "webhook_secret", "meta_api_key"],
)
def test_live_gate_requires_every_credential(missing: str) -> None:
    creds = {k: v for k, v in FULL_LIVE_CREDS.items() if k != missing}
    problems = gate_problems(_live_config(), credentials_present=creds)
    assert problems, f"missing {missing} must fail closed"
    assert missing in " ".join(problems), problems


@pytest.mark.parametrize("cap", [None, Decimal("0"), Decimal("-1"), Decimal("1000.01")])
def test_live_gate_requires_plausible_spend_cap(cap: Decimal | None) -> None:
    problems = gate_problems(_live_config(spend_cap_usd=cap), credentials_present=FULL_LIVE_CREDS)
    assert any("spend cap" in p for p in problems), problems


def test_live_gate_refuses_in_ci_even_when_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    problems = gate_problems(_live_config(), credentials_present=FULL_LIVE_CREDS, in_ci=True)
    assert any("CI" in p for p in problems), problems
    # Env detection path: CI=true in the environment refuses by default.
    monkeypatch.setenv("CI", "true")
    env_problems = gate_problems(_live_config(), credentials_present=FULL_LIVE_CREDS)
    assert any("CI" in p for p in env_problems), env_problems


def test_live_gate_passes_when_complete_outside_ci() -> None:
    assert gate_problems(_live_config(), credentials_present=FULL_LIVE_CREDS, in_ci=False) == []


def test_dress_gate_requires_bound_doubles() -> None:
    cfg = CertConfig(
        mode="DRESS_REHEARSAL",
        provider="github",
        spend_cap_usd=Decimal("1.00"),
        base_url="https://api.github.com",
        repo_full_name="cert-owner/cert-repo",
        required_checks=("cert-ci",),
    )
    problems = gate_problems(cfg, credentials_present={}, doubles_bound=False)
    assert any("double" in p.lower() for p in problems), problems
    assert gate_problems(cfg, credentials_present={}, doubles_bound=True) == []


@pytest.mark.asyncio
async def test_live_run_without_credentials_is_blocked_before_any_leg() -> None:
    # Structural zero-network proof: the gate short-circuits run() before
    # leg execution, so every leg stays NOT_RUN and no adapter is called.
    cfg = _live_config(approval_id="")
    orch = build_live_orchestrator(cfg, credentials={})
    report = await orch.run()
    assert report.overall == "BLOCKED"
    assert report.mode == "LIVE"
    payload = report.to_dict()
    assert payload["mode"] == "LIVE"
    assert payload["overall"] == "BLOCKED"
    assert payload["legs"][0]["id"] == "live_gate"
    assert payload["legs"][0]["status"] == "FAIL"
    assert "approval" in payload["legs"][0]["detail"]
    assert all(leg["status"] == "NOT_RUN" for leg in payload["legs"][1:])


@pytest.mark.asyncio
async def test_dress_run_evidence_is_flagged_and_secret_free() -> None:
    orch, _double = make_dress_github_stack()
    report = await orch.run()
    assert report.overall == "PASS", [
        (leg.id, leg.status, leg.detail) for leg in report.legs if leg.status != "PASS"
    ]
    payload = report.to_dict()
    assert payload["schema_version"] == "live-cert-evidence.v1"
    assert payload["mode"] == "DRESS_REHEARSAL"
    assert payload["provider"] == "github"
    blob = json.dumps(payload)
    assert "DRESS_REHEARSAL" in blob
    # Dress fixtures secrets and minted tokens must never leak into evidence.
    assert DRESS_WEBHOOK_SECRET.decode() not in blob
    assert "cert-dress-github-token" not in blob
    assert "BEGIN RSA PRIVATE KEY" not in blob
    leg_ids = [leg["id"] for leg in payload["legs"]]
    for expected in (
        "bootstrap_totp_step_up",
        "connect_provider",
        "repo_policy_required_checks",
        "push_seeded_failing_commit",
        "webhook_ingest",
        "sandbox_ab_verification",
        "meta_diagnosis_patch",
        "approval_gate",
        "draft_pr_mr",
        "v08_remote_ci",
        "negative_fork_block",
        "negative_replay_dedup",
        "negative_revocation_mid_flow",
        "cleanup",
    ):
        assert expected in leg_ids, expected
    assert all(leg["status"] == "PASS" for leg in payload["legs"])


def test_live_orchestrator_builder_refuses_dress_mode() -> None:
    dress_cfg = CertConfig(
        mode="DRESS_REHEARSAL",
        provider="github",
        spend_cap_usd=Decimal("1.00"),
        base_url="https://api.github.com",
        repo_full_name="cert-owner/cert-repo",
        required_checks=("cert-ci",),
    )
    with pytest.raises(ValueError, match="LIVE"):
        build_live_orchestrator(dress_cfg, credentials=FULL_LIVE_CREDS)


def test_dress_builder_requires_double_transport() -> None:
    cfg = CertConfig(
        mode="DRESS_REHEARSAL",
        provider="github",
        spend_cap_usd=Decimal("1.00"),
        base_url="https://api.github.com",
        repo_full_name="cert-owner/cert-repo",
        required_checks=("cert-ci",),
    )
    with pytest.raises(ValueError, match="double"):
        build_dress_orchestrator(cfg, double=GitHubDouble(), bound=False)


@pytest.mark.asyncio
async def test_live_revocation_leg_blocked_without_double() -> None:
    """R2: fully credentialed LIVE orchestrator must BLOCK, never crash."""
    orch = build_live_orchestrator(_live_config(), credentials=FULL_LIVE_CREDS)
    leg = await orch._leg_negative_revocation_mid_flow()
    assert leg.status == "BLOCKED"
    assert "out-of-band" in leg.detail


@pytest.mark.asyncio
async def test_live_pricing_resolution_never_uses_dress_fixture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R1: LIVE resolves pricing only from the canonical catalog."""
    from cert_orchestrator import DRESS_PRICING_RATE

    from red2pr_control.core.pricing_catalog import LiteLlmPricingCatalog

    async def _noop_refresh(self: LiteLlmPricingCatalog) -> None:
        return None

    monkeypatch.setattr(LiteLlmPricingCatalog, "refresh_once", _noop_refresh)
    orch = build_live_orchestrator(_live_config(), credentials=FULL_LIVE_CREDS)
    assert orch._meta is not None and orch._meta.pricing_rate is None
    rate = await orch._resolve_meta_pricing("muse-spark-1.3")
    assert rate is None, "empty canonical catalog must fail closed, never fall back to dress"
    dress_orch, _double = make_dress_github_stack()
    dress_rate = await dress_orch._resolve_meta_pricing("muse-spark-1.3")
    assert dress_rate is not None
    assert dress_rate.pricing_revision == DRESS_PRICING_RATE.pricing_revision
    assert dress_rate.pricing_revision == "cert-dress-pricing-v1"
