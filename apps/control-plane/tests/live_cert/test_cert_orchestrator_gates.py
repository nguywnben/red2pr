"""C4a (PAND-56) orchestrator gates: live fail-closed, evidence schema honesty.

These tests never touch the network. They prove the LIVE path refuses
before any transport call when approval, credentials, or the approved
spend cap are missing, refuses inside CI unconditionally, and that the
evidence schema always distinguishes DRESS_REHEARSAL from LIVE.
"""

from __future__ import annotations

import json
from decimal import Decimal
from typing import Any, cast

import pytest
from cert_doubles import DRESS_WEBHOOK_SECRET, GitHubDouble, make_dress_github_stack
from cert_orchestrator import (
    CertConfig,
    build_dress_orchestrator,
    build_live_orchestrator,
    gate_problems,
)

from red2pr_control.integrations.base import ProviderRunRecord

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


def test_adapter_evidence_level_stamped() -> None:
    """PAND-157/I2: adapter legs are stamped evidence_level=adapter (I1 design)."""
    from cert_orchestrator import CertReport, LegResult

    report = CertReport("LIVE", "github", "run-x", [LegResult("a", "PASS")])
    payload = report.to_dict()
    assert payload["evidence_level"] == "adapter"
    assert payload["legs"][0]["evidence_level"] == "adapter"
    assert payload["schema_version"] == "live-cert-evidence.v1"


class _FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += seconds


def _check(status: str, conclusion: str | None, sha: str) -> object:
    from red2pr_control.integrations.base import ProviderRemoteCheckRecord

    return ProviderRemoteCheckRecord(
        external_check_id=f"chk-{status}",
        name="cert-ci",
        head_sha=sha,
        status=status,
        conclusion=conclusion,
    )


def _both_checks(status: str, conclusion: str | None, sha: str) -> list[object]:
    from red2pr_control.integrations.base import ProviderRemoteCheckRecord

    return [
        ProviderRemoteCheckRecord(
            external_check_id=f"chk-{name}-{status}",
            name=name,
            head_sha=sha,
            status=status,
            conclusion=conclusion,
        )
        for name in ("cert-ci", "cert-unit")
    ]


class _ScriptedChecksAdapter:
    """Adapter stub: get_remote_checks returns scripted sequences in order."""

    def __init__(self, script: list[list[object]]) -> None:
        self._script = list(script)
        self.calls = 0

    async def get_remote_checks(self, *_args: object, **_kwargs: object) -> list[object]:
        self.calls += 1
        if len(self._script) > 1:
            return self._script.pop(0)
        return self._script[0]


@pytest.mark.asyncio
async def test_v08_leg_bounded_wait_pending_then_passed() -> None:
    """Pending checks are waited on, not FAILed; polling never re-calls Meta."""
    orch, _double = make_dress_github_stack()
    clock = _FakeClock()
    orch._sleep = clock.sleep
    orch._monotonic = clock.monotonic
    sha = "f" * 40
    orch._state["draft_done"] = True
    orch._state["fix_sha"] = sha
    orch._github = cast(
        Any,
        _ScriptedChecksAdapter(
            [
                _both_checks("queued", None, sha),
                _both_checks("in_progress", None, sha),
                _both_checks("completed", "success", sha),
            ]
        ),
    )
    leg = await orch._leg_v08_remote_ci()
    assert leg.status == "PASS", leg.detail
    assert leg.evidence["outcome"] == "passed"
    assert leg.evidence["attempts"] == 3


@pytest.mark.asyncio
async def test_v08_leg_deadline_while_pending_is_blocked_not_fail() -> None:
    """Deadline expiry while pending = timing BLOCKED, never a product FAIL."""
    orch, _double = make_dress_github_stack()
    clock = _FakeClock()
    orch._sleep = clock.sleep
    orch._monotonic = clock.monotonic
    orch._config = orch._config.__class__(
        **{
            **orch._config.__dict__,
            "remote_ci_deadline_seconds": 10.0,
            "remote_ci_poll_interval_seconds": 5.0,
        }
    )
    sha = "f" * 40
    orch._state["draft_done"] = True
    orch._state["fix_sha"] = sha
    orch._github = cast(Any, _ScriptedChecksAdapter([_both_checks("queued", None, sha)]))
    leg = await orch._leg_v08_remote_ci()
    assert leg.status == "BLOCKED", leg.detail
    assert "BLOCKED" in leg.detail
    assert "timing" in leg.detail.lower()


@pytest.mark.asyncio
async def test_v08_leg_terminal_failure_is_fail() -> None:
    orch, _double = make_dress_github_stack()
    clock = _FakeClock()
    orch._sleep = clock.sleep
    orch._monotonic = clock.monotonic
    sha = "f" * 40
    orch._state["draft_done"] = True
    orch._state["fix_sha"] = sha
    orch._github = cast(Any, _ScriptedChecksAdapter([_both_checks("completed", "failure", sha)]))
    leg = await orch._leg_v08_remote_ci()
    assert leg.status == "FAIL", leg.detail


class _ScriptedWebhookAdapter:
    """Adapter stub scripting poll_runs run progression for webhook_ingest."""

    def __init__(self, runs: list[ProviderRunRecord]) -> None:
        self._runs = list(runs)
        self.poll_calls = 0

    async def verify_webhook(
        self, *_args: object, raw_body: bytes = b"", **_kwargs: object
    ) -> bool:
        return not raw_body.endswith(b" ")

    async def poll_runs(self, *_args: object, **_kwargs: object) -> object:
        from red2pr_control.integrations.base import (
            ProviderPollItem,
            ProviderPollRunsResult,
        )

        self.poll_calls += 1
        run = self._runs.pop(0) if len(self._runs) > 1 else self._runs[0]
        return ProviderPollRunsResult(items=(ProviderPollItem(run=run),))

    async def get_run(self, *_args: object, **_kwargs: object) -> object:
        return self._runs[0] if len(self._runs) == 1 else self._runs[-1]


def _run_record(status: str, conclusion: str | None, sha: str) -> ProviderRunRecord:
    from red2pr_control.integrations.base import ProviderRunRecord

    return ProviderRunRecord(
        external_run_id="run-1",
        attempt_key="run-1-1",
        head_sha=sha,
        ref="red2pr/cert-failing",
        event_type="push",
        status=status,
        conclusion=conclusion,
        jobs_complete=status == "completed",
    )


@pytest.mark.asyncio
async def test_webhook_leg_waits_for_run_to_conclude_failure() -> None:
    """In-progress seeded run is waited on (CR Required, PAND-157 fix round)."""
    orch, _double = make_dress_github_stack()
    clock = _FakeClock()
    orch._sleep = clock.sleep
    orch._monotonic = clock.monotonic
    sha = "e" * 40
    orch._state["pushed"] = True
    orch._state["failing_sha"] = sha
    orch._github = cast(
        Any,
        _ScriptedWebhookAdapter(
            [
                _run_record("queued", None, sha),
                _run_record("in_progress", None, sha),
                _run_record("completed", "failure", sha),
            ]
        ),
    )
    leg = await orch._leg_webhook_ingest()
    assert leg.status == "PASS", leg.detail
    assert leg.evidence["poll_attempts"] == 3


@pytest.mark.asyncio
async def test_webhook_leg_deadline_while_in_progress_is_blocked() -> None:
    """Deadline expiry while the seeded run is in progress = timing BLOCKED."""
    orch, _double = make_dress_github_stack()
    clock = _FakeClock()
    orch._sleep = clock.sleep
    orch._monotonic = clock.monotonic
    orch._config = orch._config.__class__(
        **{
            **orch._config.__dict__,
            "remote_ci_deadline_seconds": 10.0,
            "remote_ci_poll_interval_seconds": 5.0,
        }
    )
    sha = "e" * 40
    orch._state["pushed"] = True
    orch._state["failing_sha"] = sha
    orch._github = cast(Any, _ScriptedWebhookAdapter([_run_record("in_progress", None, sha)]))
    leg = await orch._leg_webhook_ingest()
    assert leg.status == "BLOCKED", leg.detail
    assert "timing BLOCKED" in leg.detail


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
