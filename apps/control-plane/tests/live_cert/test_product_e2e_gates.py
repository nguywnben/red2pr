"""PAND-157 (I2) product-E2E gates: fail-closed, bounded wait, evidence separation.

These tests never touch the network. The dress run drives the product
orchestrator against in-memory stack/seeder doubles through the same
HTTP-shaped client contract the LIVE path uses; dress evidence is
stamped DRESS_REHEARSAL and can never read as a product PASS.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path

import pytest
from product_e2e_orchestrator import ProductE2EConfig, ProductE2EOrchestrator

LIVE_CREDS: dict[str, bool] = {
    "has_bootstrap_token": True,
    "has_owner_login": False,
    "has_github_app_credentials": True,
    "has_webhook_secret": True,
    "has_meta_api_key": True,
}


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += seconds


def _live_config(**overrides: object) -> ProductE2EConfig:
    from typing import Any

    kwargs: dict[str, Any] = {
        "mode": "LIVE",
        "approval_id": "owner-ticket-157",
        "stack_url": "https://stack.example.test",
        "workspace_slug": "cert-e2e",
        "candidate_sha": "9469e9b18362322abdd4c784caf921ec0af86592",
        "repo_full_name": "cert-owner/cert-repo",
        "required_checks": ("cert-ci", "cert-unit"),
        "spend_cap_usd": Decimal("5.00"),
        "deadline_seconds": 60.0,
        "poll_interval_seconds": 5.0,
        **LIVE_CREDS,
    }
    kwargs.update(overrides)
    return ProductE2EConfig(**kwargs)


def test_product_gate_requires_approval_and_credentials() -> None:
    from product_e2e_orchestrator import product_gate_problems

    assert any(
        "approval" in p for p in product_gate_problems(_live_config(approval_id=""), LIVE_CREDS)
    )
    no_meta = {**LIVE_CREDS, "has_meta_api_key": False}
    assert any("meta" in p.lower() for p in product_gate_problems(_live_config(), no_meta))
    no_stack = {**LIVE_CREDS, "has_bootstrap_token": False, "has_owner_login": False}
    assert product_gate_problems(_live_config(), no_stack)
    assert product_gate_problems(
        _live_config(stack_url=""),
        LIVE_CREDS,
        in_ci=False,
    )


def test_product_gate_refuses_ci_and_bad_deadline() -> None:
    from product_e2e_orchestrator import product_gate_problems

    problems = product_gate_problems(_live_config(), LIVE_CREDS, in_ci=True)
    assert any("CI" in p for p in problems), problems
    bad = product_gate_problems(_live_config(deadline_seconds=0), LIVE_CREDS, in_ci=False)
    assert any("deadline" in p for p in bad), bad
    assert product_gate_problems(_live_config(), LIVE_CREDS, in_ci=False) == []


def test_product_gate_dress_requires_bound_doubles() -> None:
    from product_e2e_orchestrator import ProductE2EConfig, product_gate_problems

    cfg = ProductE2EConfig(mode="DRESS_REHEARSAL", required_checks=("cert-ci",))
    assert any("double" in p.lower() for p in product_gate_problems(cfg, {}, doubles_bound=False))
    assert product_gate_problems(cfg, {}, doubles_bound=True) == []


@pytest.mark.asyncio
async def test_bounded_wait_queued_then_success() -> None:
    from bounded_wait import BoundedWaitConfig, classify_remote_outcome, wait_bounded

    clock = FakeClock()
    states = iter(["queued", "in_progress", "passed"])

    async def poll() -> str:
        return next(states)

    result = await wait_bounded(
        config=BoundedWaitConfig(deadline_seconds=100.0, poll_interval_seconds=10.0),
        poll=poll,
        classify=classify_remote_outcome,
        sleep=clock.sleep,
        monotonic=clock.monotonic,
    )
    assert result.status == "PASS"
    assert result.value == "passed"
    assert result.attempts == 3


@pytest.mark.asyncio
async def test_bounded_wait_deadline_is_blocked_never_fail() -> None:
    from bounded_wait import BoundedWaitConfig, classify_remote_outcome, wait_bounded

    clock = FakeClock()

    async def poll() -> str:
        return "queued"

    result = await wait_bounded(
        config=BoundedWaitConfig(deadline_seconds=10.0, poll_interval_seconds=5.0),
        poll=poll,
        classify=classify_remote_outcome,
        sleep=clock.sleep,
        monotonic=clock.monotonic,
    )
    assert result.status == "BLOCKED"
    assert result.terminal is None


@pytest.mark.asyncio
async def test_bounded_wait_terminal_failure_is_fail() -> None:
    from bounded_wait import BoundedWaitConfig, classify_remote_outcome, wait_bounded

    clock = FakeClock()

    async def poll() -> str:
        return "failed"

    result = await wait_bounded(
        config=BoundedWaitConfig(deadline_seconds=10.0, poll_interval_seconds=5.0),
        poll=poll,
        classify=classify_remote_outcome,
        sleep=clock.sleep,
        monotonic=clock.monotonic,
    )
    assert result.status == "FAIL"
    assert result.attempts == 1


def test_scenario_assets_shape() -> None:
    from product_e2e_orchestrator import SCENARIO_WORKFLOW_PATH, load_scenario_files

    files = load_scenario_files()
    assert files["src/calc.py"] == "def add(a: int, b: int) -> int:\n    return 0\n"
    assert "assert add(2, 2) == 4" in files["tests/test_calc.py"]
    workflow = files[SCENARIO_WORKFLOW_PATH]
    assert "cert-ci:" in workflow
    assert "cert-unit:" in workflow
    assert "python -m pytest -q" in workflow
    assert "red2pr-cert-scenario" in files["pyproject.toml"]


@pytest.mark.asyncio
async def test_scenario_red_then_green_plain_pytest(tmp_path: Path) -> None:
    """Seeded scenario is red as-is; the corrected calc (test-side fix) is green."""
    from product_e2e_orchestrator import load_scenario_files

    files = load_scenario_files()
    work = tmp_path / "scenario"
    for rel, content in files.items():
        target = work / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    red = subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
        cwd=work,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert red.returncode != 0, red.stdout + red.stderr
    # Test-side correction only: proves the scenario's defect is fixable.
    # The product harness never seeds expected patch text (I1 finding 1).
    (work / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    green = subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
        cwd=work,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert green.returncode == 0, green.stdout + green.stderr


# ---------------------------------------------------------------------------
# Dress run against in-memory stack/seeder doubles (same client contract
# the LIVE path uses). The fake stack persists repair/approval/publication
# records and advances them across bounded-wait polls; the decision leg
# refuses before a step-up, exactly like the deployed router.
# ---------------------------------------------------------------------------

REPAIR_ID = "11111111-1111-4111-8111-111111111111"
APPROVAL_ID = "22222222-2222-4222-8222-222222222222"
PUBLICATION_ID = "33333333-3333-4333-8333-333333333333"
PATCH_DIGEST = "a" * 64
SEED_SHA = "b" * 40
FIX_SHA = "c" * 40
BROKEN = "def add(a, b):\n    return 0\n"
FIXED = "def add(a, b):\n    return a + b\n"


class _Resp:
    def __init__(self, status_code: int, payload: object) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> object:
        return self._payload


class FakeSeeder:
    def __init__(self) -> None:
        self.files: dict[str, str] = {}
        self.fix_files: dict[str, str] = {}

    async def seed_broken_main(self, *, repo_full_name: str, files: Mapping[str, str]) -> str:
        self.files = dict(files)
        return SEED_SHA

    async def fetch_file(self, *, repo_full_name: str, path: str, ref: str) -> str | None:
        if ref == FIX_SHA:
            return self.fix_files.get(path)
        return self.files.get(path)


class FakeStack:
    """Scripted deployed-stack double with persisted records."""

    def __init__(self) -> None:
        self.repair_polls = 0
        self.remote_polls = 0
        self.stepped_up = False
        self.decided = False
        self.connection_id = ""
        self.repository_id = "44444444-4444-4444-8444-444444444444"
        self.consent_id = "55555555-5555-4555-8555-555555555555"
        self.mutating_calls: list[str] = []
        self.paths: list[str] = []
        # PAND-160 (b): digest served by the persisted-approval re-read.
        # None means the honest default (the recorded PATCH_DIGEST).
        self.approval_digest_override: str | None = None
        # CR optional: lagging approval status served by the re-read.
        self.approval_status_override: str | None = None

    def _repair(self, state: str) -> dict[str, object]:
        proof = {
            "awaiting_approval": "locally_verified",
            "remote_validating": "locally_verified",
            "remote_verified": "remotely_verified",
        }.get(state, "none")
        return {
            "id": REPAIR_ID,
            "repository_id": self.repository_id,
            "run_id": "66666666-6666-4666-8666-666666666666",
            "state": state,
            "proof_grade": proof,
            "remote_status": "not_published",
            "policy_revision": 2,
            "base_sha": SEED_SHA,
            "target_ref": "main",
            "budget_id": "77777777-7777-4777-8777-777777777777",
            "version": 3,
        }

    async def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: object = None,
    ) -> _Resp:
        method = method.upper()
        self.paths.append(path)
        path_only = path.split("?")[0]
        if method != "GET":
            self.mutating_calls.append(f"{method} {path_only}")
        if path_only == "/api/v1/system/health":
            return _Resp(200, {"status": "ok"})
        if path_only == "/api/v1/auth/csrf":
            return _Resp(200, {"csrf_token": "dress-csrf", "bootstrap_claim_required": True})
        if path_only == "/api/v1/setup/claim" and method == "POST":
            return _Resp(
                201,
                {
                    "user": {"id": "owner-1"},
                    "session": {"id": "sess-1"},
                    "csrf_token": "dress-csrf",
                    "is_instance_owner": True,
                },
            )
        if path_only == "/api/v1/me/mfa" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            if "otp" in body:
                return _Resp(200, {"status": "active", "user": {"id": "owner-1"}})
            from red2pr_control.iam.mfa import generate_totp_secret

            _raw, b32 = generate_totp_secret()
            return _Resp(
                200,
                {
                    "status": "enrollment_pending",
                    "challenge_id": "88888888-8888-4888-8888-888888888888",
                    "secret_base32": b32,
                    "otpauth_uri": "otpauth://totp/Red2PR:dress?secret=" + b32,
                    "expires_at": "2030-01-01T00:00:00Z",
                },
            )
        if path_only == "/api/v1/auth/step-up" and method == "POST":
            self.stepped_up = True
            return _Resp(
                200,
                {
                    "session": {"id": "sess-2"},
                    "csrf_token": "dress-csrf-2",
                    "step_up_expires_at": "2030-01-01T00:00:00Z",
                },
            )
        if path_only == "/api/v1/workspaces" and method == "GET":
            return _Resp(
                200,
                {
                    "items": [
                        {
                            "id": "99999999-9999-4999-8999-999999999999",
                            "name": "Cert E2E",
                            "slug": "cert-e2e",
                            "status": "active",
                            "version": 1,
                        }
                    ],
                    "next_cursor": None,
                    "snapshot_at": "2030-01-01T00:00:00Z",
                },
            )
        if path_only == "/api/v1/workspaces" and method == "POST":
            return _Resp(
                201,
                {
                    "id": "99999999-9999-4999-8999-999999999999",
                    "name": "Cert E2E",
                    "slug": "cert-e2e",
                    "status": "active",
                    "version": 1,
                },
            )
        if path_only.endswith("/integrations") and method == "GET":
            return _Resp(
                200, {"items": [], "next_cursor": None, "snapshot_at": "2030-01-01T00:00:00Z"}
            )
        if path_only.endswith("/integrations") and method == "POST":
            self.connection_id = "conn-dress-1"
            return _Resp(
                201,
                {
                    "id": self.connection_id,
                    "provider": "github",
                    "status": "connected",
                    "version": 1,
                },
            )
        if path_only.endswith("/probes") and method == "POST":
            return _Resp(200, {"status": "ok"})
        if path_only.endswith("/sync") and method == "POST":
            return _Resp(200, {"status": "ok", "synced_repositories": 1})
        if path_only.endswith("/repositories") and method == "GET":
            return _Resp(
                200,
                {
                    "items": [
                        {
                            "id": self.repository_id,
                            "connection_id": self.connection_id or "conn-dress-1",
                            "name": "cert-owner/cert-repo",
                            "external_id": "12345",
                            "version": 1,
                        }
                    ],
                    "next_cursor": None,
                    "snapshot_at": "2030-01-01T00:00:00Z",
                },
            )
        if path_only.endswith("/models") and method == "GET":
            return _Resp(200, {"version": 1, "models": [], "budget_policy": {}, "recent_usage": []})
        if path_only.endswith("/models/consents") and method == "POST":
            return _Resp(201, {"id": self.consent_id, "destination": "https://api.meta.ai"})
        if path_only.endswith("/models/config") and method == "PATCH":
            return _Resp(200, {"receipt": {"id": "rcpt-1"}, "models_state": {"version": 2}})
        if path_only.endswith("/policy") and method == "GET":
            return _Resp(
                200,
                {
                    "repository_id": self.repository_id,
                    "workspace_id": "99999999-9999-4999-8999-999999999999",
                    "current_revision": 1,
                    "mode": "monitor",
                    "paused": False,
                    "policy": {
                        "branch_allowlist": [],
                        "branch_denylist": [],
                        "file_allowlist": [],
                        "file_denylist": [],
                        "sensitive_rules": [],
                        "required_check_names": [],
                        "allow_test_edits": False,
                        "allow_config_edits": False,
                        "max_attempts": 2,
                        "max_diff_lines": 500,
                        "require_baseline": True,
                        "inference_consent_id": None,
                        "runtime_profile_id": "python-pytest-linux",
                    },
                    "effective_policy": {},
                    "readiness_gates": {},
                    "revisions": [],
                },
            )
        if path_only.endswith("/policy") and method == "PATCH":
            return _Resp(200, {"current_revision": 2, "mode": "approval"})
        if path_only == "/api/v1/system/workers/enrollments" and method == "POST":
            return _Resp(
                201,
                {
                    "enrollment_id": "enroll-dress-1",
                    "enrollment_token": "dress-token-secret",
                    "trust_domain": "red2pr-cert-e2e",
                    "profile_ids": ["python-pytest-linux"],
                    "isolation_mode": "oci_rootless",
                    "expires_at": "2030-01-01T01:00:00Z",
                    "ca_cert_pem": "-----BEGIN CERTIFICATE-----\ndress\n-----END CERTIFICATE-----",
                },
            )
        if path_only.endswith("/repairs") and method == "GET":
            self.repair_polls += 1
            if self.repair_polls < 2:
                return _Resp(
                    200, {"items": [], "next_cursor": None, "snapshot_at": "2030-01-01T00:00:00Z"}
                )
            state = "awaiting_approval" if not self.decided else "remote_validating"
            if self.decided and self.remote_polls >= 2:
                state = "remote_verified"
            return _Resp(
                200,
                {
                    "items": [self._repair(state)],
                    "next_cursor": None,
                    "snapshot_at": "2030-01-01T00:00:00Z",
                },
            )
        if path_only.endswith(f"/repairs/{REPAIR_ID}") and method == "GET":
            state = "awaiting_approval" if not self.decided else "remote_validating"
            if self.decided and self.remote_polls >= 2:
                state = "remote_verified"
            return _Resp(200, self._repair(state))
        if path_only.endswith(f"/approvals/{APPROVAL_ID}") and method == "GET":
            # Single persisted-approval read (production router exposes it):
            # the crosscheck re-GETs this record instead of trusting state.
            return _Resp(
                200,
                {
                    "id": APPROVAL_ID,
                    "repository_id": self.repository_id,
                    "repair_id": REPAIR_ID,
                    "intent_type": "publish_draft_pr",
                    "patch_digest": self.approval_digest_override or PATCH_DIGEST,
                    "base_sha": SEED_SHA,
                    "target_ref": "main",
                    "policy_revision": 2,
                    "expires_at": "2030-01-02T00:00:00Z",
                    "status": self.approval_status_override
                    or ("approved" if self.decided else "pending"),
                    "version": 2 if self.decided else 1,
                },
            )
        if path_only.endswith("/approvals") and method == "GET":
            if self.decided:
                return _Resp(
                    200, {"items": [], "next_cursor": None, "snapshot_at": "2030-01-01T00:00:00Z"}
                )
            return _Resp(
                200,
                {
                    "items": [
                        {
                            "approval": {
                                "id": APPROVAL_ID,
                                "repository_id": self.repository_id,
                                "repair_id": REPAIR_ID,
                                "intent_type": "publish_draft_pr",
                                "patch_digest": PATCH_DIGEST,
                                "base_sha": SEED_SHA,
                                "target_ref": "main",
                                "policy_revision": 2,
                                "expires_at": "2030-01-02T00:00:00Z",
                                "status": "pending",
                                "version": 1,
                            },
                            "requested_by": "owner-1",
                            "risk_level": "medium",
                            "scope_description": "draft PR",
                            "sensitive_change": False,
                        }
                    ],
                    "next_cursor": None,
                    "snapshot_at": "2030-01-01T00:00:00Z",
                },
            )
        if path_only.endswith("/decisions") and method == "POST":
            if not self.stepped_up:
                return _Resp(403, {"detail": "step_up_required"})
            self.decided = True
            return _Resp(
                200,
                {
                    "id": APPROVAL_ID,
                    "repository_id": self.repository_id,
                    "repair_id": REPAIR_ID,
                    "intent_type": "publish_draft_pr",
                    "patch_digest": PATCH_DIGEST,
                    "base_sha": SEED_SHA,
                    "target_ref": "main",
                    "policy_revision": 2,
                    "expires_at": "2030-01-02T00:00:00Z",
                    "status": "approved",
                    "version": 2,
                },
            )
        if path_only.endswith("/publications") and method == "GET":
            if not self.decided:
                return _Resp(
                    200, {"items": [], "next_cursor": None, "snapshot_at": "2030-01-01T00:00:00Z"}
                )
            return _Resp(
                200,
                {
                    "items": [
                        {
                            "id": PUBLICATION_ID,
                            "repository_id": self.repository_id,
                            "intent_id": "intent-1",
                            "repair_id": REPAIR_ID,
                            "branch": "red2pr/fix-11111111",
                            "expected_commit_sha": FIX_SHA,
                            "provider_object_id": "77",
                            "url": "https://github.example.test/cert-owner/cert-repo/pull/77",
                            "status": "published",
                            "version": 1,
                        }
                    ],
                    "next_cursor": None,
                    "snapshot_at": "2030-01-01T00:00:00Z",
                },
            )
        if path_only.endswith(f"/publications/{PUBLICATION_ID}") and method == "GET":
            self.remote_polls += 1
            outcome = "passed" if self.remote_polls >= 2 else "pending"
            return _Resp(
                200,
                {
                    "publication": {
                        "id": PUBLICATION_ID,
                        "repository_id": self.repository_id,
                        "intent_id": "intent-1",
                        "repair_id": REPAIR_ID,
                        "branch": "red2pr/fix-11111111",
                        "expected_commit_sha": FIX_SHA,
                        "provider_object_id": "77",
                        "url": "https://github.example.test/cert-owner/cert-repo/pull/77",
                        "status": "published",
                        "version": 1,
                    },
                    "remote_check": {
                        "id": "remote-1",
                        "repository_id": self.repository_id,
                        "publication_id": PUBLICATION_ID,
                        "head_sha": FIX_SHA,
                        "expected_check_set_digest": "d" * 64,
                        "required_check_names": ["cert-ci", "cert-unit"],
                        "observations": [],
                        "outcome": outcome,
                        "version": 1,
                    },
                },
            )
        return _Resp(404, {"detail": f"unrouted dress path: {method} {path_only}"})


def _dress_orchestrator(stack: FakeStack, seeder: FakeSeeder) -> ProductE2EOrchestrator:
    from product_e2e_orchestrator import build_dress_product_orchestrator

    clock = FakeClock()
    seeder.fix_files = {"src/calc.py": FIXED}
    cfg = ProductE2EConfig(
        mode="DRESS_REHEARSAL",
        workspace_slug="cert-e2e",
        repo_full_name="cert-owner/cert-repo",
        required_checks=("cert-ci", "cert-unit"),
        deadline_seconds=120.0,
        poll_interval_seconds=5.0,
    )
    creds = {
        "bootstrap_token": "dress-bootstrap-token-0123456789",
        "owner_email": "owner@example.test",
        "owner_password": "dress-password-only-in-test",
        "github_app_pem": "-----BEGIN RSA PRIVATE KEY-----\ndress\n-----END RSA PRIVATE KEY-----\n",
        "github_app_id": "123456",
        "github_installation_id": "99001",
        "webhook_secret": "dress-webhook-secret-0123456789",
        "meta_api_key": "dress-meta-key",
    }
    return build_dress_product_orchestrator(
        cfg,
        client=stack,
        seeder=seeder,
        credentials=creds,
        sleep=clock.sleep,
        monotonic=clock.monotonic,
    )


@pytest.mark.asyncio
async def test_product_dress_run_mechanics_end_to_end() -> None:
    """Dress legs pass mechanically; overall stays BLOCKED (dress never PASSes)."""
    stack = FakeStack()
    seeder = FakeSeeder()
    orch = _dress_orchestrator(stack, seeder)
    report = await orch.run()
    payload = report.to_dict()
    assert payload["schema_version"] == "product-e2e-evidence.v1"
    assert payload["evidence_level"] == "product_e2e"
    assert payload["mode"] == "DRESS_REHEARSAL"
    assert all(leg["evidence_level"] == "product_e2e" for leg in payload["legs"])
    assert all(leg["status"] == "PASS" for leg in payload["legs"]), [
        (leg["id"], leg["status"], leg["detail"]) for leg in payload["legs"]
    ]
    # Dress can never emit a product PASS (I1 evidence-separation rule).
    assert payload["overall"] == "BLOCKED"
    assert payload["product_e2e_pass"] is False
    blob = json.dumps(payload)
    assert "dress-token-secret" not in blob
    assert "dress-password" not in blob
    assert "dress-meta-key" not in blob
    # Bounded polling happened (read-only GETs), decision required step-up.
    assert stack.repair_polls >= 2
    assert stack.remote_polls >= 2
    assert stack.stepped_up is True
    # The harness never calls Meta/GitHub for the repair itself: the only
    # mutating stack calls are setup/approval HTTP calls.
    assert not any("chat/completions" in c for c in stack.mutating_calls)


@pytest.mark.asyncio
async def test_product_live_without_credentials_blocked_before_legs() -> None:
    from product_e2e_orchestrator import ProductE2EConfig, build_live_product_orchestrator

    cfg = ProductE2EConfig(mode="LIVE", stack_url="https://stack.example.test")
    orch = build_live_product_orchestrator(cfg, credentials={})
    report = await orch.run()
    assert report.overall == "BLOCKED"
    payload = report.to_dict()
    assert payload["legs"][0]["id"] == "live_gate"
    assert payload["legs"][0]["status"] == "FAIL"
    assert all(leg["status"] == "NOT_RUN" for leg in payload["legs"][1:])


def test_schema_separation_adapter_cannot_yield_product_pass() -> None:
    """An adapter PASS report is not product evidence (distinct schemas/levels)."""
    from cert_orchestrator import ADAPTER_EVIDENCE_LEVEL, CertReport, LegResult
    from product_e2e_orchestrator import (
        PRODUCT_EVIDENCE_LEVEL,
        PRODUCT_EVIDENCE_SCHEMA_VERSION,
    )

    adapter = CertReport("LIVE", "github", "run-1", [LegResult("v08_remote_ci", "PASS")]).to_dict()
    assert adapter["evidence_level"] == ADAPTER_EVIDENCE_LEVEL == "adapter"
    assert adapter["schema_version"] != PRODUCT_EVIDENCE_SCHEMA_VERSION
    assert PRODUCT_EVIDENCE_LEVEL == "product_e2e"
    assert PRODUCT_EVIDENCE_SCHEMA_VERSION == "product-e2e-evidence.v1"


class _CapturingStack(FakeStack):
    """FakeStack that records PATCHed model-config bodies (CR-2 pin)."""

    def __init__(self) -> None:
        super().__init__()
        self.config_bodies: list[object] = []

    async def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: object = None,
    ) -> _Resp:
        if method.upper() == "PATCH" and path.split("?")[0].endswith("/models/config"):
            self.config_bodies.append(json_body)
        return await super().request(method, path, headers=headers, json_body=json_body)


@pytest.mark.asyncio
async def test_daily_workspace_cap_equals_approved_session_cap() -> None:
    """CR-2: the PATCHed daily cap must equal the approved session cap.

    Mutation-sensitive: restoring `daily = cap * 4` at the call site
    fails this test (asserting the identity helper alone did not).
    """
    from product_e2e_orchestrator import build_dress_product_orchestrator

    stack = _CapturingStack()
    seeder = FakeSeeder()
    seeder.fix_files = {"src/calc.py": FIXED}
    clock = FakeClock()
    cfg = ProductE2EConfig(
        mode="DRESS_REHEARSAL",
        workspace_slug="cert-e2e",
        repo_full_name="cert-owner/cert-repo",
        required_checks=("cert-ci", "cert-unit"),
        spend_cap_usd=Decimal("5.00"),
        deadline_seconds=120.0,
        poll_interval_seconds=5.0,
    )
    orch = build_dress_product_orchestrator(
        cfg,
        client=stack,
        seeder=seeder,
        credentials={
            "bootstrap_token": "dress-bootstrap-token-0123456789",
            "owner_email": "owner@example.test",
            "owner_password": "dress-password-only-in-test",
            "github_app_pem": (
                "-----BEGIN RSA PRIVATE KEY-----\ndress\n-----END RSA PRIVATE KEY-----\n"
            ),
            "github_app_id": "123456",
            "github_installation_id": "99001",
            "webhook_secret": "dress-webhook-secret-0123456789",
            "meta_api_key": "dress-meta-key",
        },
        sleep=clock.sleep,
        monotonic=clock.monotonic,
    )
    await orch.run()
    assert len(stack.config_bodies) == 1
    body = stack.config_bodies[0]
    assert isinstance(body, Mapping)
    budget = body["budget_policy"]
    assert isinstance(budget, Mapping)
    assert budget["max_cost_per_session"] == {"amount": "5.000000", "currency": "USD"}
    assert budget["daily_workspace_cap"] == budget["max_cost_per_session"]


@pytest.mark.asyncio
async def test_crosscheck_reget_digest_matches_on_honest_run() -> None:
    """PAND-160 (b): crosscheck re-GETs the persisted approval; digests match."""
    stack = FakeStack()
    orch = _dress_orchestrator(stack, FakeSeeder())
    report = await orch.run()
    payload = report.to_dict()
    crosscheck = next(leg for leg in payload["legs"] if leg["id"] == "evidence_crosscheck")
    assert crosscheck["status"] == "PASS", crosscheck
    checks = crosscheck["evidence"]["checks"]
    assert checks["patch_digest_bound"] is True
    assert checks["patch_digest_matches_recorded"] is True
    assert checks["patch_digest_matches_decision"] is True
    assert checks["approval_status_approved"] is True
    assert crosscheck["evidence"]["persisted_patch_digest"] == PATCH_DIGEST
    assert crosscheck["evidence"]["approval_reread_status"] == "approved"
    # The re-read really went over the wire (not an in-memory self-compare).
    assert any(f"/approvals/{APPROVAL_ID}" in p for p in stack.paths)


@pytest.mark.asyncio
async def test_crosscheck_fails_on_mismatched_persisted_digest() -> None:
    """PAND-160 (b): a persisted digest differing from the recorded one FAILs."""
    stack = FakeStack()
    stack.approval_digest_override = "f" * 64
    orch = _dress_orchestrator(stack, FakeSeeder())
    report = await orch.run()
    payload = report.to_dict()
    crosscheck = next(leg for leg in payload["legs"] if leg["id"] == "evidence_crosscheck")
    assert crosscheck["status"] == "FAIL", crosscheck
    checks = crosscheck["evidence"]["checks"]
    assert checks["patch_digest_matches_recorded"] is False
    assert checks["patch_digest_matches_decision"] is False
    assert crosscheck["evidence"]["persisted_patch_digest"] == "f" * 64
    assert payload["overall"] == "FAIL"
    # Every earlier leg still proved its mechanics; only the binding failed.
    earlier = payload["legs"][:-1]
    assert all(leg["status"] == "PASS" for leg in earlier[1:]), [
        (leg["id"], leg["status"]) for leg in earlier
    ]


def test_gate_refuses_nonpositive_daily_opt_in() -> None:
    """PAND-160 (c): a set-but-implausible daily opt-in refuses the LIVE gate."""
    from product_e2e_orchestrator import product_gate_problems

    for bad in (Decimal("0"), Decimal("-5.00")):
        problems = product_gate_problems(
            _live_config(daily_workspace_cap_usd=bad), LIVE_CREDS, in_ci=False
        )
        assert any("daily" in p.lower() for p in problems), (bad, problems)
    ok = product_gate_problems(
        _live_config(daily_workspace_cap_usd=Decimal("20.00")), LIVE_CREDS, in_ci=False
    )
    assert ok == []


def test_live_config_reads_daily_opt_in_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """PAND-160 (c): env opt-in parses; malformed input fails the gate, not silently."""
    from product_e2e_orchestrator import live_config_from_env, product_gate_problems

    monkeypatch.setenv("RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD", "20.00")
    config, _creds = live_config_from_env()
    assert config.daily_workspace_cap_usd == Decimal("20.00")
    monkeypatch.setenv("RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD", "junk")
    config, _creds = live_config_from_env()
    problems = product_gate_problems(config, LIVE_CREDS, in_ci=False)
    assert any("daily" in p.lower() for p in problems), problems


@pytest.mark.asyncio
async def test_daily_cap_opt_in_patch_at_call_site() -> None:
    """PAND-160 (c): explicit opt-in changes only the daily cap in the PATCH."""
    from product_e2e_orchestrator import build_dress_product_orchestrator

    stack = _CapturingStack()
    seeder = FakeSeeder()
    seeder.fix_files = {"src/calc.py": FIXED}
    clock = FakeClock()
    cfg = ProductE2EConfig(
        mode="DRESS_REHEARSAL",
        workspace_slug="cert-e2e",
        repo_full_name="cert-owner/cert-repo",
        required_checks=("cert-ci", "cert-unit"),
        spend_cap_usd=Decimal("5.00"),
        daily_workspace_cap_usd=Decimal("20.00"),
        deadline_seconds=120.0,
        poll_interval_seconds=5.0,
    )
    orch = build_dress_product_orchestrator(
        cfg,
        client=stack,
        seeder=seeder,
        credentials={
            "bootstrap_token": "dress-bootstrap-token-0123456789",
            "owner_email": "owner@example.test",
            "owner_password": "dress-password-only-in-test",
            "github_app_pem": (
                "-----BEGIN RSA PRIVATE KEY-----\ndress\n-----END RSA PRIVATE KEY-----\n"
            ),
            "github_app_id": "123456",
            "github_installation_id": "99001",
            "webhook_secret": "dress-webhook-secret-0123456789",
            "meta_api_key": "dress-meta-key",
        },
        sleep=clock.sleep,
        monotonic=clock.monotonic,
    )
    await orch.run()
    assert len(stack.config_bodies) == 1
    body = stack.config_bodies[0]
    assert isinstance(body, Mapping)
    budget = body["budget_policy"]
    assert isinstance(budget, Mapping)
    assert budget["max_cost_per_session"] == {"amount": "5.000000", "currency": "USD"}
    assert budget["daily_workspace_cap"] == {"amount": "20.000000", "currency": "USD"}


@pytest.mark.asyncio
async def test_path_segments_quoted_in_constructed_urls() -> None:
    """PAND-160 (d): hostile slug/id segments are percent-quoted, never raw."""
    stack = FakeStack()
    orch = _dress_orchestrator(stack, FakeSeeder())
    orch._state["workspace_ref"] = "../admin?x=1"
    orch._state["workspace_ok"] = True
    result = await orch._leg_model_config_consent_budget()
    assert result.status == "PASS"
    assert stack.paths, stack.paths
    for path in stack.paths:
        assert "..%2Fadmin%3Fx%3D1" in path, path
        assert "/../admin" not in path, path
        assert "admin?x=1" not in path.split("?")[0], path


@pytest.mark.asyncio
async def test_leg_exception_text_redacted_in_evidence() -> None:
    """PAND-160 (d): secret-bearing exception text never lands in evidence."""
    secret = "dress-live-secret-do-not-leak-0001"

    class ExplodingSeeder(FakeSeeder):
        async def seed_broken_main(self, *, repo_full_name: str, files: Mapping[str, str]) -> str:
            raise RuntimeError(f"seed exploded token={secret} password={secret}")

    orch = _dress_orchestrator(FakeStack(), ExplodingSeeder())
    report = await orch.run()
    payload = report.to_dict()
    blob = json.dumps(payload)
    assert secret not in blob
    seed_leg = next(leg for leg in payload["legs"] if leg["id"] == "seed_disposable_repo")
    assert seed_leg["status"] == "FAIL"
    assert "[REDACTED]" in seed_leg["detail"]


def test_gate_daily_opt_in_ceiling_and_floor() -> None:
    """SA Low 6 (taken): opt-in ceiling 1000 and production floor daily >= session."""
    from product_e2e_orchestrator import product_gate_problems

    at_ceiling = product_gate_problems(
        _live_config(daily_workspace_cap_usd=Decimal("1000")), LIVE_CREDS, in_ci=False
    )
    assert at_ceiling == [], at_ceiling
    for bad in (Decimal("1000.01"), Decimal("2000")):
        problems = product_gate_problems(
            _live_config(daily_workspace_cap_usd=bad), LIVE_CREDS, in_ci=False
        )
        assert any("daily" in p.lower() for p in problems), (bad, problems)
    # Session cap is 5.00 in _live_config: 2.50 daily would be rejected by
    # the production validator (py_contracts models), so the gate refuses.
    below = product_gate_problems(
        _live_config(daily_workspace_cap_usd=Decimal("2.50")), LIVE_CREDS, in_ci=False
    )
    assert any("daily" in p.lower() for p in below), below


@pytest.mark.asyncio
async def test_blocked_leg_exception_text_redacted_in_evidence() -> None:
    """SA Low 5: ProductLegBlocked detail is redacted like FAIL exception text."""
    from product_e2e_orchestrator import ProductLegBlocked

    secret = "dress-blocked-secret-do-not-leak"

    class BlockedSeeder(FakeSeeder):
        async def seed_broken_main(self, *, repo_full_name: str, files: Mapping[str, str]) -> str:
            raise ProductLegBlocked(f"blocked prerequisite token={secret}")

    orch = _dress_orchestrator(FakeStack(), BlockedSeeder())
    report = await orch.run()
    payload = report.to_dict()
    assert secret not in json.dumps(payload)
    seed_leg = next(leg for leg in payload["legs"] if leg["id"] == "seed_disposable_repo")
    assert seed_leg["status"] == "NOT_RUN"
    assert "[REDACTED]" in seed_leg["detail"]


@pytest.mark.asyncio
async def test_crosscheck_lagging_approval_status_blocks_not_fails() -> None:
    """CR optional: lagging re-read status keeps polling to BLOCKED, not FAIL."""
    stack = FakeStack()
    stack.approval_status_override = "pending"
    orch = _dress_orchestrator(stack, FakeSeeder())
    report = await orch.run()
    payload = report.to_dict()
    crosscheck = next(leg for leg in payload["legs"] if leg["id"] == "evidence_crosscheck")
    assert crosscheck["status"] == "BLOCKED", crosscheck
    assert crosscheck["evidence"]["approval_reread_status"] == "pending"
    assert crosscheck["evidence"]["checks"]["approval_status_approved"] is False
    assert crosscheck["evidence"]["checks"]["patch_digest_matches_recorded"] is True
