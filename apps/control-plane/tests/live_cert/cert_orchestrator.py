"""C4a (PAND-56) end-to-end live certification orchestrator.

One orchestrator walks the same leg sequence in both modes:

* ``DRESS_REHEARSAL`` (CI-safe): production adapters/services bound to
  local doubles (GitHub/GitLab MockTransport, Meta loopback TLS).
  Evidence is flagged ``DRESS_REHEARSAL`` and can never be read as live.
* ``LIVE`` (approval-gated, never in CI): the same production adapters
  bound to the real provider APIs with owner-supplied test-repo
  credentials, and the Meta leg bound to the real Model API under the
  approved spend cap. The gate fails closed before any network call
  when approval, credentials, or the cap are missing.

Legs drive product code end to end: TOTP step-up (iam.mfa), provider
connect (adapter get_permissions with real JWT/token auth), repo policy
(policy_engine + RepositoryPolicy validation), seeded failing commit
(adapter create_branch/push_commit), signed webhook verification +
failed-run fetch (adapter verify_webhook/get_run), Sandbox A/B proof
(signed worker ResultV1 + DeterministicVerifier V-01..V-07, with
reproducer output parsing), Meta diagnosis (EgressSafeHttpClient wire
path + budgets.compute_exact_token_cost cap accounting), approval
eligibility (ADR-031 state-machine gate), Draft PR/MR (adapter
create_draft_review + marker idempotency), V-08 (adapter
get_remote_checks + evaluate_required_checks), negatives (SEC-031 fork
trust, replay dedup at the signature layer, mid-flow revocation), and
cleanup (close draft, delete branches, revoke connection tokens).

Honesty boundaries (never fabricated): persisted webhook-inbox dedup,
persisted approval decisions, and container sandbox execution are
covered by the integration/worker suites; legs here assert the
signature/state-machine/verifier layers they actually execute and say
so in their detail strings. A LIVE run without a reachable stack or
test repo reports BLOCKED legs, never PASS.

PAND-157 (I2): every leg is stamped ``evidence_level="adapter"``. This
harness is adapter-level evidence only; it can never be read as the
genuine deployed-runtime product E2E (see ``product_e2e_orchestrator``).
The webhook discovery and V-08 remote-CI legs use bounded waiting:
``pending`` at the deadline is a timing BLOCKED, not a product FAIL.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any, Literal, cast

import httpcore
import httpx
from bounded_wait import (
    BoundedWaitConfig,
    classify_remote_outcome,
    wait_bounded,
)
from cert_doubles import (
    DRESS_BASE_SHA,
    DRESS_GITHUB_REPO,
    DRESS_GITLAB_TOKEN,
    DRESS_META_API_KEY,
    DRESS_REQUIRED_CHECKS,
    DRESS_WEBHOOK_SECRET,
    GitHubDouble,
    GitLabDouble,
    InMemoryCertVault,
    LoopbackTunnelNetworkBackend,
    MetaTlsDouble,
    ScriptedDnsResolver,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy.ext.asyncio import AsyncSession

from py_contracts.crypto import (
    DOMAIN_RESULT_V1,
    KeyRing,
    export_ed25519_public_key_record,
    sign_gitlab_webhook_v19,
    sign_model_ed25519,
)
from py_contracts.models import (
    DEFAULT_META_API_BASE_URL,
    ModelPricingRate,
    validate_supported_meta_model_id,
)
from py_contracts.primitives import Money
from py_contracts.worker import IsolationCheckResult, ResultV1, SandboxResourceUsage
from red2pr_control.core.egress import (
    EgressPolicyEngine,
    EgressSafeHttpClient,
    InMemoryCaBundleResolver,
    InMemoryEndpointAllowlistProvider,
    RegisteredEndpointRule,
)
from red2pr_control.core.pricing_catalog import LiteLlmPricingCatalog
from red2pr_control.iam.mfa import generate_totp_code_at, generate_totp_secret, verify_totp_code
from red2pr_control.inference.budgets import (
    compute_exact_token_cost,
    estimate_worst_case_input_tokens,
)
from red2pr_control.integrations.base import (
    ProviderConnectionContext,
    ProviderError,
)
from red2pr_control.integrations.github_app import GitHubAppAdapter, WorkflowHazardScanner
from red2pr_control.integrations.gitlab_client import GitLabAdapter
from red2pr_control.integrations.webhooks import WebhookIngestService
from red2pr_control.notifications.channels.webhook_signer import (
    sign_webhook_delivery,
    verify_webhook_delivery,
)
from red2pr_control.orchestrator.reproducer import parse_test_execution_output
from red2pr_control.orchestrator.state_machine import validate_repair_transition
from red2pr_control.publisher.remote_observer import evaluate_required_checks
from red2pr_control.repositories.policy_engine import build_default_repository_policy
from red2pr_control.verification.verifier import (
    DeterministicVerifier,
    ExecutionCounts,
    VerificationFacts,
)

CertMode = Literal["DRESS_REHEARSAL", "LIVE"]
CertProvider = Literal["github", "gitlab", "meta"]
LegStatus = Literal["PASS", "FAIL", "BLOCKED", "NOT_RUN"]
APPROVAL_ENV = "RED2PR_LIVE_CERT_APPROVAL_ID"
EVIDENCE_SCHEMA_VERSION = "live-cert-evidence.v1"
ADAPTER_EVIDENCE_LEVEL = "adapter"
MAX_LIVE_SPEND_CAP_USD = Decimal("1000")

BROKEN_SOURCE = "def add(a, b):\n    return 0\n"
FIXED_SOURCE = "def add(a, b):\n    return a + b\n"
FAILING_BRANCH = "red2pr/cert-failing"
FIX_BRANCH = "red2pr/cert-fix"
SEEDED_DIFF = (
    "diff --git a/src/calc.py b/src/calc.py\n"
    "--- a/src/calc.py\n"
    "+++ b/src/calc.py\n"
    "@@ -1,2 +1,2 @@\n"
    " def add(a, b):\n"
    "-    return 0\n"
    "+    return a + b\n"
)
FAILING_LOG = "AssertionError: assert add(2, 2) == 4, got 0\n"


@dataclass(frozen=True)
class CertConfig:
    mode: CertMode
    provider: CertProvider
    approval_id: str = ""
    spend_cap_usd: Decimal | None = None
    base_url: str = ""
    repo_full_name: str = ""
    required_checks: tuple[str, ...] = ()
    stack_url: str = ""
    model_id: str = ""
    workspace_id: str = "ws-cert-live"
    connection_id: str = "conn-cert-live"
    # Bounded-wait budget for webhook discovery + V-08 remote CI (PAND-157).
    remote_ci_deadline_seconds: float = 1800.0
    remote_ci_poll_interval_seconds: float = 30.0


@dataclass
class LegResult:
    id: str
    status: LegStatus
    detail: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    evidence_level: str = ADAPTER_EVIDENCE_LEVEL

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "detail": self.detail,
            "evidence": self.evidence,
            "evidence_level": self.evidence_level,
        }


@dataclass
class CertReport:
    mode: CertMode
    provider: CertProvider
    run_id: str
    legs: list[LegResult]
    gate_blocked: bool = False

    @property
    def overall(self) -> str:
        if self.gate_blocked:
            return "BLOCKED"
        statuses = [leg.status for leg in self.legs]
        if any(s == "FAIL" for s in statuses):
            return "FAIL"
        if any(s in {"BLOCKED", "NOT_RUN"} for s in statuses):
            return "BLOCKED"
        return "PASS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": EVIDENCE_SCHEMA_VERSION,
            "evidence_level": ADAPTER_EVIDENCE_LEVEL,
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


def _cap_is_plausible(cap: Decimal | None) -> bool:
    return cap is not None and cap.is_finite() and Decimal("0") < cap <= MAX_LIVE_SPEND_CAP_USD


def live_credential_keys(provider: CertProvider) -> tuple[str, ...]:
    base = ("meta_api_key",)
    if provider == "github":
        return (
            "github_app_pem",
            "github_app_id",
            "github_installation_id",
            "webhook_secret",
            *base,
        )
    if provider == "gitlab":
        return ("gitlab_token", "webhook_secret", *base)
    return base


def gate_problems(
    config: CertConfig,
    *,
    credentials_present: Mapping[str, Any],
    doubles_bound: bool = False,
    in_ci: bool | None = None,
) -> list[str]:
    """Fail-closed gate evaluation. Pure: performs no network I/O."""
    problems: list[str] = []
    if config.remote_ci_deadline_seconds <= 0 or config.remote_ci_poll_interval_seconds <= 0:
        problems.append("bounded-wait deadline and poll interval must be positive")
    if config.mode == "LIVE":
        if in_ci is None:
            in_ci = _in_ci()
        if in_ci:
            problems.append(
                "live certification must never run in CI (approval-gated local/manual runs only)"
            )
        if not config.approval_id.strip():
            problems.append(f"missing live certification approval (set {APPROVAL_ENV})")
        if not _cap_is_plausible(config.spend_cap_usd):
            problems.append(
                "missing or implausible approved spend cap "
                "(spend cap required, 0 < cap <= 1000 USD)"
            )
        for key in live_credential_keys(config.provider):
            value = credentials_present.get(key)
            if value is None or (isinstance(value, str) and not value.strip()):
                problems.append(f"missing live credential: {key}")
        if (
            config.provider == "gitlab"
            and not config.base_url.strip()
            and not str(credentials_present.get("gitlab_base_url") or "").strip()
        ):
            problems.append("missing live credential: gitlab_base_url")
        if config.provider in {"github", "gitlab"} and not config.repo_full_name.strip():
            problems.append("missing owner-supplied test repository (repo_full_name)")
        if config.provider in {"github", "gitlab"} and not config.required_checks:
            problems.append("missing required check names for V-08 evaluation")
    else:
        if not doubles_bound:
            problems.append(
                "dress rehearsal requires bound local doubles "
                "(transport_override / TLS double); refusing real network"
            )
        if config.spend_cap_usd is not None and not _cap_is_plausible(config.spend_cap_usd):
            problems.append("implausible dress spend cap (0 < cap <= 1000 USD)")
        if not config.required_checks:
            problems.append("missing required check names for V-08 evaluation")
    return problems


@dataclass
class MetaBinding:
    api_key: str
    endpoint_base_url: str = DEFAULT_META_API_BASE_URL
    dns_resolver: ScriptedDnsResolver | None = None
    ca_resolver: InMemoryCaBundleResolver | None = None
    allowlist_provider: InMemoryEndpointAllowlistProvider | None = None
    network_backend: httpcore.AsyncNetworkBackend | None = None
    tls_double: MetaTlsDouble | None = None
    # Dress-only fixture rate. LIVE never reads this field: the orchestrator
    # resolves pricing from the canonical LiteLlmPricingCatalog and fails
    # closed when no configured rate exists (R1, PAND-56 review).
    pricing_rate: ModelPricingRate | None = None


DRESS_PRICING_RATE = ModelPricingRate(
    pricing_revision="cert-dress-pricing-v1",
    input_per_1m_tokens=Money(amount=Decimal("1.000000"), currency="USD"),
    output_per_1m_tokens=Money(amount=Decimal("2.000000"), currency="USD"),
    configured=True,
)


FULL_LEG_IDS: tuple[str, ...] = (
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
)
META_LEG_IDS: tuple[str, ...] = ("connect_provider", "meta_diagnosis_patch")


class CertOrchestrator:
    """Walks the certification legs against bound product adapters."""

    def __init__(
        self,
        config: CertConfig,
        *,
        credentials_present: Mapping[str, Any],
        vault: InMemoryCertVault | None = None,
        github_adapter: GitHubAppAdapter | None = None,
        gitlab_adapter: GitLabAdapter | None = None,
        ctx: ProviderConnectionContext | None = None,
        meta_binding: MetaBinding | None = None,
        doubles_bound: bool = False,
        double: Any = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
        monotonic: Callable[[], float] | None = None,
    ) -> None:
        self._config = config
        self._credentials_present = dict(credentials_present)
        self._vault = vault
        self._github = github_adapter
        self._gitlab = gitlab_adapter
        self._ctx = ctx
        self._meta = meta_binding
        self._doubles_bound = doubles_bound
        self._double = double
        self._sleep: Callable[[float], Awaitable[None]] = sleep or asyncio.sleep
        self._monotonic: Callable[[], float] = monotonic or time.monotonic
        self._session: Any = cast("AsyncSession", None)
        self._state: dict[str, Any] = {}
        self._run_id = str(uuid.uuid4())
        self.last_report: CertReport | None = None

    @property
    def config(self) -> CertConfig:
        return self._config

    @property
    def adapter(self) -> GitHubAppAdapter | GitLabAdapter:
        adapter = self._github or self._gitlab
        if adapter is None:
            raise LegBlocked("no provider adapter bound (connect_provider did not run)")
        return adapter

    def _adapter_for_calls(self) -> Any:
        return self.adapter

    def _provider_kind(self) -> Literal["github", "gitlab"]:
        provider = self._config.provider
        if provider not in {"github", "gitlab"}:
            raise LegBlocked(f"provider {provider!r} has no webhook ingest surface")
        return cast("Literal['github', 'gitlab']", provider)

    def _require_ctx(self) -> ProviderConnectionContext:
        if self._ctx is None:
            raise LegBlocked("no provider connection context bound")
        return self._ctx

    def leg_ids(self) -> tuple[str, ...]:
        if self._config.provider == "meta":
            return META_LEG_IDS
        return FULL_LEG_IDS

    def _wait_config(self) -> BoundedWaitConfig:
        return BoundedWaitConfig(
            deadline_seconds=self._config.remote_ci_deadline_seconds,
            poll_interval_seconds=self._config.remote_ci_poll_interval_seconds,
        )

    async def run(self) -> CertReport:
        gate_id = "live_gate" if self._config.mode == "LIVE" else "dress_rehearsal_gate"
        problems = gate_problems(
            self._config,
            credentials_present=self._credentials_present,
            doubles_bound=self._doubles_bound,
        )
        legs: list[LegResult] = []
        if problems:
            legs.append(LegResult(gate_id, "FAIL", "; ".join(problems)))
            legs.extend(
                LegResult(leg_id, "NOT_RUN", "gate refused; no leg executed")
                for leg_id in self.leg_ids()
            )
            report = CertReport(
                self._config.mode,
                self._config.provider,
                self._run_id,
                legs,
                gate_blocked=True,
            )
            self.last_report = report
            return report
        legs.append(
            LegResult(
                gate_id,
                "PASS",
                "live gate satisfied: approval + credentials + spend cap present, not in CI"
                if self._config.mode == "LIVE"
                else "dress rehearsal gate satisfied: local doubles bound, no real network",
            )
        )
        for leg_id in self.leg_ids():
            legs.append(await self._run_leg(leg_id))
        report = CertReport(self._config.mode, self._config.provider, self._run_id, legs)
        self.last_report = report
        return report

    async def _run_leg(self, leg_id: str) -> LegResult:
        handler = getattr(self, f"_leg_{leg_id}")
        try:
            result: LegResult = await handler()
            return result
        except LegBlocked as exc:
            return LegResult(leg_id, "NOT_RUN", str(exc)[:300])
        except Exception as exc:
            return LegResult(leg_id, "FAIL", f"{type(exc).__name__}: {exc}"[:300])

    def _require(self, *flags: str) -> None:
        missing = [f for f in flags if not self._state.get(f)]
        if missing:
            raise LegBlocked(f"prerequisite leg(s) not passed: {', '.join(missing)}")

    async def _leg_bootstrap_totp_step_up(self) -> LegResult:
        raw_secret, _b32 = generate_totp_secret()
        now = datetime.now(tz=UTC)
        code = generate_totp_code_at(raw_secret, at_time=now)
        accepted, _step, replayed = verify_totp_code(
            raw_secret, otp=code, at_time=now, last_used_timestep=None
        )
        wrong = f"{(int(code) + 1) % 1_000_000:06d}"
        rejected, _s2, _r2 = verify_totp_code(
            raw_secret, otp=wrong, at_time=now, last_used_timestep=None
        )
        # Replay of the same timestep must be rejected by the product verifier.
        accepted2, _step2, replayed2 = verify_totp_code(
            raw_secret, otp=code, at_time=now, last_used_timestep=_step
        )
        ok = accepted and not replayed and not rejected and not accepted2 and replayed2
        self._state["totp_ok"] = ok
        return LegResult(
            "bootstrap_totp_step_up",
            "PASS" if ok else "FAIL",
            "product iam.mfa TOTP generate/verify accepted fresh code, "
            "rejected wrong code and same-timestep replay",
            {
                "accepted": accepted,
                "wrong_code_rejected": not rejected,
                "replay_rejected": bool(replayed2),
            },
        )

    async def _leg_connect_provider(self) -> LegResult:
        if self._config.provider == "meta":
            models = await self._meta_list_models()
            ids = [str(m.get("id")) for m in models if isinstance(m, Mapping) and m.get("id")]
            ok = bool(ids)
            self._state["connected"] = ok
            return LegResult(
                "connect_provider",
                "PASS" if ok else "FAIL",
                "Meta /models accepted the configured key via production egress path",
                {"model_count": len(ids), "first_model_id": ids[0] if ids else None},
            )
        self._require_ctx()
        summary = await self._adapter_for_calls().get_permissions(
            self._session, self._ctx, now=datetime.now(tz=UTC)
        )
        ok = not summary.missing_required_permissions and not summary.unsupported_auth_mode
        self._state["connected"] = ok
        return LegResult(
            "connect_provider",
            "PASS" if ok else "FAIL",
            summary.detail or "provider permissions verified via production adapter",
            {
                "account_login": summary.account_login,
                "vendor_version": summary.vendor_version,
                "api_version": summary.api_version,
                "missing_required_permissions": list(summary.missing_required_permissions),
                "missing_optional_permissions": list(summary.missing_optional_permissions),
                "suspended": summary.suspended,
            },
        )

    async def _leg_repo_policy_required_checks(self) -> LegResult:
        policy = build_default_repository_policy(runtime_profile_id="python-pytest-linux")
        payload = policy.model_dump(mode="json")
        payload["required_check_names"] = list(self._config.required_checks)
        from py_contracts.integrations import RepositoryPolicy

        validated = RepositoryPolicy.model_validate(payload)
        ok = bool(validated.required_check_names) and validated.require_baseline is True
        self._state["policy_ok"] = ok
        return LegResult(
            "repo_policy_required_checks",
            "PASS" if ok else "FAIL",
            "policy defaults from policy_engine.build_default_repository_policy with required "
            "check names validated by RepositoryPolicy (persisted stack API leg is BLOCKED "
            "in LIVE when no stack is configured; see live test docstring)",
            {
                "required_checks": list(validated.required_check_names),
                "branch_allowlist": [str(p) for p in validated.branch_allowlist],
                "require_baseline": validated.require_baseline,
                "runtime_profile_id": validated.runtime_profile_id,
            },
        )

    async def _leg_push_seeded_failing_commit(self) -> LegResult:
        self._require("connected")
        ctx = self._require_ctx()
        adapter = self._adapter_for_calls()
        repo = self._config.repo_full_name
        base_sha = await adapter.get_branch_head(
            self._session,
            ctx,
            repo_full_name=repo,
            branch_name="main",
            now=datetime.now(tz=UTC),
        )
        ref = await adapter.create_branch(
            self._session,
            ctx,
            repo_full_name=repo,
            branch_name=FAILING_BRANCH,
            from_sha=base_sha,
            now=datetime.now(tz=UTC),
        )
        failing_sha = await adapter.push_commit(
            self._session,
            ctx,
            repo_full_name=repo,
            branch_name=ref,
            expected_parent_sha=base_sha,
            commit_message="cert: seeded failing commit (PAND-56 dress/live rehearsal)",
            file_changes={"src/calc.py": BROKEN_SOURCE},
            now=datetime.now(tz=UTC),
        )
        self._state.update(base_sha=base_sha, failing_sha=failing_sha, pushed=True)
        return LegResult(
            "push_seeded_failing_commit",
            "PASS",
            "seeded failing commit pushed through production adapter to test repo branch",
            {"base_sha": base_sha, "failing_sha": failing_sha, "branch": FAILING_BRANCH},
        )

    def _github_webhook(self) -> tuple[dict[str, str], bytes]:
        body = json.dumps(
            {
                "action": "completed",
                "workflow_run": {
                    "id": 424242,
                    "head_sha": self._state.get("failing_sha", ""),
                    "status": "completed",
                    "conclusion": "failure",
                },
            }
        ).encode()
        secret = bytes(
            self._credentials_present.get("webhook_secret_bytes") or DRESS_WEBHOOK_SECRET
        )
        sig = hmac.new(secret, body, hashlib.sha256).hexdigest()
        headers = {
            "X-GitHub-Event": "workflow_run",
            "X-GitHub-Delivery": f"cert-delivery-{self._run_id}",
            "X-Hub-Signature-256": f"sha256={sig}",
        }
        return headers, body

    def _gitlab_webhook(self) -> tuple[dict[str, str], bytes]:
        body = json.dumps(
            {
                "object_kind": "pipeline",
                "object_attributes": {
                    "id": 9876,
                    "status": "failed",
                    "sha": self._state.get("failing_sha", ""),
                },
            }
        ).encode()
        webhook_id = f"cert-{self._run_id}"
        ts = int(datetime.now(tz=UTC).timestamp())
        secret = self._credentials_present.get("webhook_secret_bytes") or DRESS_WEBHOOK_SECRET
        signature = sign_gitlab_webhook_v19(
            secret=secret, webhook_id=webhook_id, timestamp_unix=ts, raw_body=body
        )
        headers = {
            "X-Gitlab-Event": "Pipeline Hook",
            "webhook-id": webhook_id,
            "webhook-timestamp": str(ts),
            "webhook-signature": signature,
        }
        return headers, body

    async def _leg_webhook_ingest(self) -> LegResult:
        self._require("pushed")
        ctx = self._require_ctx()
        adapter = self._adapter_for_calls()
        now = datetime.now(tz=UTC)
        if self._config.provider == "gitlab":
            headers, body = self._gitlab_webhook()
            auth_mode = "gitlab_signed_v19"
        else:
            headers, body = self._github_webhook()
            auth_mode = ctx.auth_mode
        verified = await adapter.verify_webhook(
            self._session, ctx, headers=headers, raw_body=body, now=now
        )
        tampered = await adapter.verify_webhook(
            self._session, ctx, headers=headers, raw_body=body + b" ", now=now
        )
        failing_sha = str(self._state.get("failing_sha") or "")

        async def _poll_once() -> Any:
            return await adapter.poll_runs(
                self._session,
                ctx,
                repo_full_name=self._config.repo_full_name,
                now=datetime.now(tz=UTC),
            )

        def _classify_poll(poll_result: Any) -> Any:
            found = next(
                (
                    item.run
                    for item in poll_result.items
                    if item.run.head_sha.lower() == failing_sha.lower() and failing_sha
                ),
                None,
            )
            if found is None:
                return None
            # A merely in-progress run is waited on, never terminally FAILed:
            # production mapping leaves conclusion=None until completion.
            if found.conclusion is None or found.status.lower() in {
                "queued",
                "in_progress",
                "pending",
                "running",
            }:
                return None
            return "pass" if found.conclusion == "failure" else "fail"

        waited = await wait_bounded(
            config=self._wait_config(),
            poll=_poll_once,
            classify=_classify_poll,
            sleep=self._sleep,
            monotonic=self._monotonic,
        )
        poll = waited.value
        discovered = (
            next(
                (
                    item.run
                    for item in poll.items
                    if item.run.head_sha.lower() == failing_sha.lower() and failing_sha
                ),
                None,
            )
            if poll is not None
            else None
        )
        if waited.status == "BLOCKED" or discovered is None:
            return LegResult(
                "webhook_ingest",
                "BLOCKED",
                "no concluded CI run for the seeded failing SHA via adapter "
                "poll_runs within the bounded deadline (timing BLOCKED, not a "
                "product FAIL); refusing to PASS on an unbound or historical run",
                {
                    "verified": bool(verified),
                    "tampered_rejected": not tampered,
                    "failing_sha": failing_sha,
                    "polled_run_count": len(poll.items) if poll is not None else 0,
                    "poll_attempts": waited.attempts,
                    "head_sha_matches": False,
                },
            )
        run = await adapter.get_run(
            self._session,
            ctx,
            repo_full_name=self._config.repo_full_name,
            external_run_id=discovered.external_run_id,
            now=now,
        )
        head_sha_matches = run.head_sha.lower() == failing_sha.lower() and bool(failing_sha)
        delivery_id = WebhookIngestService._extract_event_and_delivery_id(
            provider=self._provider_kind(),
            auth_mode=auth_mode,
            headers=headers,
            payload_digest=hashlib.sha256(body).hexdigest(),
        )[1]
        self._state["webhook_headers"] = headers
        self._state["webhook_body"] = body
        ok = bool(verified) and not tampered and run.conclusion == "failure" and head_sha_matches
        self._state["webhook_ok"] = ok
        return LegResult(
            "webhook_ingest",
            "PASS" if ok else "FAIL",
            "signed webhook verified by production adapter (tampered body rejected); "
            "failed run discovered via poll_runs bound to the seeded failing SHA and "
            "fetched through get_run. Durable inbox persistence is covered by "
            "test_webhook_and_polling_reconcile; this leg proves signature + bound run fetch.",
            {
                "verified": bool(verified),
                "tampered_rejected": not tampered,
                "delivery_id_stable_key": delivery_id[:48],
                "run_status": run.status,
                "run_conclusion": run.conclusion,
                "run_head_sha": run.head_sha,
                "failing_sha": failing_sha,
                "head_sha_matches": head_sha_matches,
                "discovered_run_id": discovered.external_run_id,
                "poll_attempts": waited.attempts,
            },
        )

    def _signed_ab_results(self) -> tuple[DeterministicVerifier, VerificationFacts]:
        private_key = Ed25519PrivateKey.generate()
        key_id = "cert-worker-key"
        trust_domain = "cert-worker-domain"
        now = datetime.now(tz=UTC)
        public_key = export_ed25519_public_key_record(
            private_key=private_key,
            key_id=key_id,
            not_before=now - timedelta(days=1),
            trust_domain=trust_domain,
        )
        keyring = KeyRing([public_key])
        baseline_junit = (
            '<?xml version="1.0"?><testsuite name="pytest" tests="4" '
            'failures="1" errors="0" skipped="0"></testsuite>'
        )
        patched_junit = (
            '<?xml version="1.0"?><testsuite name="pytest" tests="4" '
            'failures="0" errors="0" skipped="0"></testsuite>'
        )
        base_counts = parse_test_execution_output(stdout_text="", junit_xml_text=baseline_junit)
        patched_counts = parse_test_execution_output(stdout_text="", junit_xml_text=patched_junit)
        baseline = ResultV1(
            job_id=str(uuid.uuid4()),
            lease_epoch=1,
            capability_nonce="cert-nonce-a",
            worker_id=str(uuid.uuid4()),
            started_at=now - timedelta(seconds=4),
            ended_at=now - timedelta(seconds=1),
            exit_code=1,
            termination="exited",
            command_digest="a" * 64,
            image_digest="b" * 64,
            environment_digest="c" * 64,
            source_digest="d" * 64,
            patch_digest=None,
            resource_usage=SandboxResourceUsage(
                wall_ms=3000, max_memory_bytes=1024, disk_written_bytes=0, output_bytes=64
            ),
            artifact_refs=[],
            isolation_checks=[IsolationCheckResult(check_id="network_none", passed=True)],
            signer_key_id=key_id,
            signature="ed25519:placeholder",
        )
        diff_digest = hashlib.sha256(SEEDED_DIFF.encode()).hexdigest()
        patched = baseline.model_copy(
            update={
                "job_id": str(uuid.uuid4()),
                "capability_nonce": "cert-nonce-b",
                "started_at": now - timedelta(seconds=4),
                "exit_code": 0,
                "patch_digest": diff_digest,
                "source_digest": "e" * 64,
                "signature": "ed25519:placeholder",
            }
        )
        baseline = sign_model_ed25519(
            baseline, private_key=private_key, key_id=key_id, domain=DOMAIN_RESULT_V1
        )
        patched = sign_model_ed25519(
            patched, private_key=private_key, key_id=key_id, domain=DOMAIN_RESULT_V1
        )
        fingerprint = hashlib.sha256(FAILING_LOG.encode()).hexdigest()
        selection_digest = hashlib.sha256(b"cert-regression-selection").hexdigest()

        def _counts(parsed: Any) -> ExecutionCounts:
            return ExecutionCounts(
                executed=parsed.executed_tests_count,
                failed=parsed.failed_tests_count,
                skipped=parsed.skipped_tests_count,
            )

        facts = VerificationFacts(
            baseline=baseline,
            patched=patched,
            baseline_trust_domain=trust_domain,
            patched_trust_domain=trust_domain,
            baseline_counts=_counts(base_counts),
            patched_counts=_counts(patched_counts),
            regression_counts=_counts(patched_counts),
            regression_selection_digest=selection_digest,
            expected_regression_selection_digest=selection_digest,
            expected_failure_fingerprint=fingerprint,
            observed_baseline_fingerprint=fingerprint,
            diff_text=SEEDED_DIFF,
            changed_paths=("src/calc.py",),
            diff_digest=diff_digest,
            allowed_paths=("src/calc.py",),
            minimum_fidelity="F1_TARGETED",
            fidelity="F2_APPROX",
            security_findings=(),
            workspace_id_matches=True,
            repository_id_matches=True,
            policy_allows_patch=True,
            actor_authorized=True,
            budget_sufficient=True,
        )
        return DeterministicVerifier(keyring=keyring), facts

    async def _leg_sandbox_ab_verification(self) -> LegResult:
        self._require("pushed")
        verifier, facts = self._signed_ab_results()
        decision = verifier.evaluate(facts)
        ok = decision.publication_eligible and all(g.outcome == "pass" for g in decision.gates)
        self._state["sandbox_ok"] = ok
        self._state["verifier_decision"] = decision
        return LegResult(
            "sandbox_ab_verification",
            "PASS" if ok else "FAIL",
            "Sandbox A (baseline failure) / B (patched pass) proven by signed worker "
            "ResultV1 through DeterministicVerifier V-01..V-07 with reproducer-parsed "
            "counts. Container execution itself is covered by the worker suites (S4).",
            {
                "fixture_facts": True,
                "gates": [g.outcome for g in decision.gates],
                "publication_eligible": decision.publication_eligible,
                "locally_verified": decision.locally_verified,
                "baseline_failed": facts.baseline_counts.failed,
                "patched_failed": facts.patched_counts.failed,
            },
        )

    def _meta_client(self) -> tuple[EgressSafeHttpClient, MetaBinding]:
        if self._meta is None:
            raise LegBlocked("no Meta binding configured")
        policy = EgressPolicyEngine(
            dns_resolver=self._meta.dns_resolver,
            allowlist_provider=self._meta.allowlist_provider,
        )
        client = EgressSafeHttpClient(
            adapter="meta_inference",
            policy_engine=policy,
            ca_bundle_resolver=self._meta.ca_resolver,
            network_backend=self._meta.network_backend,
            timeout_seconds=15.0,
        )
        return client, self._meta

    async def _meta_start_double(self) -> None:
        if self._meta is not None and self._meta.tls_double is not None:
            await self._meta.tls_double.start()
            if self._meta.network_backend is None and self._meta.tls_double.port is not None:
                self._meta.network_backend = LoopbackTunnelNetworkBackend(
                    local_port=self._meta.tls_double.port
                )
            if self._meta.ca_resolver is None:
                self._meta.ca_resolver = InMemoryCaBundleResolver(
                    {"cert-meta-ca": self._meta.tls_double.ca_pem}
                )
            if self._meta.allowlist_provider is None:
                rule = RegisteredEndpointRule.from_values(
                    endpoint_id="cert-meta-double",
                    adapter="meta_inference",
                    scheme="https",
                    host="api.meta.ai",
                    port=443,
                    cidrs=["157.240.22.35/32"],
                    ca_ref="cert-meta-ca",
                )
                self._meta.allowlist_provider = InMemoryEndpointAllowlistProvider([rule])
            if self._meta.dns_resolver is None:
                self._meta.dns_resolver = ScriptedDnsResolver({"api.meta.ai": ["157.240.22.35"]})

    async def _meta_list_models(self) -> list[dict[str, Any]]:
        await self._meta_start_double()
        client, binding = self._meta_client()
        url = f"{binding.endpoint_base_url.rstrip('/')}/models"
        async with client:
            resp = await client.request(
                "GET", url, headers={"Authorization": f"Bearer {binding.api_key}"}
            )
        if resp.status_code != 200:
            # ProviderError.provider is Literal["github", "gitlab"] in the
            # production contracts, so a Meta failure cannot carry
            # provider="meta" there; raise a plain error with the mapped code.
            code_by_status = {
                401: "REVOKED",
                403: "FORBIDDEN",
                404: "NOT_FOUND",
                429: "RATE_LIMIT",
            }
            code = code_by_status.get(resp.status_code, "TRANSIENT")
            raise RuntimeError(f"meta_models_{code}: HTTP {resp.status_code}")
        payload = resp.json()
        data = payload.get("data") if isinstance(payload, Mapping) else None
        return [m for m in data if isinstance(m, dict)] if isinstance(data, list) else []

    async def _resolve_meta_pricing(self, model_id: str) -> ModelPricingRate | None:
        """Resolve the spend-accounting rate. DRESS: MetaBinding fixture only.
        LIVE: canonical LiteLlmPricingCatalog only; never the dress fixture."""
        if self._meta is None:
            return None
        if self._config.mode == "DRESS_REHEARSAL":
            rate = self._meta.pricing_rate
            return rate if rate is not None and rate.configured else None
        catalog = LiteLlmPricingCatalog(egress_policy=EgressPolicyEngine())
        try:
            await catalog.refresh_once()
        except Exception:
            return None
        rate = catalog.current_rates().get(model_id)
        return rate if rate is not None and rate.configured else None

    def _bound_max_tokens(
        self, *, prompt: str, cap: Decimal, pricing: ModelPricingRate
    ) -> tuple[int, int]:
        """Worst-case preflight: (estimated_input_tokens, bounded max_tokens).

        Returns max_tokens=0 when even the estimated input alone busts the cap,
        so the caller refuses before any spend (Security Medium, PAND-56).
        """
        input_est = estimate_worst_case_input_tokens(prompt, item_count=1)
        input_cost = compute_exact_token_cost(
            input_tokens=input_est, output_tokens=0, pricing=pricing
        ).amount
        if input_cost > cap:
            return input_est, 0
        out_rate = pricing.output_per_1m_tokens.amount
        if out_rate <= 0:
            return input_est, 0
        remaining = cap - input_cost
        max_tokens = int((remaining * Decimal("1000000")) // out_rate)
        max_tokens = max(0, min(max_tokens, 4096))
        while max_tokens > 0:
            worst = compute_exact_token_cost(
                input_tokens=input_est, output_tokens=max_tokens, pricing=pricing
            ).amount
            if worst <= cap:
                break
            max_tokens -= 1
        return input_est, max_tokens

    async def _leg_meta_diagnosis_patch(self) -> LegResult:
        if self._config.provider != "meta":
            self._require("sandbox_ok")
        await self._meta_start_double()
        client, binding = self._meta_client()
        cap = self._config.spend_cap_usd or Decimal("1.00")
        try:
            models = await self._meta_list_models()
            model_ids = [str(m.get("id")) for m in models if m.get("id")]
            wanted = self._config.model_id.strip()
            model_id: str | None = None
            if wanted:
                model_id = str(validate_supported_meta_model_id(wanted))
            else:
                for candidate in model_ids:
                    try:
                        model_id = str(validate_supported_meta_model_id(candidate))
                        break
                    except ValueError:
                        continue
            if model_id is None:
                return LegResult(
                    "meta_diagnosis_patch",
                    "FAIL",
                    "no allowlisted Meta model id offered by endpoint",
                    {"model_ids": model_ids},
                )
            prompt = (
                "Diagnose this failing test and propose the minimal fix as JSON "
                '{"root_cause": "...", "fix_summary": "..."}.\n'
                f"Log:\n{FAILING_LOG}\nDiff:\n{SEEDED_DIFF}"
            )
            pricing = await self._resolve_meta_pricing(model_id)
            if pricing is None:
                return LegResult(
                    "meta_diagnosis_patch",
                    "FAIL",
                    "no configured canonical pricing rate for model; "
                    "refusing spend without verified pricing",
                    {"model": model_id, "pricing_revision": None},
                )
            input_est, max_tokens = self._bound_max_tokens(prompt=prompt, cap=cap, pricing=pricing)
            if max_tokens <= 0:
                return LegResult(
                    "meta_diagnosis_patch",
                    "FAIL",
                    "worst-case preflight exceeds the approved spend cap; "
                    "refusing spend before the call",
                    {
                        "model": model_id,
                        "pricing_revision": pricing.pricing_revision,
                        "estimated_input_tokens": input_est,
                        "spend_cap_usd": str(cap),
                    },
                )
            async with client:
                resp = await client.request(
                    "POST",
                    f"{binding.endpoint_base_url.rstrip('/')}/chat/completions",
                    headers={
                        "Authorization": f"Bearer {binding.api_key}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": model_id,
                        "max_tokens": max_tokens,
                        "messages": [{"role": "user", "content": prompt}],
                    },
                )
            if resp.status_code != 200:
                return LegResult(
                    "meta_diagnosis_patch",
                    "FAIL",
                    f"Meta chat completion returned HTTP {resp.status_code}",
                    {
                        "model": model_id,
                        "http_status": resp.status_code,
                        "pricing_revision": pricing.pricing_revision,
                    },
                )
            payload = resp.json()
            choices = payload.get("choices") if isinstance(payload, Mapping) else None
            content = ""
            usage: dict[str, Any] = {}
            if isinstance(choices, list) and choices and isinstance(choices[0], Mapping):
                message = choices[0].get("message") or {}
                content = str(message.get("content") or "") if isinstance(message, Mapping) else ""
            if isinstance(payload, Mapping) and isinstance(payload.get("usage"), Mapping):
                usage = dict(payload["usage"])
            try:
                diagnosis = json.loads(content)
            except ValueError:
                diagnosis = {}
            prompt_tokens = int(usage.get("prompt_tokens") or 0)
            completion_tokens = int(usage.get("completion_tokens") or 0)
            cost = compute_exact_token_cost(
                input_tokens=prompt_tokens, output_tokens=completion_tokens, pricing=pricing
            )
            ok = (
                isinstance(diagnosis, dict)
                and "root_cause" in diagnosis
                and cost.amount <= cap
                and cost.amount > 0
            )
            self._state["meta_ok"] = ok
            self._state["diagnosis"] = diagnosis if isinstance(diagnosis, dict) else {}
            return LegResult(
                "meta_diagnosis_patch",
                "PASS" if ok else "FAIL",
                "diagnosis via production egress wire path to Meta chat completions; "
                "max_tokens bounded by worst-case preflight against the approved cap "
                "before spend, then exact cost computed with "
                "budgets.compute_exact_token_cost under the resolved pricing rate",
                {
                    "model": model_id,
                    "pricing_revision": pricing.pricing_revision,
                    "input_per_1m_usd": str(pricing.input_per_1m_tokens.amount),
                    "output_per_1m_usd": str(pricing.output_per_1m_tokens.amount),
                    "estimated_input_tokens": input_est,
                    "max_tokens_bound": max_tokens,
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "cost_usd": str(cost.amount),
                    "spend_cap_usd": str(cap),
                    "diagnosis_keys": sorted(diagnosis.keys())
                    if isinstance(diagnosis, dict)
                    else [],
                },
            )
        finally:
            if binding.tls_double is not None:
                await binding.tls_double.stop()

    async def _leg_approval_gate(self) -> LegResult:
        self._require("sandbox_ok", "meta_ok")
        decision = self._state.get("verifier_decision")
        eligible = bool(decision and decision.publication_eligible)
        next_state, next_grade = validate_repair_transition(
            current_state="verifying",
            target_state="policy_gate",
            current_proof_grade="locally_verified",
        )
        transition_ok = next_state == "policy_gate" and next_grade == "locally_verified"
        ok = eligible and transition_ok
        self._state["approval_ok"] = ok
        return LegResult(
            "approval_gate",
            "PASS" if ok else "FAIL",
            "ADR-031 gate: locally_verified proof allows verifying -> policy_gate and "
            "verifier publication_eligible. Persisted approval decision API is covered "
            "by test_repairs_and_approvals; this leg proves eligibility through the "
            "product state machine.",
            {
                "publication_eligible": eligible,
                "transition": "verifying->policy_gate",
                "proof_grade": "locally_verified",
                "validated_state": next_state,
                "validated_grade": next_grade,
            },
        )

    async def _leg_draft_pr_mr(self) -> LegResult:
        self._require("approval_ok", "pushed")
        ctx = self._require_ctx()
        adapter = self._adapter_for_calls()
        repo = self._config.repo_full_name
        now = datetime.now(tz=UTC)
        base_sha = str(self._state.get("base_sha") or DRESS_BASE_SHA)
        ref = await adapter.create_branch(
            self._session,
            ctx,
            repo_full_name=repo,
            branch_name=FIX_BRANCH,
            from_sha=base_sha,
            now=now,
        )
        fix_sha = await adapter.push_commit(
            self._session,
            ctx,
            repo_full_name=repo,
            branch_name=ref,
            expected_parent_sha=base_sha,
            commit_message="cert: fix seeded calc regression (PAND-56)",
            file_changes={"src/calc.py": FIXED_SOURCE},
            now=now,
        )
        marker = f"red2pr-cert:{self._run_id}"
        diagnosis = self._state.get("diagnosis") or {}
        body_text = (
            f"{marker}\nRoot cause: {diagnosis.get('root_cause', 'seeded add() regression')}\n"
            "V-01..V-07 locally verified; awaiting human review (draft)."
        )
        record = await adapter.create_draft_review(
            self._session,
            ctx,
            repo_full_name=repo,
            head_branch=FIX_BRANCH,
            base_branch="main",
            title="fix: seeded calc regression",
            body=body_text,
            now=now,
        )
        found = await adapter.find_review_by_marker(
            self._session,
            ctx,
            repo_full_name=repo,
            head_branch=FIX_BRANCH,
            marker=marker,
            now=now,
        )
        idempotent_number = found.number if found is not None else None
        ok = (
            bool(record.number)
            and record.draft
            and idempotent_number == record.number
            and record.head_sha == fix_sha
        )
        self._state.update(fix_sha=fix_sha, draft_number=record.number, draft_done=ok)
        return LegResult(
            "draft_pr_mr",
            "PASS" if ok else "FAIL",
            "fix pushed and Draft PR/MR created through production adapter; "
            "marker lookup returns the same draft (idempotent publication)",
            {
                "number": record.number,
                "html_url": record.html_url,
                "draft": record.draft,
                "state": record.state,
                "head_sha": record.head_sha,
                "fix_sha": fix_sha,
                "idempotent_number": idempotent_number,
            },
        )

    async def _leg_v08_remote_ci(self) -> LegResult:
        self._require("draft_done")
        ctx = self._require_ctx()
        adapter = self._adapter_for_calls()
        fix_sha = str(self._state.get("fix_sha") or "")

        async def _poll_checks() -> Any:
            checks_now = await adapter.get_remote_checks(
                self._session,
                ctx,
                repo_full_name=self._config.repo_full_name,
                head_sha=fix_sha,
                now=datetime.now(tz=UTC),
            )
            return evaluate_required_checks(
                expected_sha=fix_sha,
                required_names=list(self._config.required_checks),
                checks=list(checks_now),
            )

        waited = await wait_bounded(
            config=self._wait_config(),
            poll=_poll_checks,
            classify=lambda verdict: classify_remote_outcome(verdict.outcome),
            sleep=self._sleep,
            monotonic=self._monotonic,
        )
        verdict = waited.value
        assert verdict is not None
        checks = verdict.observations
        if waited.status == "BLOCKED":
            self._state["v08_ok"] = False
            return LegResult(
                "v08_remote_ci",
                "BLOCKED",
                "V-08 remote CI still pending at the bounded deadline: timing "
                "BLOCKED, not a product FAIL (pending != failed). Re-running "
                "this harness repeats the adapter legs; the product path "
                "(product_e2e_orchestrator) never re-spends inference on "
                "polling because Meta is called once by the deployed stack.",
                {
                    "outcome": verdict.outcome,
                    "missing_required": list(verdict.missing_required),
                    "wrong_sha_required": list(verdict.wrong_sha_required),
                    "check_names": sorted(
                        {str(c.get("check_name")) for c in checks if isinstance(c, Mapping)}
                    ),
                    "expected_sha": fix_sha,
                    "attempts": waited.attempts,
                    "deadline_seconds": self._config.remote_ci_deadline_seconds,
                },
            )
        ok = verdict.outcome == "passed"
        self._state["v08_ok"] = ok
        return LegResult(
            "v08_remote_ci",
            "PASS" if ok else "FAIL",
            "V-08 exact-SHA remote CI verdict via publisher.remote_observer."
            "evaluate_required_checks over adapter get_remote_checks observations, "
            "bounded-waited (pending is waited on, never an instant FAIL)",
            {
                "outcome": verdict.outcome,
                "missing_required": list(verdict.missing_required),
                "wrong_sha_required": list(verdict.wrong_sha_required),
                "check_names": sorted(
                    {str(c.get("check_name")) for c in checks if isinstance(c, Mapping)}
                ),
                "expected_sha": fix_sha,
                "attempts": waited.attempts,
            },
        )

    async def _leg_negative_fork_block(self) -> LegResult:
        fork = WorkflowHazardScanner.classify_pull_request_trust(
            base_repo_id="501001", head_repo_id="999002", head_repo_fork=True
        )
        same = WorkflowHazardScanner.classify_pull_request_trust(
            base_repo_id="501001", head_repo_id="501001", head_repo_fork=False
        )
        ok = (
            fork.untrusted_fork
            and not fork.allow_auto_repair
            and same.trusted_same_repo
            and same.allow_auto_repair
        )
        return LegResult(
            "negative_fork_block",
            "PASS" if ok else "FAIL",
            "SEC-031: untrusted fork head never inherits base-repo execution grants",
            {
                "fork_reason": fork.reason_code,
                "allow_auto_repair": fork.allow_auto_repair,
                "same_repo_allow_auto_repair": same.allow_auto_repair,
            },
        )

    async def _leg_negative_replay_dedup(self) -> LegResult:
        self._require("webhook_ok")
        headers = dict(self._state.get("webhook_headers") or {})
        body = bytes(self._state.get("webhook_body") or b"")
        auth_mode = (
            "gitlab_signed_v19"
            if self._config.provider == "gitlab"
            else self._require_ctx().auth_mode
        )
        digest = hashlib.sha256(body).hexdigest()
        first_key = WebhookIngestService._extract_event_and_delivery_id(
            provider=self._provider_kind(),
            auth_mode=auth_mode,
            headers=headers,
            payload_digest=digest,
        )[1]
        second_key = WebhookIngestService._extract_event_and_delivery_id(
            provider=self._provider_kind(),
            auth_mode=auth_mode,
            headers=headers,
            payload_digest=digest,
        )[1]
        secret = bytes(
            self._credentials_present.get("webhook_secret_bytes") or DRESS_WEBHOOK_SECRET
        )
        ts = int(datetime.now(tz=UTC).timestamp())
        probe_body = b'{"event":"red2pr.cert_replay_probe"}'
        probe_headers = sign_webhook_delivery(
            secret=secret,
            event_id="cert-replay-event",
            delivery_id=f"cert-replay-{self._run_id}",
            key_id="cert-v1",
            timestamp=ts,
            body=probe_body,
        )
        consumed: set[str] = set()
        first = verify_webhook_delivery(
            secret=secret,
            headers=probe_headers,
            body=probe_body,
            now=ts,
            consumed_delivery_ids=consumed,
        )
        replay = verify_webhook_delivery(
            secret=secret,
            headers=probe_headers,
            body=probe_body,
            now=ts,
            consumed_delivery_ids=consumed,
        )
        ok = first_key == second_key and first and not replay
        return LegResult(
            "negative_replay_dedup",
            "PASS" if ok else "FAIL",
            "production delivery-id extraction is stable for identical payloads (durable "
            "inbox dedup key) and the production signed-webhook verifier rejects replay "
            "of a consumed delivery id. DB inbox dedup itself is covered by "
            "test_webhook_and_polling_reconcile.",
            {
                "delivery_key_stable": first_key == second_key,
                "first_delivery_accepted": bool(first),
                "replay_rejected": not replay,
            },
        )

    async def _leg_negative_revocation_mid_flow(self) -> LegResult:
        if self._double is None:
            return LegResult(
                "negative_revocation_mid_flow",
                "BLOCKED",
                "live revocation needs an out-of-band credential revoke by the "
                "operator (harness must not revoke real test-repo credentials "
                "mid-flow without explicit consent); unsupported in LIVE here",
                {"error_code": None, "double_bound": False},
            )
        self._require("draft_done")
        ctx = self._require_ctx()
        adapter = self._adapter_for_calls()
        double = self._double
        error_code: str | None = None
        try:
            if self._config.provider == "gitlab":
                double.pat_revoked = True
            else:
                double.revoked = True
            try:
                await adapter.get_permissions(self._session, ctx, now=datetime.now(tz=UTC))
            except ProviderError as exc:
                error_code = exc.code
        finally:
            if self._config.provider == "gitlab":
                double.pat_revoked = False
            else:
                double.revoked = False
        ok = error_code == "REVOKED"
        return LegResult(
            "negative_revocation_mid_flow",
            "PASS" if ok else "FAIL",
            "mid-flow credential revocation surfaces as normalized REVOKED provider error",
            {"error_code": error_code},
        )

    def _cleanup_transport(self) -> httpx.AsyncBaseTransport | None:
        double = self._double
        if double is None:
            return None
        transport_fn = getattr(double, "transport", None)
        return transport_fn() if callable(transport_fn) else None

    async def _cleanup_call(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        json_body: Any = None,
    ) -> int:
        transport = self._cleanup_transport()
        if transport is not None:
            # Dress rehearsal: hermetic double transport (no network exists).
            async with httpx.AsyncClient(
                transport=transport, trust_env=False, timeout=httpx.Timeout(15.0)
            ) as client:
                resp = await client.request(method, url, headers=headers, json=json_body)
            return resp.status_code
        # LIVE: stay on the production DNS-pinning egress path.
        adapter_kind = cast(Any, self._config.provider)
        async with EgressSafeHttpClient(
            adapter=adapter_kind,
            policy_engine=EgressPolicyEngine(),
            timeout_seconds=15.0,
        ) as client:
            resp = await client.request(method, url, headers=headers, json=json_body)
        return resp.status_code

    async def _leg_cleanup(self) -> LegResult:
        ctx = self._require_ctx()
        adapter = self._adapter_for_calls()
        base = ctx.base_url.rstrip("/")
        repo = self._config.repo_full_name
        branches_deleted = 0
        draft_closed = False
        errors: list[str] = []
        token = self._vault.last_minted_token if self._vault else None
        gl_token: str | None = None
        if (
            self._config.provider == "gitlab"
            and self._vault is not None
            and ctx.credential_secret_ref
        ):
            gl_token = await self._vault.resolve_provider_access_token(
                self._session,
                workspace_id=ctx.workspace_id,
                secret_ref=ctx.credential_secret_ref,
            )
        number = self._state.get("draft_number")
        created_branches: list[str] = []
        if self._state.get("fix_sha"):
            created_branches.append(FIX_BRANCH)
        if self._state.get("pushed"):
            created_branches.append(FAILING_BRANCH)
        try:
            if number:
                if self._config.provider == "gitlab":
                    status = await self._cleanup_call(
                        "PUT",
                        f"{base}/api/v4/projects/{repo.replace('/', '%2F')}"
                        f"/merge_requests/{number}",
                        headers={"PRIVATE-TOKEN": gl_token or "", "Accept": "application/json"},
                        json_body={"state_event": "close"},
                    )
                elif token:
                    status = await self._cleanup_call(
                        "PATCH",
                        f"{base}/repos/{repo}/pulls/{number}",
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Accept": "application/vnd.github+json",
                        },
                        json_body={"state": "closed"},
                    )
                else:
                    status = 0
                    errors.append("no minted token available for draft cleanup call")
                draft_closed = status == 200
                if not draft_closed and number:
                    errors.append(f"draft close returned HTTP {status}")
            for branch in created_branches:
                if self._config.provider == "gitlab":
                    status = await self._cleanup_call(
                        "DELETE",
                        f"{base}/api/v4/projects/{repo.replace('/', '%2F')}"
                        f"/repository/branches/{branch.replace('/', '%2F')}",
                        headers={"PRIVATE-TOKEN": gl_token or ""},
                    )
                elif token:
                    status = await self._cleanup_call(
                        "DELETE",
                        f"{base}/repos/{repo}/git/refs/heads/{branch}",
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Accept": "application/vnd.github+json",
                        },
                    )
                else:
                    status = 0
                if status in {200, 204}:
                    branches_deleted += 1
                else:
                    errors.append(f"delete {branch} returned HTTP {status}")
        finally:
            await adapter.revoke_connection(self._session, ctx)
        tokens_purged = (
            self._vault is not None and self._vault.cached_token_count(ctx.workspace_id) == 0
        )
        expected_branches = len(created_branches)
        ok = not errors and branches_deleted == expected_branches and tokens_purged
        if number:
            ok = ok and draft_closed
        return LegResult(
            "cleanup",
            "PASS" if ok else "FAIL",
            "close draft, delete cert branches, revoke connection (purges cached "
            "JIT tokens + seals credentials revoked) through provider APIs; "
            "LIVE cleanup calls ride the production EgressSafeHttpClient "
            "DNS-pinning path (dress uses the hermetic double transport)",
            {
                "draft_closed": draft_closed,
                "branches_deleted": branches_deleted,
                "tokens_purged": tokens_purged,
                "errors": errors,
            },
        )


def _dress_config(provider: CertProvider) -> CertConfig:
    return CertConfig(
        mode="DRESS_REHEARSAL",
        provider=provider,
        spend_cap_usd=Decimal("1.00"),
        base_url="https://api.github.com" if provider == "github" else "https://gitlab.com",
        repo_full_name=DRESS_GITHUB_REPO,
        required_checks=DRESS_REQUIRED_CHECKS,
        workspace_id="ws-cert-dress",
        connection_id="conn-cert-dress",
    )


def build_dress_orchestrator(
    config: CertConfig,
    *,
    double: Any,
    bound: bool = True,
    vault: InMemoryCertVault | None = None,
    github_adapter: GitHubAppAdapter | None = None,
    gitlab_adapter: GitLabAdapter | None = None,
    ctx: ProviderConnectionContext | None = None,
    meta_binding: MetaBinding | None = None,
) -> CertOrchestrator:
    if config.mode != "DRESS_REHEARSAL":
        raise ValueError("build_dress_orchestrator requires config.mode == DRESS_REHEARSAL")
    if not bound or double is None:
        raise ValueError(
            "dress rehearsal requires a bound local double "
            "(transport_override / TLS double); bound=False refused"
        )
    meta = meta_binding or MetaBinding(api_key=DRESS_META_API_KEY, pricing_rate=DRESS_PRICING_RATE)
    creds: dict[str, Any] = {"webhook_secret_bytes": DRESS_WEBHOOK_SECRET}
    return CertOrchestrator(
        config,
        credentials_present=creds,
        vault=vault,
        github_adapter=github_adapter,
        gitlab_adapter=gitlab_adapter,
        ctx=ctx,
        meta_binding=meta,
        doubles_bound=True,
        double=double,
    )


def build_live_orchestrator(
    config: CertConfig,
    *,
    credentials: Mapping[str, str],
) -> CertOrchestrator:
    """Bind production adapters to real provider APIs (no doubles, ever)."""
    if config.mode != "LIVE":
        raise ValueError("build_live_orchestrator requires config.mode == LIVE")
    provider = config.provider
    present: dict[str, Any] = dict(credentials)
    webhook_secret = (credentials.get("webhook_secret") or "").strip()
    if webhook_secret:
        present["webhook_secret_bytes"] = webhook_secret.encode()
    vault = InMemoryCertVault()
    github_adapter: GitHubAppAdapter | None = None
    gitlab_adapter: GitLabAdapter | None = None
    ctx: ProviderConnectionContext | None = None
    from red2pr_control.integrations.base import ProviderCredentialVaultProtocol

    vault_proto = cast(ProviderCredentialVaultProtocol, vault)
    if provider == "github":
        pem_raw = credentials.get("github_app_pem") or ""
        pem = pem_raw if "\n" in pem_raw else pem_raw.replace("\\n", "\n")
        cred_ref = vault.seed(pem.encode(), purpose="provider_read") if pem.strip() else ""
        hook_ref = (
            vault.seed(webhook_secret.encode(), purpose="webhook_auth") if webhook_secret else ""
        )
        github_adapter = GitHubAppAdapter(vault=vault_proto, egress_policy=EgressPolicyEngine())
        ctx = ProviderConnectionContext(
            workspace_id=config.workspace_id,
            connection_id=config.connection_id,
            provider="github",
            base_url=(config.base_url or "https://api.github.com").rstrip("/"),
            app_id=(credentials.get("github_app_id") or "").strip() or None,
            client_id=None,
            installation_id=(credentials.get("github_installation_id") or "").strip() or None,
            credential_secret_ref=cred_ref or None,
            webhook_secret_ref=hook_ref or None,
            auth_mode="github_app",
        )
    elif provider == "gitlab":
        token = (credentials.get("gitlab_token") or "").strip()
        cred_ref = vault.seed(token.encode(), purpose="provider_read") if token else ""
        hook_ref = (
            vault.seed(webhook_secret.encode(), purpose="webhook_auth") if webhook_secret else ""
        )
        gitlab_adapter = GitLabAdapter(vault=vault_proto, egress_policy=EgressPolicyEngine())
        ctx = ProviderConnectionContext(
            workspace_id=config.workspace_id,
            connection_id=config.connection_id,
            provider="gitlab",
            base_url=(
                config.base_url or credentials.get("gitlab_base_url") or "https://gitlab.com"
            ).rstrip("/"),
            app_id=None,
            client_id=None,
            installation_id=None,
            credential_secret_ref=cred_ref or None,
            webhook_secret_ref=hook_ref or None,
            auth_mode="gitlab_signed_v19",
        )
    meta_binding = MetaBinding(
        api_key=(credentials.get("meta_api_key") or "").strip(),
        endpoint_base_url=(credentials.get("meta_base_url") or DEFAULT_META_API_BASE_URL).rstrip(
            "/"
        ),
    )
    return CertOrchestrator(
        config,
        credentials_present=present,
        vault=vault,
        github_adapter=github_adapter,
        gitlab_adapter=gitlab_adapter,
        ctx=ctx,
        meta_binding=meta_binding,
        doubles_bound=False,
        double=None,
    )


def live_config_from_env(provider: CertProvider) -> tuple[CertConfig, dict[str, str]]:
    """Build (config, credentials) from RED2PR_LIVE_* env vars. Pure; no I/O."""

    def _get(name: str) -> str:
        return os.environ.get(name, "").strip()

    cap_raw = _get("RED2PR_LIVE_META_SPEND_CAP_USD")
    try:
        cap = Decimal(cap_raw) if cap_raw else None
    except Exception:
        cap = None
    checks_raw = _get("RED2PR_LIVE_REQUIRED_CHECKS")
    required = tuple(c.strip() for c in checks_raw.split(",") if c.strip()) if checks_raw else ()
    credentials: dict[str, str] = {
        "webhook_secret": _get("RED2PR_LIVE_WEBHOOK_SECRET"),
        "meta_api_key": _get("RED2PR_LIVE_META_API_KEY"),
        "meta_base_url": _get("RED2PR_LIVE_META_BASE_URL") or DEFAULT_META_API_BASE_URL,
    }
    if provider == "github":
        credentials.update(
            {
                "github_app_pem": os.environ.get("RED2PR_LIVE_GITHUB_APP_PEM", ""),
                "github_app_id": _get("RED2PR_LIVE_GITHUB_APP_ID"),
                "github_installation_id": _get("RED2PR_LIVE_GITHUB_INSTALLATION_ID"),
            }
        )
        base_url = _get("RED2PR_LIVE_GITHUB_BASE_URL") or "https://api.github.com"
        repo = _get("RED2PR_LIVE_GITHUB_REPO")
    elif provider == "gitlab":
        credentials.update(
            {
                "gitlab_token": _get("RED2PR_LIVE_GITLAB_TOKEN"),
                "gitlab_base_url": _get("RED2PR_LIVE_GITLAB_BASE_URL"),
            }
        )
        base_url = _get("RED2PR_LIVE_GITLAB_BASE_URL")
        repo = _get("RED2PR_LIVE_GITLAB_PROJECT")
    else:
        base_url = ""
        repo = ""
    config = CertConfig(
        mode="LIVE",
        provider=provider,
        approval_id=_get(APPROVAL_ENV),
        spend_cap_usd=cap,
        base_url=base_url,
        repo_full_name=repo,
        required_checks=required,
        stack_url=_get("RED2PR_LIVE_STACK_URL"),
        model_id=_get("RED2PR_LIVE_META_MODEL_ID"),
    )
    return config, credentials


def make_dress_github_stack(
    *,
    meta_api_key: str = DRESS_META_API_KEY,
) -> tuple[CertOrchestrator, GitHubDouble]:
    from red2pr_control.integrations.base import ProviderCredentialVaultProtocol

    double = GitHubDouble()
    vault = InMemoryCertVault()
    cred_ref = vault.seed(double.private_key_pem, purpose="provider_read")
    hook_ref = vault.seed(DRESS_WEBHOOK_SECRET, purpose="webhook_auth")
    dns = ScriptedDnsResolver(
        {
            "api.github.com": ["140.82.112.6"],
            "api.meta.ai": ["157.240.22.35"],
        }
    )
    adapter = GitHubAppAdapter(
        vault=cast(ProviderCredentialVaultProtocol, vault),
        egress_policy=EgressPolicyEngine(dns_resolver=dns),
        transport_override=double.transport(),
    )
    ctx = ProviderConnectionContext(
        workspace_id="ws-cert-dress",
        connection_id="conn-cert-dress",
        provider="github",
        base_url="https://api.github.com",
        app_id=double.app_id,
        client_id=None,
        installation_id=double.installation_id,
        credential_secret_ref=cred_ref,
        webhook_secret_ref=hook_ref,
        auth_mode="github_app",
    )
    meta_double = MetaTlsDouble(expected_key=DRESS_META_API_KEY)
    double.meta_double = meta_double
    meta_binding = MetaBinding(
        api_key=meta_api_key, tls_double=meta_double, pricing_rate=DRESS_PRICING_RATE
    )
    orch = build_dress_orchestrator(
        _dress_config("github"),
        double=double,
        vault=vault,
        github_adapter=adapter,
        ctx=ctx,
        meta_binding=meta_binding,
    )
    return orch, double


def make_dress_gitlab_stack(
    *,
    meta_api_key: str = DRESS_META_API_KEY,
) -> tuple[CertOrchestrator, GitLabDouble]:
    from red2pr_control.integrations.base import ProviderCredentialVaultProtocol

    double = GitLabDouble()
    vault = InMemoryCertVault()
    cred_ref = vault.seed(DRESS_GITLAB_TOKEN.encode(), purpose="provider_read")
    hook_ref = vault.seed(DRESS_WEBHOOK_SECRET, purpose="webhook_auth")
    dns = ScriptedDnsResolver(
        {
            "gitlab.com": ["172.65.251.78"],
            "api.meta.ai": ["157.240.22.35"],
        }
    )
    adapter = GitLabAdapter(
        vault=cast(ProviderCredentialVaultProtocol, vault),
        egress_policy=EgressPolicyEngine(dns_resolver=dns),
        transport_override=double.transport(),
    )
    ctx = ProviderConnectionContext(
        workspace_id="ws-cert-dress",
        connection_id="conn-cert-dress",
        provider="gitlab",
        base_url="https://gitlab.com",
        app_id=None,
        client_id=None,
        installation_id=None,
        credential_secret_ref=cred_ref,
        webhook_secret_ref=hook_ref,
        auth_mode="gitlab_signed_v19",
    )
    meta_double = MetaTlsDouble(expected_key=DRESS_META_API_KEY)
    double.meta_double = meta_double
    meta_binding = MetaBinding(
        api_key=meta_api_key, tls_double=meta_double, pricing_rate=DRESS_PRICING_RATE
    )
    orch = build_dress_orchestrator(
        _dress_config("gitlab"),
        double=double,
        vault=vault,
        gitlab_adapter=adapter,
        ctx=ctx,
        meta_binding=meta_binding,
    )
    return orch, double
