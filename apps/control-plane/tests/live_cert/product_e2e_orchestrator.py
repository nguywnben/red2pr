"""PAND-157 (I2) genuine product-E2E certification orchestrator.

This harness drives the ACTUAL deployed Red2PR runtime — the
``dev_stack.py`` composition (``build_runtime_app``) — over its HTTP
API surface, plus the production GitHub adapter for disposable-repo
seeding/verification. The deployed stack itself (not this file) makes
every repair decision:

real ``workflow_run`` webhook ingest -> persisted repair -> authorized
Meta inference producing the AI-generated patch -> real worker
Sandbox A/B execution -> deterministic signed evidence -> persisted
approval (fresh MFA step-up) -> non-empty Draft PR -> exact-SHA remote
CI with bounded deterministic waiting.

Evidence separation (I1 design): this module emits schema
``product-e2e-evidence.v1`` with ``evidence_level="product_e2e"`` on
every leg. The existing ``cert_orchestrator`` emits
``live-cert-evidence.v1`` with ``evidence_level="adapter"``. Neither
report can upgrade the other, and DRESS_REHEARSAL mode can never emit
a product PASS (``product_e2e_pass`` stays false; overall is BLOCKED).

Setup endpoints driven here (each proven against the named integration
suites ``test_setup_and_egress.py``, ``test_pand33_s3b_repair_loop.py``
and ``test_repairs_and_approvals.py``; fail-closed where absent):

* owner claim/login + MFA: ``GET /api/v1/auth/csrf``,
  ``POST /api/v1/setup/claim`` or ``POST /api/v1/auth/login``,
  ``POST /api/v1/me/mfa`` (start+confirm), ``POST /api/v1/auth/step-up``
* workspace: ``GET|POST /api/v1/workspaces``
* provider connection: ``POST /api/v1/workspaces/{ws}/integrations``,
  ``POST .../integrations/{id}/probes``,
  ``POST .../integrations/{id}/sync``
* repository catalog + policy: ``GET /api/v1/workspaces/{ws}/repositories``,
  ``GET|PATCH /api/v1/workspaces/{ws}/repositories/{id}/policy``
* Meta config/consent/budget:
  ``GET /api/v1/workspaces/{ws}/models``,
  ``POST /api/v1/workspaces/{ws}/models/consents``,
  ``PATCH /api/v1/workspaces/{ws}/models/config``
* worker enrollment token: ``POST /api/v1/system/workers/enrollments``
  (the supervisor presents this token over mTLS itself; enrollment of
  the supervisor process is an operator/I3 step — repair progression
  through Sandbox A/B is the execution proof, never the minted token)
* persisted reads driving the waits: ``GET .../repairs``,
  ``GET .../repairs/{id}``, ``GET .../approvals``,
  ``GET .../approvals/{id}`` (crosscheck re-read, PAND-160),
  ``POST .../approvals/{id}/decisions``,
  ``GET .../publications``, ``GET .../publications/{id}``

Bounded waiting: every asynchronous leg polls read endpoints only,
with a configurable deadline + interval. ``pending`` at the deadline
is a timing BLOCKED, never a product FAIL. Polling never re-calls
Meta: inference happens once per repair attempt inside the deployed
stack, under the budget ledger seeded by the models-config leg.

No live/paid calls happen from importing this module or from the
gate/dress paths. LIVE mode refuses in CI and without approval,
credentials, or a plausible spend cap — before any network call.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal, Protocol, cast
from urllib.parse import quote

import httpx
from bounded_wait import (
    BoundedWaitConfig,
    WaitVerdict,
    classify_remote_outcome,
    wait_bounded,
)
from cert_orchestrator import APPROVAL_ENV
from product_e2e_env import (
    disposable_repo_problem,
    redact_text,
    stack_url_problem,
    workspace_slug_problem,
)

from red2pr_control.iam.mfa import generate_totp_code_at

ProductMode = Literal["DRESS_REHEARSAL", "LIVE"]
ProductLegStatus = Literal["PASS", "FAIL", "BLOCKED", "NOT_RUN"]

PRODUCT_EVIDENCE_SCHEMA_VERSION = "product-e2e-evidence.v1"
PRODUCT_EVIDENCE_LEVEL = "product_e2e"
SCENARIO_WORKFLOW_PATH = ".github/workflows/cert-ci.yml"
SCENARIO_DIR = Path(__file__).parent / "product_e2e_scenario"
MAX_PRODUCT_SPEND_CAP_USD = Decimal("1000")
WORKER_TRUST_DOMAIN = "red2pr-cert-e2e"
WORKER_PROFILE_ID = "python-pytest-linux"

# Terminal repair states that are an honest product FAIL for the
# sandbox/patch leg. Every other non-awaiting state keeps waiting; the
# bounded deadline turns a stall into BLOCKED, never a silent PASS.
_REPAIR_FAIL_STATES = frozenset(
    {
        "unsupported",
        "rejected",
        "expired",
        "cancelled",
        "cancel_requested",
        "remote_failed",
        "remote_unknown",
        "diagnosed_only",
        "repro_unconfirmed",
    }
)


def _in_ci() -> bool:
    return os.environ.get("CI", "").strip().lower() in {"true", "1", "yes"}


def _cap_is_plausible(cap: Decimal | None) -> bool:
    return cap is not None and cap.is_finite() and Decimal("0") < cap <= MAX_PRODUCT_SPEND_CAP_USD


def daily_cap_for(cap: Decimal, daily_workspace_cap_usd: Decimal | None = None) -> Decimal:
    """Daily workspace cap defaults to the approved session cap (PAND-158).

    The approved cap is the Owner-authorized spend bound for the run;
    silently seeding a 4x daily cap would exceed it. A larger (or
    smaller) daily window applies only when the operator explicitly
    opts in via ``daily_workspace_cap_usd`` (PAND-160 item (c): env
    ``RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD``); the gate refuses a
    set-but-nonpositive opt-in instead of silently defaulting.
    """
    return cap if daily_workspace_cap_usd is None else daily_workspace_cap_usd


@dataclass(frozen=True)
class ProductE2EConfig:
    mode: ProductMode
    approval_id: str = ""
    stack_url: str = ""
    workspace_slug: str = ""
    candidate_sha: str = ""
    repo_full_name: str = ""
    required_checks: tuple[str, ...] = ("cert-ci", "cert-unit")
    spend_cap_usd: Decimal | None = None
    daily_workspace_cap_usd: Decimal | None = None
    deadline_seconds: float = 1800.0
    poll_interval_seconds: float = 30.0
    has_bootstrap_token: bool = False
    has_owner_login: bool = False
    has_github_app_credentials: bool = False
    has_webhook_secret: bool = False
    has_meta_api_key: bool = False


def product_gate_problems(
    config: ProductE2EConfig,
    credentials_present: Mapping[str, bool],
    *,
    doubles_bound: bool = False,
    in_ci: bool | None = None,
) -> list[str]:
    """Fail-closed LIVE/dress gate evaluation. Pure: performs no network I/O."""
    problems: list[str] = []
    if config.deadline_seconds <= 0 or config.poll_interval_seconds <= 0:
        problems.append("bounded-wait deadline and poll interval must be positive")
    if not config.required_checks:
        problems.append("missing required check names for remote-CI evaluation")
    if config.mode == "LIVE":
        if in_ci is None:
            in_ci = _in_ci()
        if in_ci:
            problems.append(
                "live product-E2E must never run in CI (approval-gated local/manual runs only)"
            )
        if not config.approval_id.strip():
            problems.append(f"missing live certification approval (set {APPROVAL_ENV})")
        if not config.stack_url.strip():
            problems.append("missing deployed stack URL (RED2PR_PRODUCT_E2E_STACK_URL)")
        else:
            url_problem = stack_url_problem(config.stack_url)
            if url_problem:
                problems.append(url_problem)
        if not config.workspace_slug.strip():
            problems.append("missing workspace slug for the deployed stack")
        else:
            # Parity with check-env (PAND-163 carry 2): the slug is
            # interpolated into API paths, so the LIVE gate enforces the
            # same charset validation, not mere non-emptiness.
            slug_problem = workspace_slug_problem(config.workspace_slug)
            if slug_problem:
                problems.append(slug_problem)
        if not config.repo_full_name.strip():
            problems.append("missing disposable repository (repo_full_name)")
        else:
            # Parity with check-env (PAND-163 carry 2): never LIVE against
            # the product repository or a malformed repo name.
            repo_problem = disposable_repo_problem(config.repo_full_name)
            if repo_problem:
                problems.append(repo_problem)
        if not _cap_is_plausible(config.spend_cap_usd):
            problems.append(
                "missing or implausible approved spend cap "
                "(spend cap required, 0 < cap <= 1000 USD)"
            )
        if config.daily_workspace_cap_usd is not None:
            daily_opt_in = config.daily_workspace_cap_usd
            if not (daily_opt_in.is_finite() and daily_opt_in > 0):
                problems.append(
                    "daily workspace cap opt-in must be positive when set "
                    "(unset defaults to the approved session cap)"
                )
            elif daily_opt_in > MAX_PRODUCT_SPEND_CAP_USD:
                problems.append(
                    "daily workspace cap opt-in must not exceed the maximum "
                    "spend cap (1000 USD) when set"
                )
            elif (
                config.spend_cap_usd is not None
                and config.spend_cap_usd.is_finite()
                and daily_opt_in < config.spend_cap_usd
            ):
                # Production validator: a positive daily cap below the
                # session cap is rejected server-side; refuse at the gate.
                problems.append(
                    "daily workspace cap opt-in must be at least the approved session cap when set"
                )
        if not (
            credentials_present.get("has_bootstrap_token")
            or credentials_present.get("has_owner_login")
        ):
            problems.append(
                "missing owner session bootstrap: provide a one-use bootstrap "
                "token (fresh stack claim) or owner login credentials"
            )
        if not credentials_present.get("has_github_app_credentials"):
            problems.append("missing GitHub App credentials for connection + seeding")
        if not credentials_present.get("has_webhook_secret"):
            problems.append("missing webhook secret for the GitHub App connection")
        if not credentials_present.get("has_meta_api_key"):
            problems.append("missing Meta API key for workspace model config")
    else:
        if not doubles_bound:
            problems.append(
                "dress rehearsal requires bound local doubles "
                "(stack client + disposable-repo seeder); refusing real network"
            )
    return problems


@dataclass
class ProductLegResult:
    id: str
    status: ProductLegStatus
    detail: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    evidence_level: str = PRODUCT_EVIDENCE_LEVEL

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "detail": self.detail,
            "evidence": self.evidence,
            "evidence_level": self.evidence_level,
        }


@dataclass
class ProductReport:
    mode: ProductMode
    run_id: str
    legs: list[ProductLegResult]
    candidate_sha: str = ""
    gate_blocked: bool = False

    @property
    def product_e2e_pass(self) -> bool:
        """True only for a LIVE run where every product leg PASSes."""
        return (
            self.mode == "LIVE"
            and not self.gate_blocked
            and bool(self.legs)
            and all(leg.status == "PASS" for leg in self.legs)
        )

    @property
    def overall(self) -> str:
        if self.gate_blocked:
            return "BLOCKED"
        statuses = [leg.status for leg in self.legs]
        # PAND-163 carry 4: an empty leg set can never PASS. Overall PASS
        # requires a non-empty leg set with every leg PASS (anything else
        # unrecognized also fails closed to BLOCKED below).
        if not statuses:
            return "BLOCKED"
        if any(s == "FAIL" for s in statuses):
            return "FAIL"
        if any(s != "PASS" for s in statuses):
            return "BLOCKED"
        if self.mode == "DRESS_REHEARSAL":
            # Dress proves mechanics only; it can never emit product PASS.
            return "BLOCKED"
        return "PASS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": PRODUCT_EVIDENCE_SCHEMA_VERSION,
            "evidence_level": PRODUCT_EVIDENCE_LEVEL,
            "mode": self.mode,
            "run_id": self.run_id,
            "candidate_sha": self.candidate_sha or None,
            "overall": self.overall,
            "product_e2e_pass": self.product_e2e_pass,
            "legs": [leg.to_dict() for leg in self.legs],
        }


class StackResponse(Protocol):
    status_code: int

    def json(self) -> Any: ...


class StackClient(Protocol):
    """Minimal HTTP contract the orchestrator drives (httpx in LIVE)."""

    async def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
    ) -> StackResponse: ...


class DisposableRepoSeeder(Protocol):
    """Disposable-repo seeding/verification via the production adapter."""

    async def seed_broken_main(self, *, repo_full_name: str, files: Mapping[str, str]) -> str: ...

    async def fetch_file(self, *, repo_full_name: str, path: str, ref: str) -> str | None: ...


class HttpxStackClient:
    """LIVE stack client: one cookie-aware httpx session for the run."""

    def __init__(self, base_url: str) -> None:
        self._client = httpx.AsyncClient(
            base_url=base_url.rstrip("/"),
            timeout=httpx.Timeout(30.0),
            trust_env=False,
            follow_redirects=False,
        )

    async def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
    ) -> httpx.Response:
        return await self._client.request(method, path, headers=headers, json=json_body)

    async def aclose(self) -> None:
        await self._client.aclose()


def load_scenario_files() -> dict[str, str]:
    """Read the seeded disposable-repo scenario assets (broken ``main``)."""
    files: dict[str, str] = {}
    for path in sorted(SCENARIO_DIR.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            rel = path.relative_to(SCENARIO_DIR).as_posix()
            files[rel] = path.read_text(encoding="utf-8")
    return files


def _totp_at(secret_base32: str, at: datetime) -> str:
    padded = secret_base32.strip().upper()
    padded += "=" * (-len(padded) % 8)
    raw = base64.b32decode(padded)
    return generate_totp_code_at(raw, at_time=at)


def _money(value: Decimal) -> dict[str, str]:
    return {"amount": format(value.quantize(Decimal("0.000001")), "f"), "currency": "USD"}


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _segment(value: object) -> str:
    """Percent-quote one URL path segment (PAND-160 item (d)).

    Workspace slugs and server-issued ids are interpolated into request
    paths by the legs; quoting here keeps a hostile or malformed segment
    inside its single path slot instead of traversing or injecting a
    query/fragment into the constructed URL.
    """
    return quote(str(value), safe="")


PRODUCT_LEG_IDS: tuple[str, ...] = (
    "stack_health",
    "owner_session_mfa",
    "workspace_bootstrap",
    "provider_connection",
    "catalog_sync_repo",
    "model_config_consent_budget",
    "repo_policy",
    "worker_enrollment",
    "seed_disposable_repo",
    "webhook_repair_persisted",
    "sandbox_patch_awaiting_approval",
    "persisted_approval",
    "approval_decision",
    "draft_pr_nonempty_diff",
    "remote_ci_bounded_wait",
    "evidence_crosscheck",
)


class ProductLegBlocked(Exception):
    """Raised when a prerequisite product leg did not PASS."""


class ProductE2EOrchestrator:
    """Walks the genuine deployed-runtime product-E2E leg sequence."""

    def __init__(
        self,
        config: ProductE2EConfig,
        *,
        client: StackClient,
        seeder: DisposableRepoSeeder,
        credentials: Mapping[str, str],
        credentials_present: Mapping[str, bool],
        doubles_bound: bool = False,
        sleep: Callable[[float], Awaitable[None]] | None = None,
        monotonic: Callable[[], float] | None = None,
    ) -> None:
        self._config = config
        self._client = client
        self._seeder = seeder
        self._credentials = dict(credentials)
        self._credentials_present = dict(credentials_present)
        self._doubles_bound = doubles_bound
        self._sleep: Callable[[float], Awaitable[None]] = sleep or asyncio.sleep
        self._monotonic: Callable[[], float] = monotonic or time.monotonic
        self._run_id = str(uuid.uuid4())
        self._state: dict[str, Any] = {}
        self._csrf_token = ""
        self._totp_secret_base32 = ""
        self.last_report: ProductReport | None = None

    # -- plumbing ---------------------------------------------------------

    def _wait_config(self) -> BoundedWaitConfig:
        return BoundedWaitConfig(
            deadline_seconds=self._config.deadline_seconds,
            poll_interval_seconds=self._config.poll_interval_seconds,
        )

    def _origin(self) -> str:
        return self._config.stack_url.rstrip("/") or "https://stack.invalid"

    def _headers(
        self,
        *,
        idempotency_key: str | None = None,
        csrf: bool = True,
    ) -> dict[str, str]:
        headers = {"Origin": self._origin()}
        if csrf and self._csrf_token:
            headers["X-CSRF-Token"] = self._csrf_token
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        idempotency_key: str | None = None,
        csrf: bool = True,
    ) -> tuple[int, Any]:
        resp = await self._client.request(
            method,
            path,
            headers=self._headers(idempotency_key=idempotency_key, csrf=csrf),
            json_body=json_body,
        )
        try:
            payload = resp.json()
        except ValueError:
            payload = {"detail": "non-JSON response"}
        return resp.status_code, payload

    def _require(self, *flags: str) -> None:
        missing = [f for f in flags if not self._state.get(f)]
        if missing:
            raise ProductLegBlocked(f"prerequisite leg(s) not passed: {', '.join(missing)}")

    def _ws(self) -> str:
        return str(self._state.get("workspace_ref") or self._config.workspace_slug)

    # -- run loop ---------------------------------------------------------

    async def run(self) -> ProductReport:
        gate_id = "live_gate" if self._config.mode == "LIVE" else "dress_rehearsal_gate"
        problems = product_gate_problems(
            self._config,
            self._credentials_present,
            doubles_bound=self._doubles_bound,
        )
        legs: list[ProductLegResult] = []
        if problems:
            legs.append(ProductLegResult(gate_id, "FAIL", "; ".join(problems)))
            legs.extend(
                ProductLegResult(leg_id, "NOT_RUN", "gate refused; no leg executed")
                for leg_id in PRODUCT_LEG_IDS
            )
            report = ProductReport(
                self._config.mode,
                self._run_id,
                legs,
                candidate_sha=self._config.candidate_sha,
                gate_blocked=True,
            )
            self.last_report = report
            return report
        legs.append(
            ProductLegResult(
                gate_id,
                "PASS",
                "live gate satisfied: approval + credentials + spend cap present, not in CI"
                if self._config.mode == "LIVE"
                else "dress rehearsal gate satisfied: local doubles bound, no real network",
            )
        )
        for leg_id in PRODUCT_LEG_IDS:
            legs.append(await self._run_leg(leg_id))
        report = ProductReport(
            self._config.mode,
            self._run_id,
            legs,
            candidate_sha=self._config.candidate_sha,
        )
        self.last_report = report
        return report

    async def _run_leg(self, leg_id: str) -> ProductLegResult:
        handler = getattr(self, f"_leg_{leg_id}")
        try:
            result: ProductLegResult = await handler()
            return result
        except ProductLegBlocked as exc:
            return ProductLegResult(leg_id, "NOT_RUN", redact_text(str(exc))[:300])
        except Exception as exc:  # legs report FAIL, the walk continues
            # Exception text is persisted into evidence: redact credential
            # shapes before it lands there (PAND-160 item (d)).
            detail = redact_text(f"{type(exc).__name__}: {exc}")[:300]
            return ProductLegResult(leg_id, "FAIL", detail)

    # -- setup legs ---------------------------------------------------------

    async def _leg_stack_health(self) -> ProductLegResult:
        status, payload = await self._request("GET", "/api/v1/system/health", csrf=False)
        ok = status == 200 and isinstance(payload, Mapping) and payload.get("status") == "ok"
        self._state["stack_ok"] = ok
        return ProductLegResult(
            "stack_health",
            "PASS" if ok else "FAIL",
            "deployed stack health probe (GET /api/v1/system/health == ok) "
            "before any mutating call",
            {"http_status": status},
        )

    async def _leg_owner_session_mfa(self) -> ProductLegResult:
        self._require("stack_ok")
        _s, csrf_payload = await self._request("GET", "/api/v1/auth/csrf", csrf=False)
        if isinstance(csrf_payload, Mapping) and csrf_payload.get("csrf_token"):
            self._csrf_token = str(csrf_payload["csrf_token"])
        email = self._credentials.get("owner_email", "")
        password = self._credentials.get("owner_password", "")
        bootstrap = self._credentials.get("bootstrap_token", "")
        if bootstrap:
            status, payload = await self._request(
                "POST",
                "/api/v1/setup/claim",
                json_body={
                    "bootstrap_token": bootstrap,
                    "display_name": "Product E2E Owner",
                    "email": email or None,
                    "password": password,
                },
            )
            if status != 201:
                return ProductLegResult(
                    "owner_session_mfa",
                    "FAIL",
                    f"setup claim refused (HTTP {status}); fail-closed",
                    {"http_status": status},
                )
        else:
            status, payload = await self._request(
                "POST",
                "/api/v1/auth/login",
                json_body={"identifier": email, "password": password},
            )
            if status != 200 or not (
                isinstance(payload, Mapping) and payload.get("status") == "authenticated"
            ):
                return ProductLegResult(
                    "owner_session_mfa",
                    "FAIL",
                    f"owner login refused (HTTP {status}); fail-closed",
                    {"http_status": status},
                )
        if isinstance(payload, Mapping) and payload.get("csrf_token"):
            self._csrf_token = str(payload["csrf_token"])
        # Enroll + confirm TOTP MFA on this fresh owner session so the
        # later approval step-up uses the deployed flow end to end.
        status, enroll = await self._request("POST", "/api/v1/me/mfa", json_body={})
        if status != 200 or not isinstance(enroll, Mapping):
            return ProductLegResult(
                "owner_session_mfa",
                "FAIL",
                f"MFA enrollment start refused (HTTP {status}); fail-closed",
                {"http_status": status},
            )
        if enroll.get("status") == "active":
            # Already enrolled (returning owner): operator must supply the
            # TOTP secret out-of-band for step-up; refuse to fake it.
            supplied = self._credentials.get("owner_totp_secret_base32", "")
            if not supplied:
                return ProductLegResult(
                    "owner_session_mfa",
                    "BLOCKED",
                    "owner MFA already active but no operator TOTP secret "
                    "supplied for step-up; refusing to fake the second factor",
                    {"mfa_status": "active"},
                )
            self._totp_secret_base32 = supplied
            self._state["session_ok"] = True
            return ProductLegResult(
                "owner_session_mfa",
                "PASS",
                "owner session authenticated; pre-enrolled MFA accepted with "
                "operator-supplied TOTP secret",
                {"mfa_status": "active"},
            )
        challenge_id = str(enroll.get("challenge_id") or "")
        secret_b32 = str(enroll.get("secret_base32") or "")
        if not challenge_id or not secret_b32:
            return ProductLegResult(
                "owner_session_mfa",
                "FAIL",
                "MFA enrollment start returned no challenge/secret; fail-closed",
                {"http_status": status},
            )
        code = _totp_at(secret_b32, datetime.now(tz=UTC))
        status, confirmed = await self._request(
            "POST",
            "/api/v1/me/mfa",
            json_body={"challenge_id": challenge_id, "otp": code},
        )
        ok = (
            status == 200 and isinstance(confirmed, Mapping) and confirmed.get("status") == "active"
        )
        self._totp_secret_base32 = secret_b32 if ok else ""
        self._state["session_ok"] = ok
        return ProductLegResult(
            "owner_session_mfa",
            "PASS" if ok else "FAIL",
            "owner claimed/logged in over the deployed API and TOTP MFA "
            "enrolled+confirmed through POST /api/v1/me/mfa",
            {
                "http_status": status,
                "mfa_status": confirmed.get("status") if isinstance(confirmed, Mapping) else None,
            },
        )

    async def _leg_workspace_bootstrap(self) -> ProductLegResult:
        self._require("session_ok")
        _s, listing = await self._request("GET", "/api/v1/workspaces")
        items = listing.get("items") if isinstance(listing, Mapping) else None
        slug = self._config.workspace_slug
        found: Mapping[str, Any] | None = None
        if isinstance(items, list):
            for item in items:
                if isinstance(item, Mapping) and slug in {
                    str(item.get("slug") or ""),
                    str(item.get("id") or ""),
                }:
                    found = item
                    break
        created = False
        if found is None:
            status, payload = await self._request(
                "POST",
                "/api/v1/workspaces",
                json_body={"name": "Product E2E", "slug": slug},
                idempotency_key=str(uuid.uuid4()),
            )
            if status != 201 or not isinstance(payload, Mapping):
                return ProductLegResult(
                    "workspace_bootstrap",
                    "FAIL",
                    f"workspace create refused (HTTP {status}); fail-closed",
                    {"http_status": status},
                )
            found = cast(Mapping[str, Any], payload)
            created = True
        workspace_id = str(found.get("id") or "")
        workspace_slug = str(found.get("slug") or slug)
        # Deployed routes accept workspace slug or id; prefer the slug the
        # operator configured (stable across the run), fall back to id.
        self._state["workspace_ref"] = workspace_slug or workspace_id
        self._state["workspace_id"] = workspace_id
        self._state["workspace_ok"] = bool(workspace_id)
        return ProductLegResult(
            "workspace_bootstrap",
            "PASS" if workspace_id else "FAIL",
            "workspace resolved/created via GET|POST /api/v1/workspaces",
            {"workspace_id": workspace_id, "slug": workspace_slug, "created": created},
        )

    async def _leg_provider_connection(self) -> ProductLegResult:
        self._require("workspace_ok")
        ws = self._ws()
        _s, listing = await self._request("GET", f"/api/v1/workspaces/{_segment(ws)}/integrations")
        items = listing.get("items") if isinstance(listing, Mapping) else None
        existing_id = ""
        if isinstance(items, list):
            for item in items:
                if isinstance(item, Mapping) and item.get("provider") == "github":
                    existing_id = str(item.get("id") or "")
                    break
        if not existing_id:
            status, payload = await self._request(
                "POST",
                f"/api/v1/workspaces/{_segment(ws)}/integrations",
                json_body={
                    "provider": "github",
                    "base_url": "https://api.github.com",
                    "auth_mode": "github_app",
                    "display_name": "Product E2E disposable repo",
                    "app_id": self._credentials.get("github_app_id") or None,
                    "private_key_pem": self._credentials.get("github_app_pem") or None,
                    "webhook_secret": self._credentials.get("webhook_secret") or None,
                },
                idempotency_key=str(uuid.uuid4()),
            )
            if status != 201 or not isinstance(payload, Mapping):
                return ProductLegResult(
                    "provider_connection",
                    "FAIL",
                    f"GitHub App connection create refused (HTTP {status}); fail-closed",
                    {"http_status": status},
                )
            existing_id = str(payload.get("id") or "")
        if not existing_id:
            return ProductLegResult(
                "provider_connection", "FAIL", "no connection id resolved; fail-closed", {}
            )
        self._state["connection_id"] = existing_id
        status, _probe = await self._request(
            "POST",
            f"/api/v1/workspaces/{_segment(ws)}/integrations/{_segment(existing_id)}/probes",
            json_body={},
            idempotency_key=str(uuid.uuid4()),
        )
        ok = status == 200
        self._state["connected"] = ok
        return ProductLegResult(
            "provider_connection",
            "PASS" if ok else "FAIL",
            "GitHub App connection created/reused and probed via the deployed "
            "integrations API (permissions verified by the stack)",
            {"connection_id": existing_id, "probe_http_status": status},
        )

    async def _leg_catalog_sync_repo(self) -> ProductLegResult:
        self._require("connected")
        ws = self._ws()
        conn = str(self._state["connection_id"])
        status, _sync = await self._request(
            "POST",
            f"/api/v1/workspaces/{_segment(ws)}/integrations/{_segment(conn)}/sync",
            json_body={},
            idempotency_key=str(uuid.uuid4()),
        )
        if status != 200:
            return ProductLegResult(
                "catalog_sync_repo",
                "FAIL",
                f"repository catalog sync refused (HTTP {status}); fail-closed",
                {"http_status": status},
            )
        _s, listing = await self._request(
            "GET", f"/api/v1/workspaces/{_segment(ws)}/repositories?limit=100"
        )
        items = listing.get("items") if isinstance(listing, Mapping) else None
        repo_id = ""
        if isinstance(items, list):
            for item in items:
                if (
                    isinstance(item, Mapping)
                    and str(item.get("name") or "") == self._config.repo_full_name
                ):
                    repo_id = str(item.get("id") or "")
                    break
        ok = bool(repo_id)
        self._state["repository_id"] = repo_id
        self._state["catalog_ok"] = ok
        return ProductLegResult(
            "catalog_sync_repo",
            "PASS" if ok else "BLOCKED",
            "catalog synced via POST .../integrations/{id}/sync and the "
            "disposable repository resolved in GET .../repositories"
            if ok
            else "disposable repository absent from the synced catalog; "
            "fail-closed BLOCKED (App must be installed on that repo only)",
            {"repository_id": repo_id or None},
        )

    async def _leg_model_config_consent_budget(self) -> ProductLegResult:
        self._require("workspace_ok")
        ws = self._ws()
        cap = self._config.spend_cap_usd or Decimal("0")
        _s, models = await self._request("GET", f"/api/v1/workspaces/{_segment(ws)}/models")
        version_raw = models.get("version") if isinstance(models, Mapping) else None
        version = int(version_raw) if version_raw is not None else None
        status, consent = await self._request(
            "POST",
            f"/api/v1/workspaces/{_segment(ws)}/models/consents",
            json_body={"data_classes": ["workspace_internal"], "policy_version": 1},
            idempotency_key=str(uuid.uuid4()),
        )
        if status != 201 or not isinstance(consent, Mapping) or not consent.get("id"):
            return ProductLegResult(
                "model_config_consent_budget",
                "FAIL",
                f"inference consent grant refused (HTTP {status}); fail-closed",
                {"http_status": status},
            )
        consent_id = str(consent["id"])
        self._state["consent_id"] = consent_id
        daily = daily_cap_for(cap, self._config.daily_workspace_cap_usd)
        status, _cfg = await self._request(
            "PATCH",
            f"/api/v1/workspaces/{_segment(ws)}/models/config",
            json_body={
                "expected_version": version,
                "api_key": self._credentials.get("meta_api_key") or None,
                "active_inference_consent_id": consent_id,
                "budget_policy": {
                    "max_calls_per_session": 30,
                    "max_tokens_per_session": 800000,
                    "max_patch_attempts": 2,
                    "max_wall_seconds": 1800,
                    "max_cost_per_session": _money(cap),
                    "daily_workspace_cap": _money(daily),
                    "alert_threshold_percent": 80,
                },
            },
            idempotency_key=str(uuid.uuid4()),
        )
        ok = status == 200
        self._state["model_ok"] = ok
        return ProductLegResult(
            "model_config_consent_budget",
            "PASS" if ok else "FAIL",
            "workspace inference consent granted and Meta key + NFR-06 budget "
            "policy configured via POST .../models/consents + "
            "PATCH .../models/config (value sealed in vault, never evidence)",
            {
                "consent_id": consent_id,
                "spend_cap_usd": str(cap),
                "daily_workspace_cap_usd": str(daily),
                "daily_cap_opt_in": self._config.daily_workspace_cap_usd is not None,
                "http_status": status,
            },
        )

    async def _leg_repo_policy(self) -> ProductLegResult:
        self._require("catalog_ok", "model_ok")
        ws = self._ws()
        repo_id = str(self._state["repository_id"])
        _s, state = await self._request(
            "GET", f"/api/v1/workspaces/{_segment(ws)}/repositories/{_segment(repo_id)}/policy"
        )
        if not isinstance(state, Mapping) or not isinstance(state.get("policy"), Mapping):
            return ProductLegResult(
                "repo_policy",
                "FAIL",
                "repository policy state unreadable; fail-closed",
                {},
            )
        policy = dict(cast(Mapping[str, Any], state["policy"]))
        policy["required_check_names"] = list(self._config.required_checks)
        policy["inference_consent_id"] = self._state.get("consent_id")
        policy["runtime_profile_id"] = WORKER_PROFILE_ID
        status, updated = await self._request(
            "PATCH",
            f"/api/v1/workspaces/{_segment(ws)}/repositories/{_segment(repo_id)}/policy",
            json_body={
                "expected_revision": state.get("current_revision"),
                "mode": "approval",
                "policy": policy,
                "reason": "product-e2e certification policy (PAND-157)",
            },
        )
        ok = status == 200
        self._state["policy_ok"] = ok
        # Revision is read back from the PATCH response (never assumed);
        # the authoritative value is overwritten from the approval DTO.
        if ok and isinstance(updated, Mapping) and updated.get("current_revision"):
            self._state["policy_revision"] = updated["current_revision"]
        return ProductLegResult(
            "repo_policy",
            "PASS" if ok else "FAIL",
            "repository mode=approval with required checks "
            f"{','.join(self._config.required_checks)} via PATCH .../policy "
            "(baseline requirement preserved from the deployed snapshot)",
            {"repository_id": repo_id, "http_status": status},
        )

    async def _leg_worker_enrollment(self) -> ProductLegResult:
        self._require("workspace_ok")
        status, payload = await self._request(
            "POST",
            "/api/v1/system/workers/enrollments",
            json_body={
                "trust_domain": WORKER_TRUST_DOMAIN,
                "profile_ids": [WORKER_PROFILE_ID],
                "isolation_mode": "oci_rootless",
                "ttl_minutes": 60,
            },
            idempotency_key=str(uuid.uuid4()),
        )
        ok = status == 201 and isinstance(payload, Mapping) and bool(payload.get("enrollment_id"))
        self._state["worker_enrollment_ok"] = ok
        return ProductLegResult(
            "worker_enrollment",
            "PASS" if ok else "FAIL",
            "one-use worker enrollment minted via POST /api/v1/system/workers/enrollments "
            "(token shown once, never evidence). The supervisor presents it over "
            "mTLS itself (operator/I3 step); Sandbox A/B progression below is the "
            "execution proof — a minted token alone proves nothing.",
            {
                "enrollment_id": str(payload.get("enrollment_id"))
                if isinstance(payload, Mapping)
                else None,
                "profile_ids": [WORKER_PROFILE_ID],
                "http_status": status,
            },
        )

    async def _leg_seed_disposable_repo(self) -> ProductLegResult:
        self._require("catalog_ok")
        files = load_scenario_files()
        seed_sha = await self._seeder.seed_broken_main(
            repo_full_name=self._config.repo_full_name, files=files
        )
        seeded = await self._seeder.fetch_file(
            repo_full_name=self._config.repo_full_name,
            path="src/calc.py",
            ref=seed_sha,
        )
        ok = bool(seed_sha) and seeded == files["src/calc.py"]
        self._state["seed_sha"] = seed_sha
        self._state["seed_ok"] = ok
        self._state["base_calc"] = seeded
        return ProductLegResult(
            "seed_disposable_repo",
            "PASS" if ok else "FAIL",
            "disposable repo main seeded RED (broken src/calc.py + failing "
            "test + cert-ci/cert-unit workflow) through the production "
            "GitHub adapter; main itself is the failing target, so any "
            "correct fix necessarily differs from target content",
            {"seed_sha": seed_sha or None},
        )

    # -- progression legs (bounded waits on persisted product state) -------

    async def _leg_webhook_repair_persisted(self) -> ProductLegResult:
        self._require("seed_ok")
        ws = self._ws()
        seed_sha = str(self._state["seed_sha"])

        async def _poll() -> Any:
            _s, payload = await self._request(
                "GET", f"/api/v1/workspaces/{_segment(ws)}/repairs?limit=100"
            )
            items = payload.get("items") if isinstance(payload, Mapping) else None
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, Mapping) and str(item.get("base_sha") or "") == seed_sha:
                        return item
            return None

        waited = await wait_bounded(
            config=self._wait_config(),
            poll=_poll,
            classify=lambda item: "pass" if item is not None else None,
            sleep=self._sleep,
            monotonic=self._monotonic,
        )
        if waited.status == "BLOCKED":
            return ProductLegResult(
                "webhook_repair_persisted",
                "BLOCKED",
                "no persisted repair with base_sha == seeded main SHA within "
                "the bounded deadline: timing BLOCKED, not a product FAIL. "
                "GitHub must deliver the workflow_run webhook to the stack's "
                "public ingress (POST /api/v1/hooks/github/{connection}); "
                "the poller is never substituted for webhook ingest.",
                {"seed_sha": seed_sha, "attempts": waited.attempts},
            )
        repair = cast(Mapping[str, Any], waited.value)
        self._state["repair_id"] = str(repair.get("id") or "")
        self._state["repair_ok"] = bool(self._state["repair_id"])
        return ProductLegResult(
            "webhook_repair_persisted",
            "PASS" if self._state["repair_ok"] else "FAIL",
            "real webhook ingest persisted a repair session bound to the "
            "seeded failing SHA (202 receipt path in the deployed stack)",
            {
                "repair_id": self._state["repair_id"] or None,
                "seed_sha": seed_sha,
                "attempts": waited.attempts,
            },
        )

    async def _leg_sandbox_patch_awaiting_approval(self) -> ProductLegResult:
        self._require("repair_ok")
        ws = self._ws()
        repair_id = str(self._state["repair_id"])

        async def _poll() -> Any:
            _s, payload = await self._request(
                "GET", f"/api/v1/workspaces/{_segment(ws)}/repairs/{_segment(repair_id)}"
            )
            return payload if isinstance(payload, Mapping) else {}

        def _classify(repair: Any) -> WaitVerdict | None:
            state = str(repair.get("state") or "") if isinstance(repair, Mapping) else ""
            if state == "awaiting_approval":
                return "pass"
            if state in _REPAIR_FAIL_STATES:
                return "fail"
            return None

        waited = await wait_bounded(
            config=self._wait_config(),
            poll=_poll,
            classify=_classify,
            sleep=self._sleep,
            monotonic=self._monotonic,
        )
        repair = cast(Mapping[str, Any], waited.value or {})
        state = str(repair.get("state") or "")
        proof = str(repair.get("proof_grade") or "")
        if waited.status == "BLOCKED":
            return ProductLegResult(
                "sandbox_patch_awaiting_approval",
                "BLOCKED",
                "repair did not reach awaiting_approval within the bounded "
                "deadline: timing BLOCKED, not a product FAIL (worker/Meta "
                "progression is still in flight or stalled; poller reads only)",
                {"repair_id": repair_id, "state": state, "attempts": waited.attempts},
            )
        ok = waited.status == "PASS" and proof == "locally_verified"
        self._state["sandbox_ok"] = ok
        self._state["repair_state"] = state
        self._state["proof_grade"] = proof
        return ProductLegResult(
            "sandbox_patch_awaiting_approval",
            "PASS" if ok else "FAIL",
            "deployed pipeline drove diagnosis -> AI patch -> worker "
            "Sandbox A (baseline red) -> Sandbox B (patched green, signed "
            "evidence) -> policy gate; repair persisted at "
            "awaiting_approval/locally_verified",
            {
                "repair_id": repair_id,
                "state": state,
                "proof_grade": proof,
                "attempts": waited.attempts,
            },
        )

    async def _leg_persisted_approval(self) -> ProductLegResult:
        self._require("sandbox_ok")
        ws = self._ws()
        repair_id = str(self._state["repair_id"])

        async def _poll() -> Any:
            _s, payload = await self._request(
                "GET", f"/api/v1/workspaces/{_segment(ws)}/approvals?status=pending&limit=100"
            )
            items = payload.get("items") if isinstance(payload, Mapping) else None
            if isinstance(items, list):
                for entry in items:
                    if not isinstance(entry, Mapping):
                        continue
                    approval = entry.get("approval")
                    if (
                        isinstance(approval, Mapping)
                        and str(approval.get("repair_id") or "") == repair_id
                    ):
                        return approval
            return None

        waited = await wait_bounded(
            config=self._wait_config(),
            poll=_poll,
            classify=lambda approval: "pass" if approval is not None else None,
            sleep=self._sleep,
            monotonic=self._monotonic,
        )
        if waited.status == "BLOCKED":
            return ProductLegResult(
                "persisted_approval",
                "BLOCKED",
                "no pending persisted approval for this repair within the "
                "bounded deadline: timing BLOCKED, not a product FAIL",
                {"repair_id": repair_id, "attempts": waited.attempts},
            )
        approval = cast(Mapping[str, Any], waited.value)
        self._state["approval_id"] = str(approval.get("id") or "")
        self._state["patch_digest"] = str(approval.get("patch_digest") or "")
        self._state["policy_revision"] = approval.get("policy_revision")
        ok = bool(self._state["approval_id"]) and bool(self._state["patch_digest"])
        self._state["approval_ok"] = ok
        return ProductLegResult(
            "persisted_approval",
            "PASS" if ok else "FAIL",
            "persisted ApprovalRequest found via GET .../approvals "
            "(pending, bound to repair + exact patch digest)",
            {
                "approval_id": self._state["approval_id"] or None,
                "patch_digest": self._state["patch_digest"] or None,
                "policy_revision": self._state["policy_revision"],
                "attempts": waited.attempts,
            },
        )

    async def _leg_approval_decision(self) -> ProductLegResult:
        self._require("approval_ok")
        if not self._totp_secret_base32:
            return ProductLegResult(
                "approval_decision",
                "BLOCKED",
                "no enrolled TOTP secret in harness memory for the fresh "
                "step-up; refusing to decide without MFA step-up",
                {},
            )
        ws = self._ws()
        approval_id = str(self._state["approval_id"])
        # Fresh MFA step-up immediately before deciding (5-minute window
        # enforced by the deployed approvals router).
        otp = _totp_at(self._totp_secret_base32, datetime.now(tz=UTC))
        status, step_up = await self._request(
            "POST",
            "/api/v1/auth/step-up",
            json_body={"password": self._credentials.get("owner_password", ""), "otp": otp},
        )
        if status != 200:
            return ProductLegResult(
                "approval_decision",
                "FAIL",
                f"fresh MFA step-up refused (HTTP {status}); fail-closed",
                {"http_status": status},
            )
        if isinstance(step_up, Mapping) and step_up.get("csrf_token"):
            self._csrf_token = str(step_up["csrf_token"])
        status, payload = await self._request(
            "POST",
            f"/api/v1/workspaces/{_segment(ws)}/approvals/{_segment(approval_id)}/decisions",
            json_body={
                "decision": "approve",
                "reason": "product-E2E certification approval (PAND-157)",
                "expected_patch_digest": self._state["patch_digest"],
                "expected_policy_revision": self._state["policy_revision"],
            },
            idempotency_key=str(uuid.uuid4()),
        )
        ok = status == 200 and isinstance(payload, Mapping) and payload.get("status") == "approved"
        self._state["decision_ok"] = ok
        # Digest actually sent as expected_patch_digest. The crosscheck
        # compares it digest-to-digest against the persisted approval
        # re-read (PAND-160), so this copy is one side of an independent
        # comparison now, not a self-compare.
        self._state["decision_patch_digest"] = str(self._state.get("patch_digest") or "")
        return ProductLegResult(
            "approval_decision",
            "PASS" if ok else "FAIL",
            "fresh MFA step-up (POST /api/v1/auth/step-up) immediately before "
            "POST .../approvals/{id}/decisions approve with exact patch "
            "digest + policy revision; decision committed first, then the "
            "deployed publisher saga runs (no auto-merge)",
            {
                "approval_id": approval_id,
                "decision_status": str(payload.get("status"))
                if isinstance(payload, Mapping)
                else None,
                "http_status": status,
            },
        )

    async def _leg_draft_pr_nonempty_diff(self) -> ProductLegResult:
        self._require("decision_ok")
        ws = self._ws()
        repair_id = str(self._state["repair_id"])

        async def _poll() -> Any:
            _s, payload = await self._request(
                "GET", f"/api/v1/workspaces/{_segment(ws)}/publications"
            )
            items = payload.get("items") if isinstance(payload, Mapping) else None
            if isinstance(items, list):
                for item in items:
                    if (
                        isinstance(item, Mapping)
                        and str(item.get("repair_id") or "") == repair_id
                        and item.get("status") == "published"
                    ):
                        return item
            return None

        waited = await wait_bounded(
            config=self._wait_config(),
            poll=_poll,
            classify=lambda pub: "pass" if pub is not None else None,
            sleep=self._sleep,
            monotonic=self._monotonic,
        )
        if waited.status == "BLOCKED":
            return ProductLegResult(
                "draft_pr_nonempty_diff",
                "BLOCKED",
                "no published draft publication for this repair within the "
                "bounded deadline: timing BLOCKED, not a product FAIL",
                {"repair_id": repair_id, "attempts": waited.attempts},
            )
        publication = cast(Mapping[str, Any], waited.value)
        self._state["publication_id"] = str(publication.get("id") or "")
        self._state["publication"] = dict(publication)
        head_sha = str(publication.get("expected_commit_sha") or "")
        self._state["fix_sha"] = head_sha
        fix_content = await self._seeder.fetch_file(
            repo_full_name=self._config.repo_full_name,
            path="src/calc.py",
            ref=head_sha,
        )
        base_content = self._state.get("base_calc")
        nonempty = (
            fix_content is not None and base_content is not None and fix_content != base_content
        )
        self._state["fix_calc"] = fix_content
        ok = bool(head_sha) and nonempty
        self._state["draft_ok"] = ok
        return ProductLegResult(
            "draft_pr_nonempty_diff",
            "PASS" if ok else "FAIL",
            "deployed PublisherSaga created the Draft PR; fix-branch "
            "src/calc.py differs from the broken target content, so the "
            "diff vs main is non-empty by scenario construction",
            {
                "publication_id": self._state["publication_id"] or None,
                "branch": str(publication.get("branch") or "") or None,
                "head_sha": head_sha or None,
                "url": str(publication.get("url") or "") or None,
                "base_sha256": _sha256_text(str(base_content))
                if base_content is not None
                else None,
                "fix_sha256": _sha256_text(fix_content) if fix_content is not None else None,
                "attempts": waited.attempts,
            },
        )

    async def _leg_remote_ci_bounded_wait(self) -> ProductLegResult:
        self._require("draft_ok")
        ws = self._ws()
        publication_id = str(self._state["publication_id"])

        last_http_status: dict[str, int] = {"status": 0}

        async def _poll() -> Any:
            http_status, payload = await self._request(
                "GET", f"/api/v1/workspaces/{_segment(ws)}/publications/{_segment(publication_id)}"
            )
            last_http_status["status"] = http_status
            if isinstance(payload, Mapping):
                remote = payload.get("remote_check")
                if isinstance(remote, Mapping):
                    return str(remote.get("outcome") or "pending")
            return "pending"

        waited = await wait_bounded(
            config=self._wait_config(),
            poll=_poll,
            classify=classify_remote_outcome,
            sleep=self._sleep,
            monotonic=self._monotonic,
        )
        self._state["remote_outcome"] = waited.value
        if waited.status == "BLOCKED":
            return ProductLegResult(
                "remote_ci_bounded_wait",
                "BLOCKED",
                "remote CI still pending at the bounded deadline: timing "
                "BLOCKED != product FAIL (pending is not failed). Polling "
                "is read-only and never re-spends Meta inference.",
                {
                    "publication_id": publication_id,
                    "outcome": waited.value,
                    "attempts": waited.attempts,
                    "deadline_seconds": self._config.deadline_seconds,
                    "last_http_status": last_http_status["status"] or None,
                },
            )
        ok = waited.status == "PASS"
        self._state["remote_ok"] = ok
        return ProductLegResult(
            "remote_ci_bounded_wait",
            "PASS" if ok else "FAIL",
            "exact-SHA remote CI reached a terminal verdict via bounded "
            "polling of the persisted publication/remote-check state "
            "(deployed RemoteCiObserver + 30s sweep do the reconciliation)",
            {
                "publication_id": publication_id,
                "outcome": waited.value,
                "attempts": waited.attempts,
                "last_http_status": last_http_status["status"] or None,
            },
        )

    async def _leg_evidence_crosscheck(self) -> ProductLegResult:
        self._require("decision_ok", "draft_ok", "remote_ok")
        # PAND-160 item (b): digest-to-digest against a genuine re-read.
        # The deployed router exposes GET .../approvals/{id} returning the
        # persisted Approval (patch_digest included), so the crosscheck
        # re-GETs that record at crosscheck time and compares its digest
        # against both the digest recorded pre-decision and the digest
        # sent as expected_patch_digest. A mismatched persisted digest is
        # a terminal FAIL; absence at the deadline is timing BLOCKED.
        recorded_digest = str(self._state.get("patch_digest") or "")
        decision_digest = str(self._state.get("decision_patch_digest") or "")
        ws = self._ws()
        repair_id = str(self._state["repair_id"])
        approval_id = str(self._state.get("approval_id") or "")

        async def _poll_crosscheck() -> Any:
            _s, repair_payload = await self._request(
                "GET", f"/api/v1/workspaces/{_segment(ws)}/repairs/{_segment(repair_id)}"
            )
            _s, approval_payload = await self._request(
                "GET", f"/api/v1/workspaces/{_segment(ws)}/approvals/{_segment(approval_id)}"
            )
            return {
                "repair": repair_payload if isinstance(repair_payload, Mapping) else {},
                "approval": approval_payload if isinstance(approval_payload, Mapping) else {},
            }

        def _classify_crosscheck(combined: Any) -> WaitVerdict | None:
            repair = combined.get("repair") if isinstance(combined, Mapping) else None
            approval = combined.get("approval") if isinstance(combined, Mapping) else None
            state = str(repair.get("state") or "") if isinstance(repair, Mapping) else ""
            persisted_digest = (
                str(approval.get("patch_digest") or "") if isinstance(approval, Mapping) else ""
            )
            if recorded_digest and persisted_digest and persisted_digest != recorded_digest:
                return "fail"
            if state in _REPAIR_FAIL_STATES:
                return "fail"
            # PASS needs the approval re-read to report approved and the
            # repair to report remotely_verified proof too (CR optional):
            # a lagging read keeps polling instead of FAILing on checks.
            approval_status = (
                str(approval.get("status") or "") if isinstance(approval, Mapping) else ""
            )
            proof_grade = (
                str(repair.get("proof_grade") or "") if isinstance(repair, Mapping) else ""
            )
            if (
                state == "remote_verified"
                and persisted_digest
                and approval_status == "approved"
                and proof_grade == "remotely_verified"
            ):
                return "pass"
            return None

        waited = await wait_bounded(
            config=self._wait_config(),
            poll=_poll_crosscheck,
            classify=_classify_crosscheck,
            sleep=self._sleep,
            monotonic=self._monotonic,
        )
        combined = waited.value if isinstance(waited.value, Mapping) else {}
        repair = cast(Mapping[str, Any], combined.get("repair") or {})
        approval = cast(Mapping[str, Any], combined.get("approval") or {})
        terminal_proof = str(repair.get("proof_grade") or "")
        terminal_state = str(repair.get("state") or "")
        persisted_digest = str(approval.get("patch_digest") or "")
        approval_status = str(approval.get("status") or "")
        checks = {
            "patch_digest_bound": bool(persisted_digest),
            "patch_digest_matches_recorded": bool(recorded_digest)
            and persisted_digest == recorded_digest,
            "patch_digest_matches_decision": bool(decision_digest)
            and persisted_digest == decision_digest,
            "approval_status_approved": approval_status == "approved",
            "proof_remotely_verified": terminal_proof == "remotely_verified",
            "repair_remote_verified": terminal_state == "remote_verified",
            "fix_differs_from_base": self._state.get("fix_calc") != self._state.get("base_calc")
            and self._state.get("fix_calc") is not None,
            "remote_outcome_passed": self._state.get("remote_outcome") == "passed",
            "head_sha_present": bool(self._state.get("fix_sha")),
        }
        evidence = {
            "repair_id": repair_id,
            "checks": checks,
            "terminal_state": terminal_state or None,
            "terminal_proof_grade": terminal_proof or None,
            "persisted_patch_digest": persisted_digest or None,
            "recorded_patch_digest": recorded_digest or None,
            "decision_patch_digest": decision_digest or None,
            "approval_reread_status": approval_status or None,
            "attempts": waited.attempts,
        }
        if waited.status == "BLOCKED":
            return ProductLegResult(
                "evidence_crosscheck",
                "BLOCKED",
                "persisted repair/approval did not report remote_verified "
                "with a bound patch digest within the bounded deadline: "
                "timing BLOCKED, not a product FAIL",
                evidence,
            )
        ok = waited.status == "PASS" and all(checks.values())
        self._state["crosscheck_ok"] = ok
        return ProductLegResult(
            "evidence_crosscheck",
            "PASS" if ok else "FAIL",
            "cross-leg digest-to-digest consistency: the persisted "
            "approval re-read via GET .../approvals/{id} reports the same "
            "patch digest as both the pre-decision recorded digest and "
            "the digest sent as expected_patch_digest (accepted "
            "server-side via decision_ok), non-empty fix diff, exact-SHA "
            "remote pass, and terminal remotely_verified proof on the "
            "persisted repair",
            evidence,
        )


CREDENTIAL_KEYS: tuple[str, ...] = (
    "bootstrap_token",
    "owner_email",
    "owner_password",
    "owner_totp_secret_base32",
    "github_app_pem",
    "github_app_id",
    "github_installation_id",
    "webhook_secret",
    "meta_api_key",
)


def credentials_present_from(
    credentials: Mapping[str, str],
) -> dict[str, bool]:
    """Presence flags for the gate (values themselves never enter evidence)."""
    return {
        "has_bootstrap_token": bool(credentials.get("bootstrap_token", "").strip()),
        "has_owner_login": bool(
            credentials.get("owner_email", "").strip()
            and credentials.get("owner_password", "").strip()
        ),
        "has_github_app_credentials": bool(
            credentials.get("github_app_pem", "").strip()
            and credentials.get("github_app_id", "").strip()
            and credentials.get("github_installation_id", "").strip()
        ),
        "has_webhook_secret": bool(credentials.get("webhook_secret", "").strip()),
        "has_meta_api_key": bool(credentials.get("meta_api_key", "").strip()),
    }


def build_dress_product_orchestrator(
    config: ProductE2EConfig,
    *,
    client: StackClient,
    seeder: DisposableRepoSeeder,
    credentials: Mapping[str, str],
    sleep: Callable[[float], Awaitable[None]] | None = None,
    monotonic: Callable[[], float] | None = None,
) -> ProductE2EOrchestrator:
    if config.mode != "DRESS_REHEARSAL":
        raise ValueError("build_dress_product_orchestrator requires mode == DRESS_REHEARSAL")
    if client is None or seeder is None:
        raise ValueError("dress rehearsal requires bound stack-client and seeder doubles; refusing")
    creds = {k: credentials.get(k, "") for k in CREDENTIAL_KEYS}
    return ProductE2EOrchestrator(
        config,
        client=client,
        seeder=seeder,
        credentials=creds,
        credentials_present=credentials_present_from(creds),
        doubles_bound=True,
        sleep=sleep,
        monotonic=monotonic,
    )


class GitHubDisposableSeeder:
    """Seed/verify the disposable repo through the production GitHub adapter."""

    def __init__(self, adapter: Any, ctx: Any) -> None:
        self._adapter = adapter
        self._ctx = ctx

    async def seed_broken_main(self, *, repo_full_name: str, files: Mapping[str, str]) -> str:
        now = datetime.now(tz=UTC)
        head = await self._adapter.get_branch_head(
            None, self._ctx, repo_full_name=repo_full_name, branch_name="main", now=now
        )
        seeded_sha = await self._adapter.push_commit(
            None,
            self._ctx,
            repo_full_name=repo_full_name,
            branch_name="main",
            expected_parent_sha=head,
            commit_message="cert-e2e: seed broken main for product E2E (PAND-157)",
            file_changes=dict(files),
            now=now,
        )
        return str(seeded_sha)

    async def fetch_file(self, *, repo_full_name: str, path: str, ref: str) -> str | None:
        content = await self._adapter.get_file_contents_at_ref(
            None,
            self._ctx,
            repo_full_name=repo_full_name,
            path=path,
            ref=ref,
            now=datetime.now(tz=UTC),
        )
        return cast("str | None", content)


def build_live_product_orchestrator(
    config: ProductE2EConfig,
    *,
    credentials: Mapping[str, str],
) -> ProductE2EOrchestrator:
    """Bind the LIVE orchestrator to the deployed stack + GitHub adapter.

    Construction performs no network I/O: the gate inside ``run()``
    refuses before the first request when approval/credentials/cap are
    missing (mirrors the adapter harness contract).
    """
    if config.mode != "LIVE":
        raise ValueError("build_live_product_orchestrator requires mode == LIVE")
    creds = {k: credentials.get(k, "") for k in CREDENTIAL_KEYS}
    pem_raw = creds["github_app_pem"]
    pem = pem_raw if "\n" in pem_raw else pem_raw.replace("\\n", "\n")
    seeder: DisposableRepoSeeder
    if pem.strip() and creds["github_app_id"].strip():
        from cert_doubles import InMemoryCertVault

        from red2pr_control.core.egress import EgressPolicyEngine
        from red2pr_control.integrations.base import ProviderConnectionContext
        from red2pr_control.integrations.github_app import GitHubAppAdapter

        vault = InMemoryCertVault()
        cred_ref = vault.seed(pem.encode(), purpose="provider_read")
        hook_ref = (
            vault.seed(creds["webhook_secret"].encode(), purpose="webhook_auth")
            if creds["webhook_secret"].strip()
            else None
        )
        adapter = GitHubAppAdapter(vault=vault, egress_policy=EgressPolicyEngine())
        ctx = ProviderConnectionContext(
            workspace_id="ws-product-e2e-live",
            connection_id="conn-product-e2e-live",
            provider="github",
            base_url="https://api.github.com",
            app_id=creds["github_app_id"].strip() or None,
            client_id=None,
            installation_id=creds["github_installation_id"].strip() or None,
            credential_secret_ref=cred_ref or None,
            webhook_secret_ref=hook_ref,
            auth_mode="github_app",
        )
        seeder = GitHubDisposableSeeder(adapter, ctx)
    else:
        # No adapter can be bound; the gate will refuse before any leg,
        # and the seeder is never reached. Fail closed, never fake.
        seeder = _UnboundSeeder()
    client = HttpxStackClient(config.stack_url or "https://stack.invalid")
    return ProductE2EOrchestrator(
        config,
        client=client,
        seeder=seeder,
        credentials=creds,
        credentials_present=credentials_present_from(creds),
        doubles_bound=False,
    )


class _UnboundSeeder:
    async def seed_broken_main(self, *, repo_full_name: str, files: Mapping[str, str]) -> str:
        raise ProductLegBlocked("no GitHub adapter bound (missing App credentials)")

    async def fetch_file(self, *, repo_full_name: str, path: str, ref: str) -> str | None:
        raise ProductLegBlocked("no GitHub adapter bound (missing App credentials)")


def live_config_from_env() -> tuple[ProductE2EConfig, dict[str, str]]:
    """Build (config, credentials) from ``RED2PR_PRODUCT_E2E_*`` env vars. Pure."""

    def _get(name: str) -> str:
        return os.environ.get(name, "").strip()

    cap_raw = _get("RED2PR_PRODUCT_E2E_META_SPEND_CAP_USD")
    try:
        cap = Decimal(cap_raw) if cap_raw else None
    except Exception:
        cap = None
    # PAND-160 (c): explicit daily-cap opt-in. Malformed input becomes a
    # nonpositive sentinel the gate refuses (never a silent default).
    daily_raw = _get("RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD")
    if not daily_raw:
        daily_cap: Decimal | None = None
    else:
        try:
            daily_cap = Decimal(daily_raw)
        except Exception:
            daily_cap = Decimal("0")
    checks_raw = _get("RED2PR_PRODUCT_E2E_REQUIRED_CHECKS")
    required = (
        tuple(c.strip() for c in checks_raw.split(",") if c.strip())
        if checks_raw
        else ("cert-ci", "cert-unit")
    )
    try:
        deadline = float(_get("RED2PR_PRODUCT_E2E_DEADLINE_SECONDS") or "1800")
    except ValueError:
        deadline = 0.0
    try:
        interval = float(_get("RED2PR_PRODUCT_E2E_POLL_INTERVAL_SECONDS") or "30")
    except ValueError:
        interval = 0.0
    credentials: dict[str, str] = {
        "bootstrap_token": _get("RED2PR_PRODUCT_E2E_BOOTSTRAP_TOKEN"),
        "owner_email": _get("RED2PR_PRODUCT_E2E_OWNER_EMAIL"),
        "owner_password": os.environ.get("RED2PR_PRODUCT_E2E_OWNER_PASSWORD", ""),
        "owner_totp_secret_base32": _get("RED2PR_PRODUCT_E2E_OWNER_TOTP_SECRET"),
        "github_app_pem": os.environ.get("RED2PR_PRODUCT_E2E_GITHUB_APP_PEM", ""),
        "github_app_id": _get("RED2PR_PRODUCT_E2E_GITHUB_APP_ID"),
        "github_installation_id": _get("RED2PR_PRODUCT_E2E_GITHUB_INSTALLATION_ID"),
        "webhook_secret": _get("RED2PR_PRODUCT_E2E_GITHUB_WEBHOOK_SECRET"),
        "meta_api_key": _get("RED2PR_PRODUCT_E2E_META_API_KEY"),
    }
    config = ProductE2EConfig(
        mode="LIVE",
        approval_id=_get(APPROVAL_ENV),
        stack_url=_get("RED2PR_PRODUCT_E2E_STACK_URL"),
        workspace_slug=_get("RED2PR_PRODUCT_E2E_WORKSPACE"),
        candidate_sha=_get("RED2PR_PRODUCT_E2E_CANDIDATE_SHA"),
        repo_full_name=_get("RED2PR_PRODUCT_E2E_GITHUB_REPO"),
        required_checks=required,
        spend_cap_usd=cap,
        daily_workspace_cap_usd=daily_cap,
        deadline_seconds=deadline,
        poll_interval_seconds=interval,
        has_bootstrap_token=bool(credentials["bootstrap_token"]),
        has_owner_login=bool(credentials["owner_email"] and credentials["owner_password"]),
        has_github_app_credentials=bool(
            credentials["github_app_pem"].strip()
            and credentials["github_app_id"]
            and credentials["github_installation_id"]
        ),
        has_webhook_secret=bool(credentials["webhook_secret"]),
        has_meta_api_key=bool(credentials["meta_api_key"]),
    )
    return config, credentials
