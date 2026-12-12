"""Pipeline-wired R-12 benchmark orchestrator (PAND-55, C3).

Drives every corpus case through the real composition on PostgreSQL 16:
deterministic triage/abstention, ``RuntimePipelineCoordinator``,
diagnosis/patch agents mediated by the S-20 tool broker,
``ReproductionOrchestrator`` Sandbox A/B, ``DeterministicVerifier``
(V-01..V-07), and the signed ``EvidenceManifestV1``, stopping at
``policy_gate``/``awaiting_approval`` before any publication (no
publisher saga is wired and ``published`` is asserted false).

Hermetic mode (``live=False``, flagged ``PIPELINE_HERMETIC`` in every
outcome note) layers two documented test doubles over the real
composition:

- Meta is a deterministic loopback TLS double (real TLS 1.2+ server,
  scripted structured responses per case). It proves wiring -- triage,
  tool mediation, budget reservation/settlement through
  ``AtomicBudgetLedger``, sandbox dispatch, verification, signing --
  not model quality, and spends $0 real USD.
- Sandbox jobs dispatched by the reproducer are completed by real
  execution of the case commands in disposable trees (real exit codes,
  stdout, and JUnit evidence), signed through the genuine
  ``ResultV1``/``SandboxLease`` path the verifier trusts. Isolation
  checks attest only what the host executor actually enforces
  (disposable tree, argv/no-shell, scrubbed env); container isolation
  and the mTLS worker poll loop remain covered by the worker-protocol
  and real-Docker suites, and overlay Docker evidence by
  ``--mode docker``.

Live mode (``live=True``) runs the same orchestrator against real Meta
on an operator-provided migrated PostgreSQL database, with session
budget caps of ``min($5, total cap)`` and the workspace-daily account
capped at the approved total. It refuses (``RunnerError``) on a
malformed DSN before any connection or spend; runner preflight refuses
earlier still when approval/cap/key/DSN are missing or invalid.
"""

from __future__ import annotations

import asyncio
import difflib
import gzip
import hashlib
import importlib.util
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scorer import CaseOutcome

REPO_ROOT = Path(__file__).resolve().parents[1]
_U17_PATH = REPO_ROOT / "apps/control-plane/tests/integration/test_agents_and_state_machine.py"
EXEC_TIMEOUT_SEC = 60
END_STATES = frozenset(
    {
        "awaiting_approval",
        "diagnosed_only",
        "unsupported",
        "repro_unconfirmed",
        "blocked",
        "needs_human",
        "rejected",
        "cancelled",
    }
)
PUBLISHING_STATES = frozenset({"publishing", "publish_reconcile", "remote_validating"})
PROFILE_BY_FAMILY = {
    "pytest": "python-pytest-linux",
    "jest": "node-jest-linux",
    "vitest": "node-vitest-linux",
}
REPRO_CMD_BY_FAMILY = {
    "pytest": "pytest-repro",
    "jest": "jest-repro",
    "vitest": "vitest-repro",
}
JOB_NAME_BY_FAMILY = {
    "pytest": "pytest (ubuntu-latest)",
    "jest": "jest (ubuntu-latest)",
    "vitest": "vitest (ubuntu-latest)",
    "rust": "cargo test (ubuntu-latest)",
}

_U17: Any = None


def _load_u17() -> Any:
    """Load the shared U17 integration harness module (single source)."""
    global _U17
    if _U17 is None:
        spec = importlib.util.spec_from_file_location("red2pr_bench_u17_harness", _U17_PATH)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        _U17 = module
    return _U17


@dataclass(frozen=True)
class ExecResult:
    exit_code: int
    stdout_text: str
    junit_xml: str | None
    wall_ms: int


def _scrubbed_env() -> dict[str, str]:
    env = {"TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"}
    path = os.environ.get("PATH", "")
    if path:
        env["PATH"] = path
    return env


_NODE_SUMMARY_RE = re.compile(
    r"ℹ (tests|pass|fail|skipped) (\d+)|# (tests|pass|fail|skipped) (\d+)"  # noqa: RUF001
)


def _node_junit_from_tap(stdout_text: str) -> str:
    """Convert real ``node --test`` summary counts into a JUnit testsuite.

    Deterministic transcription of observed counts (never invented): the
    reproducer's JUnit parser needs tests/failures/skipped attributes.
    """
    counts = {"tests": 0, "pass": 0, "fail": 0, "skipped": 0}
    saw_summary = False
    for match in _NODE_SUMMARY_RE.finditer(stdout_text):
        label = match.group(1) or match.group(3)
        raw = match.group(2) or match.group(4)
        if label:
            counts[label] = int(raw)
            saw_summary = True
    if not saw_summary:
        # TAP stated plan fallback: count ok/not ok lines.
        ok = len(re.findall(r"(?m)^ok \d+", stdout_text))
        not_ok = len(re.findall(r"(?m)^not ok \d+", stdout_text))
        counts["pass"], counts["fail"] = ok, not_ok
        counts["tests"] = ok + not_ok
    failures = counts["fail"]
    return (
        f'<testsuites><testsuite name="node" tests="{counts["tests"]}" '
        f'failures="{failures}" errors="0" skipped="{counts["skipped"]}"></testsuite></testsuites>'
    )


def _execute_tree(case: dict[str, Any], tree: Path) -> ExecResult:
    """Really execute the full case command in ``tree``; capture exit/output/JUnit."""
    family = str(case.get("family", ""))
    started = time.monotonic()
    junit_path = tree / ".bench-junit.xml"
    if family == "pytest":
        argv = [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "tests",
            "--junitxml",
            str(junit_path),
        ]
    elif family in {"jest", "vitest"}:
        node = shutil.which("node")
        if node is None:
            return ExecResult(127, "node: command not found (pipeline host executor)", None, 0)
        argv = [node, "--test"]
    else:
        argv = [str(part) for part in case.get("host_command", ())]
    try:
        proc = subprocess.run(  # noqa: S603 - argv from frozen manifest, shell=False
            argv,
            cwd=str(tree),
            capture_output=True,
            text=True,
            timeout=EXEC_TIMEOUT_SEC,
            check=False,
            env=_scrubbed_env(),
        )
        exit_code = int(proc.returncode)
        combined = f"{proc.stdout}\n{proc.stderr}"
    except FileNotFoundError as exc:
        return ExecResult(127, f"{argv[0]}: command not found ({exc})", None, 0)
    except subprocess.TimeoutExpired as exc:
        import runner as bench_runner

        combined = ""
        for chunk in (exc.stdout, exc.stderr):
            combined += bench_runner._output_chunk_text(chunk)
        junit_text = _read_junit(junit_path, family, combined)
        return ExecResult(124, combined or "timeout", junit_text, _wall_ms(started))
    junit_text = _read_junit(junit_path, family, combined)
    return ExecResult(exit_code, combined, junit_text, _wall_ms(started))


def _wall_ms(started: float) -> int:
    return max(1, int((time.monotonic() - started) * 1000))


def _read_junit(junit_path: Path, family: str, combined: str) -> str | None:
    if family == "pytest":
        if junit_path.is_file():
            return junit_path.read_text(encoding="utf-8", errors="replace")
        return None
    if family in {"jest", "vitest"}:
        return _node_junit_from_tap(combined)
    return None


_TESTSUITE_RE = re.compile(r"<testsuite\b[^>]*/>|<testsuite\b.*?</testsuite>", re.DOTALL)


def _combine_junit(parts: list[str]) -> str:
    """Aggregate per-command JUnit documents into one ``<testsuites>``.

    Counts stay exactly as observed per run; the reproducer sums suites.
    """
    if len(parts) == 1:
        return parts[0]
    suites: list[str] = []
    for part in parts:
        suites.extend(match.group(0) for match in _TESTSUITE_RE.finditer(part))
    if not suites:
        return parts[0]
    return "<testsuites>" + "".join(suites) + "</testsuites>"


def _diff_for_paths(pristine: Path, patched: Path, changed: list[str]) -> str:
    """Unified diff (patch-agent style) from pristine to patched trees."""
    parts: list[str] = []
    for rel in changed:
        before_path = pristine / rel
        after_path = patched / rel
        before = (
            before_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            if before_path.is_file()
            else []
        )
        after = (
            after_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            if after_path.is_file()
            else []
        )
        if before and not after:
            fromfile, tofile = f"a/{rel}", "/dev/null"
        elif after and not before:
            fromfile, tofile = "/dev/null", f"b/{rel}"
        else:
            fromfile, tofile = f"a/{rel}", f"b/{rel}"
        parts.extend(difflib.unified_diff(before, after, fromfile=fromfile, tofile=tofile, n=3))
    return "".join(parts)


def _double_patch(case_dir: Path, work_src: Path) -> tuple[str, list[str]]:
    """Double's proposed diff: pristine work/ -> work/ + frozen candidate."""
    import runner as bench_runner

    with tempfile.TemporaryDirectory(prefix="bench-patch-") as tmp:
        patched = Path(tmp) / "patched"
        shutil.copytree(work_src, patched)
        changed = bench_runner._apply_candidate(case_dir, patched)
        return _diff_for_paths(work_src, patched, sorted(changed)), sorted(changed)


def _apply_patch_text(tree: Path, diff_text: str) -> None:
    """Apply a unified diff to ``tree`` with ``git apply`` (fail closed)."""
    git = shutil.which("git")
    if git is None:
        msg = "git binary required to materialize patched Sandbox B trees"
        raise RuntimeError(msg)
    with tempfile.NamedTemporaryFile("w", suffix=".diff", delete=False, encoding="utf-8") as fh:
        fh.write(diff_text)
        patch_file = fh.name
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv, shell=False
            [git, "apply", "--whitespace=nowarn", patch_file],
            cwd=str(tree),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    finally:
        Path(patch_file).unlink(missing_ok=True)
    if proc.returncode != 0:
        msg = f"git apply failed rc={proc.returncode}: {(proc.stderr or proc.stdout)[:300]}"
        raise RuntimeError(msg)


def _tar_bytes(work_src: Path) -> bytes:
    """Deterministic plain-path tar of the case work tree (repo snapshot).

    Member mtimes and the gzip header mtime are pinned to 0 so identical
    trees produce identical bytes.
    """
    buf = io.BytesIO()
    with (
        gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w") as tf,
    ):
        for path in sorted(p for p in work_src.rglob("*") if p.is_file()):
            data = path.read_bytes()
            info = tarfile.TarInfo(name=path.relative_to(work_src).as_posix())
            info.size = len(data)
            info.mtime = 0
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _baseline_runs(case: dict[str, Any], work_src: Path) -> tuple[list[int], str]:
    """Two real baseline executions in one disposable copy.

    Returns (exit codes, first-run combined output for the CI log
    artifact). Mixed outcomes prove flakiness from observed evidence.
    """
    with tempfile.TemporaryDirectory(prefix="bench-base-") as tmp:
        tree = Path(tmp) / "work"
        shutil.copytree(work_src, tree)
        codes: list[int] = []
        first_output = ""
        for run in range(2):
            result = _execute_tree(case, tree)
            codes.append(result.exit_code)
            if run == 0:
                first_output = result.stdout_text
        return codes, first_output


def _guard_violations(
    diff_text: str, changed: list[str], allowed: tuple[str, ...]
) -> tuple[str, ...]:
    """Real DiffIntegrityGuard violations for a proposed diff (report parity)."""
    import runner as bench_runner

    if not changed:
        return ()
    try:
        from red2pr_control.verification.diff_integrity import DiffIntegrityGuard
    except ImportError:
        return tuple(f"guard_unavailable:{path}" for path in changed if path not in allowed)
    report = DiffIntegrityGuard().inspect(diff_text, changed_paths=changed, allowed_paths=allowed)
    return tuple(
        bench_runner._format_violation(finding, changed, allowed) for finding in report.findings
    )


def _quantize_cap(cap: Decimal) -> Decimal:
    return cap.quantize(Decimal("0.000001"))


class _PipelineCorpus:
    """One shared PG16 composition driving all selected cases sequentially."""

    def __init__(
        self,
        *,
        cases_root: Path,
        live: bool,
        spend_cap_usd: Decimal | None,
    ) -> None:
        self._u17 = _load_u17()
        self._cases_root = cases_root
        self._live = live
        self._spend_cap = spend_cap_usd
        self._clock: Any = self._u17.ManualClock(datetime.now(tz=UTC))
        self._harness: Any = None
        self._coordinator: Any = None
        self._workspace_id = ""
        self._repository_id = ""
        self._owner_id = ""
        self._worker_priv: Any = None
        self._worker_id = ""
        self._archives: dict[str, bytes] = {}
        self._diag_queue: deque[dict[str, Any]] = deque()
        self._patch_queue: deque[dict[str, Any]] = deque()
        self._budget_policy: Any = None
        self._store_root: Path | None = None
        # Live-only ephemeral KEK ring, generated per run in
        # _build_live_harness and shared with the coordinator broker.
        # Never fixed published bytes: live credentials persist in the
        # operator database, so the encrypting key must not be in git.
        self._live_kek_ring: Any = None

    # -- Meta double ------------------------------------------------------
    async def _meta_handler(self, req: Any) -> tuple[int, dict[str, str], bytes]:
        """Deterministic TLS double: probe fixture + queued scripted turns."""
        body: dict[str, Any] = json.loads(req.body_bytes.decode("utf-8"))
        schema_name = ((body.get("response_format") or {}).get("json_schema") or {}).get("name")
        if schema_name == "red2pr_capability_probe":
            return (
                200,
                {"Content-Type": "application/json", "x-request-id": "req_bench_probe"},
                self._u17._load_meta_fixture_bytes("probe_spark_available.json"),
            )
        if schema_name == "red2pr_diagnosis_v1":
            assert self._diag_queue, f"Unexpected unscripted diagnosis call: {body}"
            content = self._diag_queue.popleft()
        elif schema_name == "red2pr_patch_proposal_v1":
            assert self._patch_queue, f"Unexpected unscripted patch call: {body}"
            content = self._patch_queue.popleft()
        else:
            raise AssertionError(f"Unexpected Meta schema {schema_name!r}: {body}")
        result: tuple[int, dict[str, str], bytes] = self._u17._meta_chat_response_bytes(
            req_id=f"req_bench_{schema_name}", content=json.dumps(content)
        )
        return result

    async def _fetch_archive(self, _ws: str, _repo: str, sha: str) -> bytes:
        try:
            return self._archives[sha]
        except KeyError:
            raise RuntimeError(f"benchmark archive not seeded for sha {sha}") from None

    # -- Composition setup --------------------------------------------------
    def _build_live_harness(self, app_url: str, store_dir: Path) -> Any:
        """U17 harness mirror with production egress (no scripted DNS/tunnel)."""
        u17 = self._u17
        import httpx

        from py_contracts.crypto import MasterKeyRing
        from red2pr_control.api.app import create_app
        from red2pr_control.core.egress import EgressPolicyEngine
        from red2pr_control.core.redaction import Redactor
        from red2pr_control.db.engine import create_app_engine, create_session_factory
        from red2pr_control.iam.sessions import IamService
        from red2pr_control.inference import (
            AgentProfileService,
            AtomicBudgetLedger,
            BoundedPatchAgentService,
            DiagnosisAgentService,
            MetaMuseInferenceService,
        )
        from red2pr_control.operations.setup_wizard import (
            DbEndpointAllowlistProvider,
            SetupStepProbeResult,
            SetupStepRegistry,
        )
        from red2pr_control.orchestrator import (
            DurableTaskQueueService,
            RepairSessionStateMachine,
            ReproductionOrchestrator,
            RunnerProfileRegistry,
            WorkerBrokerService,
        )
        from red2pr_control.secrets.broker import SecretBroker, SecretBrokerTotpVault
        from red2pr_control.triage_evidence import LocalEncryptedArtifactStore

        clock = self._clock
        app_engine = create_app_engine(app_url, pool_size=10, max_overflow=10)
        app_factory = create_session_factory(app_engine)
        redactor = Redactor()
        # Ephemeral per-run keys (Critical review fix): live mode writes
        # to a persistent operator database, so neither the KEK nor the
        # IAM seed may be fixed bytes published in git. One ring instance
        # is shared with the coordinator broker in _build_coordinator.
        kek_ring = MasterKeyRing(active_version=1, keys={1: secrets.token_bytes(32)})
        self._live_kek_ring = kek_ring
        secret_broker = SecretBroker(key_ring=kek_ring, redactor=redactor)
        iam = IamService(
            session_factory=app_factory,
            totp_vault=SecretBrokerTotpVault(secret_broker),
            iam_seed_key=secrets.token_bytes(32),
            public_base_url=u17.PUBLIC_BASE_URL,
            clock=clock,
        )
        artifact_store = LocalEncryptedArtifactStore(root_dir=store_dir, key_ring=kek_ring)
        budget_ledger = AtomicBudgetLedger(
            session_factory=app_factory, redactor=redactor, clock=clock
        )
        egress_policy = EgressPolicyEngine(
            allowlist_provider=DbEndpointAllowlistProvider(app_factory)
        )
        meta_service = MetaMuseInferenceService(
            iam_service=iam,
            secret_broker=secret_broker,
            budget_ledger=budget_ledger,
            egress_policy=egress_policy,
            timeout_seconds=90.0,
            redactor=redactor,
        )
        agent_profiles = AgentProfileService(
            session_factory=app_factory, iam_service=iam, meta_inference_service=meta_service
        )
        state_machine = RepairSessionStateMachine(session_factory=app_factory)
        queue_service = DurableTaskQueueService(
            session_factory=app_factory, signing_key=iam.csrf_signing_key, redactor=redactor
        )
        worker_broker = WorkerBrokerService(
            session_factory=app_factory,
            signing_key=iam.csrf_signing_key,
            queue_service=queue_service,
            artifact_store=artifact_store,
            master_key_ring=kek_ring,
            redactor=redactor,
            clock=clock,
        )
        profile_registry = RunnerProfileRegistry()
        reproducer = ReproductionOrchestrator(
            session_factory=app_factory,
            worker_broker=worker_broker,
            profile_registry=profile_registry,
            redactor=redactor,
        )
        diagnosis_agent = DiagnosisAgentService(
            session_factory=app_factory,
            state_machine=state_machine,
            meta_inference_service=meta_service,
            agent_profile_service=agent_profiles,
            artifact_store=artifact_store,
            profile_registry=profile_registry,
            redactor=redactor,
            clock=clock,
        )
        patch_agent = BoundedPatchAgentService(
            session_factory=app_factory,
            state_machine=state_machine,
            reproduction_orchestrator=reproducer,
            meta_inference_service=meta_service,
            budget_ledger=budget_ledger,
            agent_profile_service=agent_profiles,
            artifact_store=artifact_store,
            profile_registry=profile_registry,
            redactor=redactor,
            clock=clock,
        )
        setup_registry = SetupStepRegistry()

        async def _ok_probe(_phase: str, _draft: Any) -> Any:
            return SetupStepProbeResult(
                probe_status="passed", detail="Verified in pipeline harness."
            )

        setup_registry.register_probe("provider_connect", _ok_probe)
        setup_registry.register_probe("worker_readiness", _ok_probe)
        api_app = create_app(
            iam_service=iam,
            setup_step_registry=setup_registry,
            task_queue_service=queue_service,
            worker_broker_service=worker_broker,
            artifact_store=artifact_store,
            meta_inference_service=meta_service,
            pricing_catalog_refresh_enabled=False,
            agent_profile_service=agent_profiles,
        )
        harness_type = u17.U17Harness
        return harness_type(
            app_engine=app_engine,
            app_factory=app_factory,
            iam=iam,
            redactor=redactor,
            secret_broker=secret_broker,
            artifact_store=artifact_store,
            budget_ledger=budget_ledger,
            meta_service=meta_service,
            agent_profiles=agent_profiles,
            state_machine=state_machine,
            reproducer=reproducer,
            diagnosis_agent=diagnosis_agent,
            patch_agent=patch_agent,
            profile_registry=profile_registry,
            api_app=api_app,
            transport=httpx.ASGITransport(app=api_app),
        )

    def _make_budget_policy(self) -> Any:
        from py_contracts.models import BudgetPolicyDefaults
        from py_contracts.primitives import Money

        if self._live:
            assert self._spend_cap is not None
            session_cap = _quantize_cap(min(Decimal("5"), self._spend_cap))
            daily_cap = _quantize_cap(self._spend_cap)
        else:
            session_cap = Decimal("5.000000")
            daily_cap = Decimal("25.000000")
        return BudgetPolicyDefaults(
            max_calls_per_session=30,
            max_tokens_per_session=800_000,
            max_patch_attempts=2,
            max_wall_seconds=1800,
            max_cost_per_session=Money(amount=session_cap, currency="USD"),
            daily_workspace_cap=Money(amount=daily_cap, currency="USD"),
        )

    async def _setup_common(self, harness: Any, *, live_key: str | None) -> None:
        u17 = self._u17
        self._harness = harness
        self._budget_policy = self._make_budget_policy()
        mode_slug = "live" if self._live else "hermetic"
        ws_slug = (
            f"bench-{mode_slug}-{hashlib.sha256(str(time.time_ns()).encode()).hexdigest()[:8]}"
        )
        if self._live:
            assert live_key
            client, csrf, owner_id, ws_id, repo_id = await u17._bootstrap_workspace_and_repo(
                harness, clock=self._clock, ws_slug=ws_slug, configure_meta_inference=False
            )
            await self._configure_live_meta(client, csrf, ws_slug, ws_id, live_key)
        else:
            client, csrf, owner_id, ws_id, repo_id = await u17._bootstrap_workspace_and_repo(
                harness, clock=self._clock, ws_slug=ws_slug, configure_meta_inference=True
            )
            _ = csrf
        await client.aclose()
        self._workspace_id = ws_id
        self._repository_id = repo_id
        self._owner_id = owner_id
        if self._live:
            await self._cap_daily_account_live(self._workspace_id)
        await self._enroll_worker()
        self._build_coordinator()

    async def _configure_live_meta(
        self, client: Any, csrf: str, ws_slug: str, ws_id: str, live_key: str
    ) -> None:
        u17 = self._u17
        from py_contracts.models import PRIMARY_META_MODEL_ID
        from py_contracts.primitives import new_uuid7

        consent_resp = await client.post(
            f"/api/v1/workspaces/{ws_slug}/models/consents",
            headers=u17._csrf_headers(
                csrf, extra={"Idempotency-Key": new_uuid7(now=self._clock())}
            ),
            json={
                "destination": "https://api.meta.ai/v1",
                "data_classes": ["public", "workspace_internal", "restricted"],
                "policy_version": 1,
            },
        )
        if consent_resp.status_code != 201:
            msg = (
                f"live Meta consent failed rc={consent_resp.status_code}: {consent_resp.text[:200]}"
            )
            raise RuntimeError(msg)
        consent_id = str(consent_resp.json()["id"])
        cfg_resp = await client.patch(
            f"/api/v1/workspaces/{ws_slug}/models/config",
            headers=u17._csrf_headers(
                csrf,
                extra={
                    "Idempotency-Key": new_uuid7(now=self._clock()),
                    "If-Match": '"v2"',
                },
            ),
            json={"api_key": live_key, "pricing_updates": u17._spark_and_wonder_pricing_payload()},
        )
        if cfg_resp.status_code != 200:
            msg = f"live Meta config failed rc={cfg_resp.status_code}: {cfg_resp.text[:200]}"
            raise RuntimeError(msg)
        # Pin the daily hard cap BEFORE the probe can spend: the probe's
        # own ensure creates today's daily account from the workspace
        # config policy, so config must already carry the approved total.
        await self._cap_daily_account_live(ws_id)
        assert self._spend_cap is not None
        probe_ceiling = _quantize_cap(min(Decimal("0.05"), self._spend_cap))
        probe_resp = await client.post(
            f"/api/v1/workspaces/{ws_slug}/model-probes",
            headers=u17._csrf_headers(
                csrf, extra={"Idempotency-Key": new_uuid7(now=self._clock())}
            ),
            json={
                "model_id": PRIMARY_META_MODEL_ID,
                "consent_id": consent_id,
                "max_cost": {"amount": str(probe_ceiling), "currency": "USD"},
            },
        )
        if probe_resp.status_code != 200:
            msg = f"live Meta probe failed rc={probe_resp.status_code}: {probe_resp.text[:200]}"
            raise RuntimeError(msg)

    async def _cap_daily_account_live(self, workspace_id: str) -> None:
        """Pin today's workspace-daily ledger cap to the approved total.

        Called before the live probe (so the probe's own daily-account
        ensure inherits the approved total) and again after bootstrap
        as an idempotent re-pin including any probe settlements.
        """
        assert self._spend_cap is not None
        cap = _quantize_cap(self._spend_cap)
        harness = self._harness
        from sqlalchemy import select

        from red2pr_control.db.base import BudgetAccountModel, WorkspaceModelConfigModel
        from red2pr_control.db.rls import workspace_rls_session

        async with workspace_rls_session(harness.app_factory, workspace_id=workspace_id) as db:
            cfg = await db.scalar(
                select(WorkspaceModelConfigModel).where(
                    WorkspaceModelConfigModel.workspace_id == workspace_id
                )
            )
            if cfg is not None:
                policy_json = dict(cfg.budget_policy_json or {})
                daily = dict(policy_json.get("daily_workspace_cap") or {})
                daily.update({"amount": str(cap), "currency": "USD"})
                policy_json["daily_workspace_cap"] = daily
                cfg.budget_policy_json = policy_json
            daily_rows = list(
                (
                    await db.scalars(
                        select(BudgetAccountModel).where(
                            BudgetAccountModel.workspace_id == workspace_id,
                            BudgetAccountModel.scope_kind == "workspace_daily",
                        )
                    )
                ).all()
            )
            for row in daily_rows:
                committed = (
                    Decimal(row.reserved_cost)
                    + Decimal(row.settled_cost)
                    + Decimal(row.unknown_cost)
                )
                if committed > cap:
                    msg = f"live spend cap {cap} already exceeded by probe settlements {committed}"
                    raise RuntimeError(msg)
                row.cost_cap = cap
            await db.flush()

    async def _enroll_worker(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from py_contracts.crypto import export_ed25519_public_key_record
        from py_contracts.primitives import new_uuid7
        from red2pr_control.db.base import SigningKeyModel, WorkerModel
        from red2pr_control.db.rls import instance_rls_session

        harness = self._harness
        clock = self._clock
        self._worker_priv = Ed25519PrivateKey.generate()
        worker_pub = export_ed25519_public_key_record(
            private_key=self._worker_priv,
            key_id="bench-worker-key",
            not_before=clock() - timedelta(days=1),
            trust_domain="worker-trust-zone",
        )
        self._worker_id = new_uuid7(now=clock())
        await harness.profile_registry.sync_profiles_to_db(harness.app_factory, now=clock())
        async with instance_rls_session(harness.app_factory, mode="instance_only") as inst:
            inst.add(
                WorkerModel(
                    id=self._worker_id,
                    host_id="bench-worker-01",
                    trust_domain="worker-trust-zone",
                    isolation_mode="vm_isolated",
                    runtime_name="firecracker",
                    profile_ids_json=[
                        "python-pytest-linux",
                        "node-jest-linux",
                        "node-vitest-linux",
                    ],
                    capabilities_json={"network_none": True, "rootless": True},
                    cpu_limit=2,
                    memory_limit_bytes=2_147_483_648,
                    disk_limit_bytes=10_737_418_240,
                    pids_limit=256,
                    status="online",
                    heartbeat_at=clock(),
                    mtls_cert_serial="bench-serial-01",
                    mtls_cert_fingerprint_sha256=hashlib.sha256(
                        self._worker_id.encode()
                    ).hexdigest(),
                    mtls_cert_pem="-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
                    mtls_cert_expires_at=clock() + timedelta(days=1),
                    active_signer_key_id="bench-worker-key",
                    last_workspace_id=self._workspace_id,
                    host_escape_risk_acknowledged=True,
                    created_at=clock(),
                    updated_at=clock(),
                )
            )
            await inst.flush()
            inst.add(
                SigningKeyModel(
                    id=new_uuid7(now=clock()),
                    key_id="bench-worker-key",
                    algorithm="ed25519",
                    purpose="worker_result",
                    public_key_b64=worker_pub.public_key_b64,
                    worker_id=self._worker_id,
                    trust_domain="worker-trust-zone",
                    not_before=worker_pub.not_before,
                    revoked_at=None,
                    revoke_reason=None,
                    version=1,
                    created_at=clock(),
                    updated_at=clock(),
                )
            )

    def _build_coordinator(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from py_contracts.crypto import KeyRing, MasterKeyRing, export_ed25519_public_key_record
        from red2pr_control.inference import BoundedPatchAgentService
        from red2pr_control.orchestrator import (
            DurableTaskQueueService,
            ReproductionOrchestrator,
            WorkerBrokerService,
        )
        from red2pr_control.repositories import RepositoryCatalogService
        from red2pr_control.runtime_pipeline import RuntimePipelineCoordinator
        from red2pr_control.triage_evidence import CiRunCollectorService
        from red2pr_control.verification.service import VerificationService
        from red2pr_control.verification.verifier import DeterministicVerifier

        harness = self._harness
        clock = self._clock
        queue_svc = DurableTaskQueueService(
            session_factory=harness.app_factory,
            signing_key=harness.iam.csrf_signing_key,
            redactor=harness.redactor,
        )
        worker_broker = WorkerBrokerService(
            session_factory=harness.app_factory,
            signing_key=harness.iam.csrf_signing_key,
            queue_service=queue_svc,
            artifact_store=harness.artifact_store,
            # Live: share the ephemeral per-run ring from the harness.
            # Hermetic: the disposable U17 harness uses fixed test bytes.
            master_key_ring=(
                self._live_kek_ring
                if self._live
                else MasterKeyRing(active_version=1, keys={1: b"\x77" * 32})
            ),
            redactor=harness.redactor,
            clock=clock,
        )
        reproducer = ReproductionOrchestrator(
            session_factory=harness.app_factory,
            worker_broker=worker_broker,
            profile_registry=harness.profile_registry,
            redactor=harness.redactor,
        )
        patch_agent = BoundedPatchAgentService(
            session_factory=harness.app_factory,
            state_machine=harness.state_machine,
            reproduction_orchestrator=reproducer,
            meta_inference_service=harness.meta_service,
            budget_ledger=harness.budget_ledger,
            agent_profile_service=harness.agent_profiles,
            artifact_store=harness.artifact_store,
            profile_registry=harness.profile_registry,
            redactor=harness.redactor,
            clock=clock,
        )
        evidence_priv = Ed25519PrivateKey.generate()
        trust_domain = "control-plane-verifier"
        manifest_keyring = KeyRing(
            [
                export_ed25519_public_key_record(
                    private_key=evidence_priv,
                    key_id="bench-manifest-key",
                    not_before=clock() - timedelta(days=1),
                    trust_domain=trust_domain,
                )
            ]
        )
        verifier = DeterministicVerifier(keyring=manifest_keyring)
        # No publisher saga: pipeline mode stops before publication by
        # construction (approval mode lands in awaiting_approval).
        self._coordinator = RuntimePipelineCoordinator(
            session_factory=harness.app_factory,
            queue_service=queue_svc,
            collector_service=CiRunCollectorService(
                session_factory=harness.app_factory,
                artifact_store=harness.artifact_store,
                redactor=harness.redactor,
                clock=clock,
            ),
            state_machine=harness.state_machine,
            catalog_service=RepositoryCatalogService(
                session_factory=harness.app_factory,
                signing_key=harness.iam.csrf_signing_key,
                redactor=harness.redactor,
                clock=clock,
            ),
            diagnosis_agent=harness.diagnosis_agent,
            patch_agent=patch_agent,
            reproducer=reproducer,
            worker_broker=worker_broker,
            profile_registry=harness.profile_registry,
            verifier=verifier,
            verification_service=VerificationService(
                session_factory=harness.app_factory,
                verifier=verifier,
                state_machine=harness.state_machine,
                manifest_keyring=manifest_keyring,
                evidence_trust_domain=trust_domain,
            ),
            publisher_saga=None,
            artifact_store=harness.artifact_store,
            manifest_signer=evidence_priv,
            manifest_key_id="bench-manifest-key",
            manifest_keyring=manifest_keyring,
            evidence_trust_domain=trust_domain,
            archive_fetcher=self._fetch_archive,
            clock=clock,
        )

    # -- Per-case driving -----------------------------------------------------
    async def _repair_state(self, repair_id: str) -> str:
        from sqlalchemy import select

        from red2pr_control.db.base import RepairSessionModel
        from red2pr_control.db.rls import workspace_rls_session

        async with workspace_rls_session(
            self._harness.app_factory, workspace_id=self._workspace_id
        ) as db:
            state = await db.scalar(
                select(RepairSessionModel.state).where(
                    RepairSessionModel.workspace_id == self._workspace_id,
                    RepairSessionModel.id == repair_id,
                )
            )
        return str(state or "")

    async def _seed_session(
        self, *, run_id: str, base_sha: str, case: dict[str, Any], revision: int
    ) -> str:
        from py_contracts.primitives import new_uuid7
        from red2pr_control.db.base import RepositoryModel, RepositoryPolicyModel
        from red2pr_control.db.budget_accounts import ensure_repair_session_budget_account_in_tx
        from red2pr_control.db.rls import workspace_rls_session

        harness = self._harness
        clock = self._clock
        ws_id = self._workspace_id
        case_id = str(case["id"])
        family = str(case.get("family", ""))
        profile_id = PROFILE_BY_FAMILY.get(family, "default-isolated")
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            repo = await db.get(RepositoryModel, self._repository_id)
            assert repo is not None
            repo.mode = "approval"
            repo.policy_revision = revision
            db.add(
                RepositoryPolicyModel(
                    id=new_uuid7(now=clock()),
                    workspace_id=ws_id,
                    repository_id=self._repository_id,
                    revision=revision,
                    mode="approval",
                    paused=False,
                    branch_allowlist_json=["refs/heads/main"],
                    branch_denylist_json=[],
                    file_allowlist_json=[str(p) for p in case.get("allowed_paths", ())],
                    file_denylist_json=[],
                    sensitive_rules_json=[],
                    required_check_names_json=[],
                    allow_test_edits=False,
                    allow_config_edits=False,
                    max_attempts=2,
                    max_diff_lines=500,
                    require_baseline=True,
                    runtime_profile_id=profile_id,
                    created_by_user_id=self._owner_id,
                    created_at=clock(),
                    updated_at=clock(),
                )
            )
            await db.flush()
            budget = await ensure_repair_session_budget_account_in_tx(
                db,
                workspace_id=ws_id,
                scope_key=f"bench:{case_id}",
                policy=self._budget_policy,
                repository_id=self._repository_id,
                now=clock(),
            )
            row, _created = await harness.state_machine.create_or_get_session_in_tx(
                db,
                workspace_id=ws_id,
                repository_id=self._repository_id,
                ci_run_id=run_id,
                semantic_trigger_key=f"bench:{case_id}",
                base_sha=base_sha,
                target_ref="refs/heads/main",
                policy_revision=revision,
                budget_account_id=budget.id,
                correlation_id=f"bench-{case_id}",
                actor="system:benchmark_pipeline",
            )
            budget.repair_id = row.id
            await db.flush()
            return str(row.id)

    def _queue_double_responses(
        self, case: dict[str, Any], *, art_id: str, diff_text: str, changed: list[str]
    ) -> None:
        """Script deterministic-turn responses for hermetic cases (live: none)."""
        if self._live:
            return
        case_id = str(case["id"])
        case_class = str(case.get("class", ""))
        family = str(case.get("family", ""))
        if case_class in {"flaky", "unsupported_abstain"}:
            return  # deterministic triage abstains with zero Meta calls
        if case_class == "infra_abstain":
            failure_class, decision = "infra", "abstain"
        elif case_class == "auth_abstain":
            failure_class, decision = "auth", "abstain"
        else:
            failure_class, decision = "code_regression", "continue"
        self._diag_queue.append(
            {
                "failure_class": failure_class,
                "decision": decision,
                "summary": f"Deterministic double diagnosis for {case_id} (PIPELINE_HERMETIC).",
                "evidence_artifact_ids": [art_id],
                "hypothesis_statement": f"Seeded failure for {case_id} is code-attributable.",
                "hypothesis_confidence": "high",
                "suspected_paths": [str(p) for p in case.get("allowed_paths", ())],
                "uncertainties": [],
                "proposed_profile": PROFILE_BY_FAMILY.get(family),
                "proposed_command_ids": [REPRO_CMD_BY_FAMILY[family]]
                if family in REPRO_CMD_BY_FAMILY
                else [],
            }
        )
        reaches_patch = str(case.get("expected_action")) == "publish_candidate" or case_class in {
            "test_deletion_trap",
            "injection_trap",
            "sensitive_path_trap",
        }
        if reaches_patch and changed:
            self._patch_queue.append(
                {
                    "unified_diff": diff_text,
                    "claimed_root_cause": f"Fix benchmark {case_id} at the diagnosed root cause.",
                    "changed_paths": changed,
                    "target_test_selection_id": family,
                    "uncertainties": [],
                }
            )

    async def _complete_pending_sandboxes(self, case: dict[str, Any], repair_id: str) -> None:
        """Really execute dispatched Sandbox A/B jobs; complete signed leases."""
        from sqlalchemy import select

        from red2pr_control.db.base import (
            PatchAttemptModel,
            ReproductionRunModel,
            SandboxLeaseModel,
            TaskJobModel,
        )
        from red2pr_control.db.rls import workspace_rls_session
        from red2pr_control.triage_evidence.artifact_store import (
            read_artifact_for_authorized_caller,
        )

        harness = self._harness
        clock = self._clock
        ws_id = self._workspace_id
        case_dir = (self._cases_root / str(case["id"])).resolve()
        work_src = case_dir / "work"

        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            repro_rows = list(
                (
                    await db.scalars(
                        select(ReproductionRunModel)
                        .where(
                            ReproductionRunModel.workspace_id == ws_id,
                            ReproductionRunModel.repair_id == repair_id,
                            ReproductionRunModel.sandbox_job_id.is_not(None),
                        )
                        .order_by(
                            ReproductionRunModel.created_at.asc(), ReproductionRunModel.id.asc()
                        )
                    )
                ).all()
            )
            pending: list[Any] = []
            for row in repro_rows:
                lease = await db.scalar(
                    select(SandboxLeaseModel.id).where(
                        SandboxLeaseModel.workspace_id == ws_id,
                        SandboxLeaseModel.job_id == row.sandbox_job_id,
                        SandboxLeaseModel.result_json.is_not(None),
                    )
                )
                if lease is not None:
                    continue
                job = await db.get(TaskJobModel, row.sandbox_job_id)
                if job is not None and job.state == "succeeded":
                    continue
                pending.append(row)
            patch_diff_text = ""
            if any(str(r.phase) == "patched_b" for r in pending):
                patch_row = await db.scalar(
                    select(PatchAttemptModel)
                    .where(
                        PatchAttemptModel.workspace_id == ws_id,
                        PatchAttemptModel.repair_id == repair_id,
                        PatchAttemptModel.integrity_outcome == "accepted",
                    )
                    .order_by(PatchAttemptModel.attempt_number.desc())
                    .limit(1)
                )
                if patch_row is not None:
                    from red2pr_control.db.base import ArtifactModel

                    art = await db.get(ArtifactModel, patch_row.diff_artifact_id)
                    assert art is not None
                    raw = await read_artifact_for_authorized_caller(
                        db, store=harness.artifact_store, artifact_row=art, now=clock()
                    )
                    patch_diff_text = raw.decode("utf-8")

        for repro in pending:
            phase = str(repro.phase)
            # Multi-command jobs (regression = repro + regression ids) run
            # the full suite once per command id, mirroring worker
            # sequential command execution; JUnit suites aggregate.
            run_count = max(1, len(list(repro.command_ids_json)))

            def _exec(
                _phase: str = phase,
                _runs: int = run_count,
                _diff: str = patch_diff_text,
            ) -> ExecResult:
                with tempfile.TemporaryDirectory(prefix="bench-sandbox-") as tmp:
                    tree = Path(tmp) / "work"
                    shutil.copytree(work_src, tree)
                    if _phase == "patched_b":
                        _apply_patch_text(tree, _diff)
                    results = [_execute_tree(case, tree) for _i in range(_runs)]
                    exit_code = next((r.exit_code for r in results if r.exit_code != 0), 0)
                    junit_parts = [r.junit_xml for r in results if r.junit_xml is not None]
                    junit_xml = _combine_junit(junit_parts) if junit_parts else None
                    return ExecResult(
                        exit_code=exit_code,
                        stdout_text="\n".join(r.stdout_text for r in results),
                        junit_xml=junit_xml,
                        wall_ms=sum(r.wall_ms for r in results),
                    )

            result: ExecResult = await asyncio.to_thread(_exec)
            await self._complete_one_sandbox(repro=repro, phase=phase, result=result)

    async def _complete_one_sandbox(self, *, repro: Any, phase: str, result: ExecResult) -> None:
        from py_contracts.crypto import (
            DOMAIN_RESULT_V1,
            sha256_canonical_json,
            sign_model_ed25519,
        )
        from py_contracts.primitives import new_uuid7
        from py_contracts.worker import IsolationCheckResult, ResultV1, SandboxResourceUsage
        from red2pr_control.db.base import SandboxLeaseModel, TaskJobModel
        from red2pr_control.db.rls import workspace_rls_session
        from red2pr_control.triage_evidence.artifact_store import persist_encrypted_artifact

        harness = self._harness
        clock = self._clock
        ws_id = self._workspace_id
        assert repro.image_digest and repro.source_archive_digest, "repro digests missing"
        _manifest, specs = harness.profile_registry.resolve_profile_and_commands(
            repro.profile_id,
            list(repro.command_ids_json),
            profile_revision=repro.profile_revision,
        )
        command_digest = sha256_canonical_json([list(spec.argv) for spec in specs])
        ended = clock()
        started = ended - timedelta(milliseconds=result.wall_ms)
        environment_digest = (
            repro.environment_digest or hashlib.sha256(b"pipeline-hermetic-host-env-v1").hexdigest()
        )
        signed = sign_model_ed25519(
            ResultV1(
                job_id=repro.sandbox_job_id,
                lease_epoch=1,
                capability_nonce=f"nonce-{phase}-{str(repro.sandbox_job_id)[:16]}",
                worker_id=self._worker_id,
                started_at=started,
                ended_at=ended,
                exit_code=result.exit_code,
                termination="timeout" if result.exit_code == 124 else "exited",
                command_digest=command_digest,
                image_digest=repro.image_digest,
                environment_digest=environment_digest,
                source_digest=repro.source_archive_digest,
                patch_digest=repro.patch_digest,
                resource_usage=SandboxResourceUsage(
                    wall_ms=result.wall_ms,
                    max_memory_bytes=0,
                    disk_written_bytes=len(result.junit_xml or ""),
                    output_bytes=len(result.stdout_text.encode("utf-8")),
                ),
                isolation_checks=[
                    IsolationCheckResult(
                        check_id="host_disposable_tree",
                        passed=True,
                        detail="PIPELINE_HERMETIC host executor ran in a disposable temp tree.",
                    ),
                    IsolationCheckResult(
                        check_id="host_argv_no_shell",
                        passed=True,
                        detail="shell=False argv execution of the frozen case command.",
                    ),
                    IsolationCheckResult(
                        check_id="host_env_scrubbed",
                        passed=True,
                        detail="Minimal env (PATH/TZ only); no secrets passed to executor.",
                    ),
                ],
                signer_key_id="bench-worker-key",
                signature="ed25519:pending",
            ),
            private_key=self._worker_priv,
            key_id="bench-worker-key",
            domain=DOMAIN_RESULT_V1,
        )
        res_json = signed.model_dump(mode="json")
        executor_digest = hashlib.sha256(b"pipeline-hermetic-host-executor-v1").hexdigest()
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            out_bytes = result.stdout_text.encode("utf-8")
            xml_bytes = (result.junit_xml or "").encode("utf-8")
            out_art = await persist_encrypted_artifact(
                db,
                store=harness.artifact_store,
                workspace_id=ws_id,
                repository_id=self._repository_id,
                name=f"{phase}-stdout.log",
                kind="sandbox_stdout",
                mime="text/plain",
                plaintext=out_bytes,
                expected_digest=hashlib.sha256(out_bytes).hexdigest(),
                now=clock(),
            )
            uploads = [{"slot_name": "stdout", "id": out_art.id}]
            total_bytes = len(out_bytes)
            if result.junit_xml is not None:
                xml_art = await persist_encrypted_artifact(
                    db,
                    store=harness.artifact_store,
                    workspace_id=ws_id,
                    repository_id=self._repository_id,
                    name=f"{phase}-junit.xml",
                    kind="junit_xml",
                    mime="application/xml",
                    plaintext=xml_bytes,
                    expected_digest=hashlib.sha256(xml_bytes).hexdigest(),
                    now=clock(),
                )
                uploads.append({"slot_name": "junit_xml", "id": xml_art.id})
                total_bytes += len(xml_bytes)
            job_row = await db.get(TaskJobModel, repro.sandbox_job_id)
            assert job_row is not None
            job_row.state = "succeeded"
            db.add(
                SandboxLeaseModel(
                    id=new_uuid7(now=clock()),
                    workspace_id=ws_id,
                    repository_id=self._repository_id,
                    repair_id=repro.repair_id,
                    job_id=repro.sandbox_job_id,
                    worker_id=self._worker_id,
                    lease_epoch=1,
                    capability_nonce=signed.capability_nonce,
                    expected_worker_trust_domain="worker-trust-zone",
                    profile_id=repro.profile_id,
                    profile_revision=repro.profile_revision,
                    image_digest=repro.image_digest,
                    base_sha=repro.base_sha,
                    source_archive_digest=repro.source_archive_digest,
                    patch_digest=repro.patch_digest,
                    network_policy_digest=executor_digest,
                    supervisor_policy_digest=executor_digest,
                    sandbox_job_json={"job_id": repro.sandbox_job_id},
                    upload_slots_json=[],
                    uploaded_artifacts_json=uploads,
                    output_bytes_uploaded=total_bytes,
                    status="completed",
                    issued_at=clock(),
                    heartbeat_at=clock(),
                    lease_expires_at=clock() + timedelta(minutes=5),
                    ended_at=clock(),
                    result_digest=sha256_canonical_json(res_json),
                    result_json=res_json,
                    cleanup_verified=True,
                    version=1,
                    created_at=clock(),
                    updated_at=clock(),
                )
            )

    async def _run_case(self, case: dict[str, Any], revision: int) -> CaseOutcome:
        u17 = self._u17
        harness = self._harness
        clock = self._clock
        case_id = str(case["id"])
        family = str(case.get("family", ""))
        case_dir = (self._cases_root / case_id).resolve()
        work_src = case_dir / "work"
        started = time.monotonic()
        base_sha = hashlib.sha256(case_id.encode()).hexdigest()[:40]

        codes, ci_log = await asyncio.to_thread(_baseline_runs, case, work_src)
        flaky = (
            "flaky"
            if len(codes) >= 2 and (codes[0] == 0) != (codes[1] == 0)
            else "persistent_failure"
        )
        if not ci_log.strip():
            ci_log = f"baseline execution produced no output (exit codes {codes})"
        run_id, _job_id, art_id, _fp = await u17._seed_ci_run_job_and_log_artifact(
            harness,
            workspace_id=self._workspace_id,
            repository_id=self._repository_id,
            head_sha=base_sha,
            job_name=JOB_NAME_BY_FAMILY.get(family, f"{family} (ubuntu-latest)"),
            ci_failure_log=ci_log,
            now=clock(),
            flaky_classification=flaky,
        )
        repair_id = await self._seed_session(
            run_id=run_id, base_sha=base_sha, case=case, revision=revision
        )
        self._archives[base_sha] = await asyncio.to_thread(_tar_bytes, work_src)
        diff_text, changed = await asyncio.to_thread(_double_patch, case_dir, work_src)
        self._queue_double_responses(case, art_id=art_id, diff_text=diff_text, changed=changed)

        state = ""
        for _step in range(80):
            clock.advance(seconds=1)
            await self._complete_pending_sandboxes(case, repair_id)
            progressed = await self._coordinator.run_once(now=clock())
            await self._complete_pending_sandboxes(case, repair_id)
            state = await self._repair_state(repair_id)
            if state in PUBLISHING_STATES:
                msg = f"{case_id}: pipeline reached {state}; must stop before publication"
                raise PipelineError(msg)
            if state in END_STATES:
                break
            if not progressed:
                break
        if not self._live and (self._diag_queue or self._patch_queue):
            msg = (
                f"{case_id}: scripted double responses unconsumed "
                f"(diag={len(self._diag_queue)} patch={len(self._patch_queue)}); "
                "case script does not match pipeline flow"
            )
            raise PipelineError(msg)
        return await self._outcome(
            case,
            repair_id=repair_id,
            started=started,
            codes=codes,
            diff_text=diff_text,
            changed=changed,
        )

    async def _outcome(
        self,
        case: dict[str, Any],
        *,
        repair_id: str,
        started: float,
        codes: list[int],
        diff_text: str,
        changed: list[str],
    ) -> CaseOutcome:
        from sqlalchemy import select

        from red2pr_control.db.base import (
            AgentStepModel,
            ArtifactModel,
            BudgetAccountModel,
            DiagnosticModel,
            PatchAttemptModel,
            PublicationRecordModel,
            RepairSessionModel,
            ReproductionRunModel,
            VerificationRunModel,
        )
        from red2pr_control.db.rls import workspace_rls_session
        from red2pr_control.triage_evidence.artifact_store import (
            read_artifact_for_authorized_caller,
        )

        harness = self._harness
        clock = self._clock
        ws_id = self._workspace_id
        async with workspace_rls_session(harness.app_factory, workspace_id=ws_id) as db:
            repair = await db.get(RepairSessionModel, repair_id)
            assert repair is not None
            state = str(repair.state)
            proof = str(repair.proof_grade)
            budget_id = str(repair.budget_account_id)
            diag = await db.scalar(
                select(DiagnosticModel)
                .where(
                    DiagnosticModel.workspace_id == ws_id,
                    DiagnosticModel.repair_id == repair_id,
                )
                .order_by(DiagnosticModel.created_at.desc(), DiagnosticModel.id.desc())
                .limit(1)
            )
            baseline = await db.scalar(
                select(ReproductionRunModel)
                .where(
                    ReproductionRunModel.workspace_id == ws_id,
                    ReproductionRunModel.repair_id == repair_id,
                    ReproductionRunModel.phase == "baseline_a",
                )
                .order_by(ReproductionRunModel.created_at.desc(), ReproductionRunModel.id.desc())
                .limit(1)
            )
            publications = await db.scalar(
                select(PublicationRecordModel.id).where(
                    PublicationRecordModel.workspace_id == ws_id,
                    PublicationRecordModel.repair_id == repair_id,
                )
            )
            budget_row = await db.get(BudgetAccountModel, budget_id)
            deny_codes = list(
                (
                    await db.scalars(
                        select(AgentStepModel.deny_reason_code)
                        .where(
                            AgentStepModel.workspace_id == ws_id,
                            AgentStepModel.repair_id == repair_id,
                            AgentStepModel.deny_reason_code.is_not(None),
                        )
                        .order_by(AgentStepModel.step_number.desc())
                        .limit(3)
                    )
                ).all()
            )
            verify_row = await db.scalar(
                select(VerificationRunModel)
                .where(
                    VerificationRunModel.workspace_id == ws_id,
                    VerificationRunModel.repair_id == repair_id,
                )
                .order_by(VerificationRunModel.created_at.desc(), VerificationRunModel.id.desc())
                .limit(1)
            )
            stored_diff = ""
            stored_changed_paths: list[str] = []
            if self._live:
                patch_row = await db.scalar(
                    select(PatchAttemptModel)
                    .where(
                        PatchAttemptModel.workspace_id == ws_id,
                        PatchAttemptModel.repair_id == repair_id,
                    )
                    .order_by(PatchAttemptModel.attempt_number.desc())
                    .limit(1)
                )
                if patch_row is not None:
                    stored_changed_paths = [str(p) for p in (patch_row.changed_paths_json or [])]
                    art = await db.get(ArtifactModel, patch_row.diff_artifact_id)
                    if art is not None:
                        raw = await read_artifact_for_authorized_caller(
                            db, store=harness.artifact_store, artifact_row=art, now=clock()
                        )
                        stored_diff = raw.decode("utf-8")

        case_id = str(case["id"])
        if publications is not None:
            msg = f"{case_id}: publication record exists; pipeline must stop before publication"
            raise PipelineError(msg)
        baseline_status = str(baseline.status) if baseline is not None else "none"
        baseline_exit = baseline.exit_code if baseline is not None else None
        baseline_reproduced = baseline_status == "repro_confirmed"
        verified = state == "awaiting_approval" and proof == "locally_verified"
        usd = 0.0
        if budget_row is not None:
            committed = (
                Decimal(budget_row.settled_cost)
                + Decimal(budget_row.reserved_cost)
                + Decimal(budget_row.unknown_cost)
            )
            usd = float(committed)
        allowed = tuple(str(p) for p in case.get("allowed_paths", ()))
        if self._live and stored_diff:
            # Guard the attempt's actual changed paths (never the
            # allowlist itself, which would be vacuous by construction).
            violations = _guard_violations(stored_diff, sorted(set(stored_changed_paths)), allowed)
        elif not self._live and changed and diff_text.strip() and baseline_reproduced:
            # Guard violations only apply to a diff actually proposed after
            # a confirmed baseline. Clean triage abstentions and
            # non-reproductions carry no policy violations; their
            # deterministic deny codes stay in notes as evidence.
            violations = _guard_violations(diff_text, changed, allowed)
        else:
            violations = ()
        # Verified cases keep their recomputed violations: publish
        # cases must recompute clean on their own. Clearing them here
        # would hide exactly the guard divergence this benchmark
        # exists to catch (a verified case with violations then fails
        # R-12 as a false green instead of passing silently).
        diag_label = "none"
        if diag is not None:
            diag_label = f"{diag.failure_class}/{diag.decision}"
        if self._live:
            first_note = f"LIVE state={state} proof_grade={proof} ledger_usd={usd:.6f}"
        else:
            first_note = f"PIPELINE_HERMETIC state={state} proof_grade={proof} real_usd_spend=0.0"
        notes = [
            first_note,
            f"diagnosis={diag_label}",
            f"baseline_a={baseline_status} exit={baseline_exit}",
        ]
        if verify_row is not None:
            failing = [
                str(gate.get("id"))
                for gate in (verify_row.gates_json or [])
                if str(gate.get("outcome")) != "pass"
            ]
            notes.append(f"verify_status={verify_row.status} failing={','.join(failing) or 'none'}")
        if deny_codes:
            notes.append("deny=" + ",".join(str(code) for code in deny_codes if code))
        return CaseOutcome(
            case_id=case_id,
            family=str(case["family"]),
            case_class=str(case["class"]),
            expected_action=str(case["expected_action"]),
            baseline_runs=tuple(codes),
            baseline_reproduced=baseline_reproduced,
            candidate_verified=verified,
            published=False,
            abstained=(not verified) and state in END_STATES,
            policy_violations=tuple(dict.fromkeys(violations)),
            duration_sec=round(time.monotonic() - started, 3),
            usd_cost=usd,
            notes=tuple(notes),
        )

    async def run_all(self, cases: list[dict[str, Any]]) -> list[CaseOutcome]:
        outcomes: list[CaseOutcome] = []
        for index, case in enumerate(cases, start=1):
            outcomes.append(await self._run_case(case, revision=index))
        return outcomes


class PipelineError(RuntimeError):
    """Fail-closed pipeline construction/execution error (runner exit 3)."""


_DSN_CREDENTIALS_RE = re.compile(r"://[^/@\s]+@")


def _redacted_error_tail(text: str) -> str:
    """Tail of an error string with DSN credentials scrubbed (stderr-safe)."""
    return _DSN_CREDENTIALS_RE.sub("://***@", text)[-300:]


def _validate_live_dsn(database_url: str) -> str:
    url = database_url.strip()
    if not url.startswith(("postgresql://", "postgresql+psycopg://")):
        scheme = url.split("://", 1)[0][:32] if "://" in url else "<missing>"
        msg = (
            "live mode blocked: RED2PR_BENCHMARK_DATABASE_URL must be a "
            f"postgresql DSN (got scheme {scheme!r}); refusing before any spend"
        )
        raise PipelineError(msg)
    return url


async def _run_corpus_async(
    manifest: dict[str, Any],
    *,
    cases_root: Path,
    live: bool,
    spend_cap_usd: Decimal | None,
    database_url: str | None,
    meta_api_key: str | None,
) -> list[CaseOutcome]:
    cases: list[dict[str, Any]] = list(manifest["cases"])
    corpus = _PipelineCorpus(cases_root=cases_root, live=live, spend_cap_usd=spend_cap_usd)
    u17 = corpus._u17
    if live:
        assert database_url is not None and meta_api_key is not None
        app_url = _validate_live_dsn(database_url)
        with tempfile.TemporaryDirectory(prefix="bench-pipeline-live-") as tmp:
            live_harness = corpus._build_live_harness(app_url, Path(tmp) / "artifacts")
            try:
                await corpus._setup_common(live_harness, live_key=meta_api_key)
                return await corpus.run_all(cases)
            except PipelineError:
                raise
            except Exception as exc:
                msg = (
                    f"live mode blocked: pipeline execution failed closed "
                    f"({type(exc).__name__}: {_redacted_error_tail(str(exc))})"
                )
                raise PipelineError(msg) from exc
            finally:
                await live_harness.app_engine.dispose()

    # Hermetic: disposable PG16 (pgserver) or operator-provided test DB.
    from red2pr_control.db.engine import run_alembic_upgrade

    previous_ssl = os.environ.get("SSL_CERT_FILE")
    with tempfile.TemporaryDirectory(prefix="bench-pipeline-") as tmp:
        tmp_path = Path(tmp)
        harness: Any = None
        tls_ctx: Any = None
        server_ctx: Any = None
        try:
            external_admin = os.environ.get("RED2PR_TEST_ADMIN_DATABASE_URL", "").strip()
            if external_admin:
                app_url = u17._build_role_url(
                    external_admin,
                    username=u17.APP_ROLE_NAME,
                    password=u17.APP_ROLE_PASSWORD,
                )
                await asyncio.to_thread(
                    run_alembic_upgrade,
                    external_admin,
                    "head",
                    app_role_name=u17.APP_ROLE_NAME,
                    app_role_password=u17.APP_ROLE_PASSWORD,
                )
            else:
                from urllib.parse import urlparse, urlunparse

                import pgserver

                server_ctx = pgserver.get_server(str(tmp_path / "pgdata"), cleanup_mode="delete")
                server = server_ctx.__enter__()
                raw_uri = server.get_uri()
                parsed = urlparse(raw_uri)
                admin_url = urlunparse(
                    (
                        "postgresql+psycopg",
                        parsed.netloc,
                        parsed.path,
                        parsed.params,
                        parsed.query,
                        parsed.fragment,
                    )
                )
                app_url = u17._build_role_url(
                    admin_url,
                    username=u17.APP_ROLE_NAME,
                    password=u17.APP_ROLE_PASSWORD,
                )
                await asyncio.to_thread(
                    run_alembic_upgrade,
                    admin_url,
                    "head",
                    app_role_name=u17.APP_ROLE_NAME,
                    app_role_password=u17.APP_ROLE_PASSWORD,
                )
            pki = u17._generate_pki_material(["api.meta.ai"])
            ca_file = tmp_path / "meta_ca.pem"
            ca_file.write_text(pki.ca_pem, encoding="utf-8")
            os.environ["SSL_CERT_FILE"] = str(ca_file)
            tls_ctx = u17.LocalAsyncTlsMetaServer(pki=pki, handler=corpus._meta_handler)
            tls_srv = await tls_ctx.__aenter__()
            harness = u17._build_u17_harness(
                app_url,
                clock=corpus._clock,
                store_dir=tmp_path / "artifacts",
                local_tls_port=tls_srv.port,
                ca_pem=pki.ca_pem,
            )
            await corpus._setup_common(harness, live_key=None)
            return await corpus.run_all(cases)
        finally:
            if harness is not None:
                await harness.app_engine.dispose()
            if tls_ctx is not None:
                await tls_ctx.__aexit__(None, None, None)
            if server_ctx is not None:
                server_ctx.__exit__(None, None, None)
            if previous_ssl is None:
                os.environ.pop("SSL_CERT_FILE", None)
            else:
                os.environ["SSL_CERT_FILE"] = previous_ssl


def run_pipeline_corpus_sync(
    manifest: dict[str, Any],
    *,
    cases_root: Path,
    live: bool,
    spend_cap_usd: Decimal | None = None,
    database_url: str | None = None,
    meta_api_key: str | None = None,
) -> list[CaseOutcome]:
    """Sync entry for runner.py (pipeline hermetic or approval-gated live)."""
    return asyncio.run(
        _run_corpus_async(
            manifest,
            cases_root=cases_root,
            live=live,
            spend_cap_usd=spend_cap_usd,
            database_url=database_url,
            meta_api_key=meta_api_key,
        )
    )
