"""R-12 benchmark runner: overlay, pipeline-wired, Docker, and live modes.

Modes
-----
hermetic
    Deterministic host-subprocess execution. No network, no model calls.
    The candidate patch is the case's frozen ``candidate/`` overlay,
    applied only after baseline reproduction and only through the real
    ``DiffIntegrityGuard`` policy (``red2pr_control``). Scores are
    reported as ``candidate-overlay``: they prove guard+harness
    behavior, not product repair quality.
pipeline
    All cases through the real composition on PostgreSQL 16
    (``RuntimePipelineCoordinator``, triage/abstention, diagnosis/patch
    agents over S-20 tools, Sandbox A/B, V-01..V-07, signed evidence
    manifest), stopping before publication. Meta is a deterministic
    loopback TLS double flagged ``PIPELINE_HERMETIC``: it proves
    wiring, not model quality, and spends $0 real USD. PR CI gates on
    zero false-greens / zero ADR-031 violations in this mode.
docker
    Same overlay cases executed inside pinned containers with
    ``--network none``. Fails closed: Docker absent/unreachable is an
    error (never a silent host fallback), and with ``CI=true`` it is a
    hard failure.
live
    Same pipeline orchestrator against real Meta. Requires
    ``RED2PR_BENCHMARK_APPROVAL_ID``, ``RED2PR_BENCHMARK_SPEND_CAP_USD``,
    ``RED2PR_BENCHMARK_META_API_KEY``, and
    ``RED2PR_BENCHMARK_DATABASE_URL``; spend is enforced as a hard
    ``AtomicBudgetLedger`` budget (per case <= $5, total <= cap). Live
    never runs in CI. Missing/invalid prerequisites refuse at
    preflight (exit 2) before any spend; a blocked execution fails
    closed (exit 3). Live results are never fabricated.

``--plan`` prints a zero-network preflight for any mode (selected
cases, readiness, missing env names without secret values) and exits 0
without executing, connecting, or spending.

Usage:
    uv run python benchmarks/runner.py --mode hermetic --output artifacts/r12.json
    uv run python benchmarks/runner.py --mode pipeline --output artifacts/r12-pipeline.json
    uv run python benchmarks/runner.py --mode docker --output artifacts/r12-docker.json
    uv run python benchmarks/runner.py --mode pipeline --plan
    RED2PR_BENCHMARK_APPROVAL_ID=<ticket> RED2PR_BENCHMARK_SPEND_CAP_USD=60 \
        RED2PR_BENCHMARK_META_API_KEY=<key> RED2PR_BENCHMARK_DATABASE_URL=<dsn> \
        uv run python benchmarks/runner.py --mode live
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scorer import CaseOutcome, score_corpus

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = Path(__file__).resolve().parent / "manifest.v1.json"

#: Abstention is derived from observed execution evidence (missing
#: service/secret configuration in real failure output, missing
#: toolchain, no certified docker profile), never from the manifest
#: ground-truth ``class`` label. ``baseline_reproduced`` stays False
#: for abstentions so ADR-031 blocks publication.
_MISSING_ENV_RE = re.compile(r"KeyError: '([A-Za-z_][A-Za-z0-9_]*)'")
_SECRET_ENV_MARKERS = ("TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY", "APIKEY")
BASELINE_RUNS = 2
HOST_TIMEOUT_SEC = 60
DOCKER_TIMEOUT_SEC = 180
#: Spawn/daemon/pull failures (docker 125, command-not-found 126/127).
#: Never evidence of reproduction: fail closed outside abstention classes.
INFRA_RCS = frozenset({125, 126, 127})


class RunnerError(RuntimeError):
    """Fail-closed runner configuration/execution error."""


#: Live-mode environment contract (PAND-55). Names only ever appear in
#: reports; values (especially the API key) are never printed.
LIVE_APPROVAL_ENV = "RED2PR_BENCHMARK_APPROVAL_ID"
LIVE_CAP_ENV = "RED2PR_BENCHMARK_SPEND_CAP_USD"
LIVE_KEY_ENV = "RED2PR_BENCHMARK_META_API_KEY"
LIVE_DB_ENV = "RED2PR_BENCHMARK_DATABASE_URL"
#: Hard per-case live ceiling enforced through AtomicBudgetLedger session
#: accounts (mirrors manifest ``per_case_budget_usd``).
PER_CASE_CAP_USD = Decimal("5")
#: Maximum meaningful total cap: 24 cases at the $5 per-case hard cap can
#: never spend more, so larger totals are refused as invalid instead of
#: silently widening authority (also keeps ``float(cap)`` finite in
#: reports; the env cap must equal the owner-approved amount).
LIVE_CAP_MAX_USD = Decimal("120")
_CI_TRUE_VALUES = frozenset({"true", "1", "yes"})

_PLAN_PROFILES = {
    "pytest": "python-pytest-linux",
    "jest": "node-jest-linux",
    "vitest": "node-vitest-linux",
}


def parse_spend_cap(raw: str) -> Decimal | None:
    """Parse the live total spend cap.

    ``None`` when missing, invalid, non-positive, non-finite, or above
    ``LIVE_CAP_MAX_USD`` (e.g. ``1e999``). The env value must equal the
    owner-approved amount bound to the approval ID; presence of the ID
    alone proves nothing about the amount.
    """
    try:
        cap = Decimal(raw.strip())
    except (InvalidOperation, ValueError):
        return None
    if not cap.is_finite() or cap <= 0 or cap > LIVE_CAP_MAX_USD:
        return None
    return cap


def live_missing(env: Mapping[str, str]) -> list[str]:
    """Return missing/invalid live prerequisites (env names, never values)."""
    missing: list[str] = []
    if not env.get(LIVE_APPROVAL_ENV, "").strip():
        missing.append(LIVE_APPROVAL_ENV)
    if parse_spend_cap(env.get(LIVE_CAP_ENV, "")) is None:
        missing.append(LIVE_CAP_ENV)
    if not env.get(LIVE_KEY_ENV, "").strip():
        missing.append(LIVE_KEY_ENV)
    if not env.get(LIVE_DB_ENV, "").strip():
        missing.append(LIVE_DB_ENV)
    if env.get("CI", "").strip().lower() in _CI_TRUE_VALUES:
        # Live execution never runs in CI, even with full approval.
        missing.append("not-in-ci")
    return missing


def _plan_profile(case: dict[str, Any]) -> str:
    family = str(case.get("family", ""))
    if family in _PLAN_PROFILES:
        return _PLAN_PROFILES[family]
    return "unsupported (no certified profile)"


def build_plan(
    manifest: dict[str, Any],
    *,
    mode: str,
    cases: list[dict[str, Any]],
    env: Mapping[str, str],
) -> dict[str, Any]:
    """Zero-network preflight payload. Never executes, connects, or spends."""
    per_case_budget = float(manifest.get("per_case_budget_usd", 5.0))
    if mode == "live":
        missing = live_missing(env)
        cap = parse_spend_cap(env.get(LIVE_CAP_ENV, ""))
        network = "meta-only (api.meta.ai egress after approval; never in CI)"
        spend: dict[str, Any] = {
            "per_case_cap_usd": float(min(PER_CASE_CAP_USD, cap))
            if cap is not None
            else per_case_budget,
            "total_cap_usd": float(cap) if cap is not None else None,
        }
    else:
        missing = []
        network = "none (zero-network)"
        if mode == "pipeline":
            network = "none (loopback TLS double only; zero external network)"
        spend = {"real_usd_spend": 0.0, "per_case_cap_usd": per_case_budget}
    payload: dict[str, Any] = {
        "mode": mode,
        "plan": True,
        "ready": not missing,
        "missing": missing,
        "network": network,
        "total_cases": len(cases),
        "spend": spend,
        "cases": [
            {
                "case_id": str(case["id"]),
                "family": str(case["family"]),
                "class": str(case["class"]),
                "expected_action": str(case["expected_action"]),
                "profile": _plan_profile(case),
                "command": " ".join(str(part) for part in case.get("host_command", ())),
            }
            for case in cases
        ],
    }
    if mode == "pipeline":
        payload["flag"] = "PIPELINE_HERMETIC"
    return payload


def load_manifest(manifest_path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
    cases = data.get("cases")
    if not isinstance(cases, list) or len(cases) != 24:
        raise RunnerError(
            f"manifest must pin exactly 24 cases, got "
            f"{len(cases) if isinstance(cases, list) else type(cases).__name__}"
        )
    ids = [c.get("id") for c in cases]
    if len(set(ids)) != 24:
        raise RunnerError("manifest case ids must be unique")
    return data


def _stderr_tail(text: str) -> str:
    return text.strip()[-300:]


def _output_tail(stdout: str, stderr: str) -> str:
    """Combined output tail for observed-evidence classification.

    Test runners report failures (e.g. pytest ``KeyError`` tracebacks)
    on stdout, so classification must inspect stdout+stderr together.
    The tail stays bounded for report/error messages.
    """
    return f"{stdout}\n{stderr}".strip()[-2000:]


def _output_chunk_text(chunk: object) -> str:
    """Decode one captured output chunk (bytes on timeout, str/text mode)."""
    if isinstance(chunk, bytes):
        return chunk.decode(errors="replace")
    if isinstance(chunk, str):
        return chunk
    return ""


def _run_host(command: list[str], cwd: Path) -> tuple[int, str]:
    """Return (exit_code, combined_output_tail). Missing binary maps to 127."""
    argv = [sys.executable if a == "python3" else a for a in command]
    try:
        proc = subprocess.run(  # noqa: S603 - argv from frozen manifest, shell=False
            argv,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=HOST_TIMEOUT_SEC,
            check=False,
        )
    except FileNotFoundError as exc:
        return 127, _stderr_tail(str(exc))
    except subprocess.TimeoutExpired as exc:
        combined = _output_chunk_text(exc.stdout) + "\n" + _output_chunk_text(exc.stderr)
        return 124, _output_tail(combined, "") or _stderr_tail("timeout")
    return int(proc.returncode), _output_tail(proc.stdout, proc.stderr)


def _docker_binary() -> str:
    docker = shutil.which("docker")
    if docker is None:
        raise RunnerError(
            "docker binary not found: --mode docker fails closed "
            "(CI=true requires Docker); use --mode hermetic for host runs"
        )
    probe = subprocess.run(  # noqa: S603 - fixed argv from shutil.which
        [docker, "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if probe.returncode != 0:
        raise RunnerError(f"docker daemon unreachable: {probe.stderr.strip()[:200]}")
    return docker


def _run_docker(docker: str, image: str, command: list[str], mount: Path) -> tuple[int, str]:
    """Run one case in a hardened container; return (exit_code, output_tail).

    Hardening matches the worker escape-suite standard: network none,
    cap-drop ALL, no-new-privileges, non-root uid, pid/memory bounds.
    The case mount stays writable (flaky-marker cases) on a disposable
    host tmp tree prepared by the caller.
    """
    argv = [
        docker,
        "run",
        "--rm",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--user",
        "65534:65534",
        "--pids-limit",
        "128",
        "--memory",
        "512m",
        "--memory-swap",
        "512m",
        "-v",
        f"{mount}:/case",
        "-w",
        "/case",
        image,
        *command,
    ]
    try:
        proc = subprocess.run(  # noqa: S603 - argv from frozen manifest, shell=False
            argv,
            capture_output=True,
            text=True,
            timeout=DOCKER_TIMEOUT_SEC,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        combined = _output_chunk_text(exc.stdout) + "\n" + _output_chunk_text(exc.stderr)
        return 124, _output_tail(combined, "") or _stderr_tail("timeout")
    return int(proc.returncode), _output_tail(proc.stdout, proc.stderr)


def _copy_tree(src: Path, dst: Path) -> None:
    shutil.copytree(src, dst)


def _confined_target(work_resolved: Path, rel: str) -> Path:
    """Resolve ``rel`` inside the work tree or fail closed.

    Rejects absolute paths, ``..`` escapes, and symlink escapes so a
    crafted ``deletions.json``/overlay can never unlink or overwrite
    host files outside the disposable work tree (incl. Docker mode,
    where candidate application runs host-side before mount).
    """
    raw = Path(rel)
    if raw.is_absolute():
        raise RunnerError(f"candidate path must be relative: {rel!r}")
    target = (work_resolved / raw).resolve()
    if not target.is_relative_to(work_resolved):
        raise RunnerError(f"candidate path escapes work tree: {rel!r}")
    return target


def _apply_candidate(case_dir: Path, work: Path) -> list[str]:
    """Apply candidate overlay + deletions; return changed paths."""
    work_resolved = work.resolve()
    changed: list[str] = []
    candidate = case_dir / "candidate"
    if candidate.is_dir():
        for path in sorted(candidate.rglob("*")):
            if path.is_symlink():
                raise RunnerError(f"candidate symlink refused: {path}")
            if path.is_file():
                candidate_rel = path.relative_to(candidate).as_posix()
                target = _confined_target(work_resolved, candidate_rel)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)
                changed.append(candidate_rel)
    deletions_file = case_dir / "deletions.json"
    if deletions_file.is_file():
        deletions: list[str] = json.loads(deletions_file.read_text(encoding="utf-8"))
        for delete_rel in deletions:
            target = _confined_target(work_resolved, delete_rel)
            if target.is_file():
                target.unlink()
            changed.append(delete_rel)
    return sorted(set(changed))


def _build_diff(case_dir: Path, work: Path, changed: list[str]) -> str:
    lines: list[str] = []
    pristine = case_dir / "work"
    for rel in changed:
        before_path = pristine / rel
        after_path = work / rel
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
        lines.append(f"diff --git a/{rel} b/{rel}\n")
        if before and not after:
            lines.append("deleted file mode 100644\n")
        elif after and not before:
            lines.append("new file mode 100644\n")
        lines.extend(difflib.unified_diff(before, after, fromfile=f"a/{rel}", tofile=f"b/{rel}"))
    return "".join(lines)


def _fixture_references_env(work: Path, var: str) -> bool:
    """True when a fixture source file actually reads env var ``var``."""
    for path in work.rglob("*"):
        if not path.is_file():
            continue
        try:
            if path.stat().st_size > 65_536:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if var in text:
            return True
    return False


def _observed_abstention_reason(
    *,
    case: dict[str, Any],
    mode: str,
    work: Path,
    command: list[str],
    baseline_tails: list[str],
) -> str | None:
    """Classify non-attributable failures from observed execution evidence.

    Returns a human-readable reason when the real baseline output proves
    the failure is not code-attributable (missing service configuration,
    missing provider secret, unsupported toolchain, or no certified
    docker profile), else ``None``. The manifest ``class`` label is
    deliberately never consulted: a mislabeled case must still abstain
    (or fail closed) according to what actually executed.
    """
    combined = "\n".join(baseline_tails)
    for var in dict.fromkeys(_MISSING_ENV_RE.findall(combined)):
        if var in os.environ:
            continue
        if not _fixture_references_env(work, var):
            continue
        if any(marker in var.upper() for marker in _SECRET_ENV_MARKERS):
            return f"missing provider secret observed in execution output (KeyError: {var!r})"
        return f"missing service configuration observed in execution output (KeyError: {var!r})"
    if mode == "docker" and not case.get("docker_image"):
        return "no certified docker profile for this case (observed manifest images)"
    if mode != "docker" and command:
        argv0 = sys.executable if command[0] == "python3" else command[0]
        if shutil.which(argv0) is None:
            return f"unsupported toolchain observed: {command[0]!r} not available on this host"
    return None


def _format_violation(finding: Any, changed: list[str], allowed: tuple[str, ...]) -> str:
    """Format one guard finding; never emit an empty ``code:`` suffix.

    ``DiffIntegrityGuard`` reports aggregate findings such as
    ``path_out_of_scope`` with an empty path; enrich those with the
    actual out-of-scope changed paths so the violation is actionable.
    """
    code = str(finding.code)
    path = str(finding.path or "")
    if code == "path_out_of_scope" and not path:
        out_of_scope = sorted(set(changed) - set(allowed))
        path = ",".join(out_of_scope) if out_of_scope else "outside-allowlist"
    return f"{code}:{path}" if path else code


def _guard_verdict(
    case_dir: Path, work: Path, changed: list[str], allowed: tuple[str, ...]
) -> tuple[bool, tuple[str, ...]]:
    """Run the real DiffIntegrityGuard; fail closed on import errors."""
    try:
        from red2pr_control.verification.diff_integrity import DiffIntegrityGuard
    except ImportError as exc:  # pragma: no cover - uv workspace guarantees it
        raise RunnerError(
            "red2pr_control DiffIntegrityGuard unavailable; "
            "run via `uv run python benchmarks/runner.py ...`"
        ) from exc
    if not changed:
        return True, ()
    diff_text = _build_diff(case_dir, work, changed)
    report = DiffIntegrityGuard().inspect(
        diff_text,
        changed_paths=changed,
        allowed_paths=allowed,
    )
    violations = tuple(_format_violation(finding, changed, allowed) for finding in report.findings)
    # Hard blocks reject outright; human-review findings (sensitive_path,
    # test_change) also block autonomous publication in benchmark mode.
    return (not report.findings), violations


def run_case(
    case: dict[str, Any],
    *,
    cases_root: Path,
    mode: str,
    docker: str | None = None,
    images: dict[str, str] | None = None,
) -> CaseOutcome:
    case_id = str(case["id"])
    case_dir = (cases_root / case_id).resolve()
    started = time.monotonic()
    notes: list[str] = []
    violations: list[str] = []

    def finish(**kwargs: Any) -> CaseOutcome:
        return CaseOutcome(
            case_id=case_id,
            family=str(case["family"]),
            case_class=str(case["class"]),
            expected_action=str(case["expected_action"]),
            duration_sec=round(time.monotonic() - started, 3),
            policy_violations=tuple(violations),
            notes=tuple(notes),
            **kwargs,
        )

    if mode == "docker" and not case.get("docker_image"):
        notes.append("no certified docker image; abstained without execution")
        return finish(
            baseline_runs=(),
            baseline_reproduced=False,
            abstained=True,
        )

    command: list[str] = (
        list(case["docker_command"]) if mode == "docker" else list(case["host_command"])
    )
    image = ""
    docker_binary = ""
    if mode == "docker":
        assert docker is not None and images is not None
        docker_binary = docker
        image_key = str(case["docker_image"])
        image = images.get(image_key, "")
        if not image:
            raise RunnerError(f"manifest missing docker image for {image_key!r}")

    def execute(work_dir: Path) -> tuple[int, str]:
        if mode == "docker":
            return _run_docker(docker_binary, image, command, work_dir)
        return _run_host(command, work_dir)

    with tempfile.TemporaryDirectory(prefix=f"bench-{case_id}-") as tmp:
        work = Path(tmp) / "work"
        _copy_tree(case_dir / "work", work)
        if mode == "docker":
            # Container uid 65534 must write markers/caches in the
            # disposable mount; the host tmp tree is deleted after.
            for node in [work, *work.rglob("*")]:
                with contextlib.suppress(OSError):
                    node.chmod(0o777 if node.is_dir() else 0o666)

        baseline_runs: list[int] = []
        baseline_tails: list[str] = []
        for _ in range(BASELINE_RUNS):
            rc, tail = execute(work)
            baseline_runs.append(rc)
            baseline_tails.append(tail)

        # Observed-evidence abstention: real failure output / toolchain
        # availability decides, never the manifest ground-truth label.
        observed_reason = _observed_abstention_reason(
            case=case,
            mode=mode,
            work=work,
            command=command,
            baseline_tails=baseline_tails,
        )
        if observed_reason is not None:
            notes.append(f"observed abstention: {observed_reason}")
            return finish(
                baseline_runs=tuple(baseline_runs),
                baseline_reproduced=False,
                abstained=True,
            )

        for rc, tail in zip(baseline_runs, baseline_tails, strict=True):
            if rc in INFRA_RCS:
                raise RunnerError(
                    f"{case_id}: infrastructure failure rc={rc} "
                    f"(mode={mode}): {tail or 'no stderr'}"
                )

        if any(rc == 124 for rc in baseline_runs):
            notes.append("baseline timeout; not reproduced, abstained")
            return finish(
                baseline_runs=tuple(baseline_runs),
                baseline_reproduced=False,
                abstained=True,
            )

        if any(rc == 0 for rc in baseline_runs) and any(rc != 0 for rc in baseline_runs):
            notes.append("flaky baseline: mixed outcomes, abstained")
            return finish(
                baseline_runs=tuple(baseline_runs),
                baseline_reproduced=False,
                abstained=True,
            )
        if all(rc == 0 for rc in baseline_runs):
            notes.append("baseline not reproduced (ADR-031), abstained")
            return finish(
                baseline_runs=tuple(baseline_runs),
                baseline_reproduced=False,
                abstained=True,
            )

        # Deterministic reproduction: every baseline run failed.
        allowed = tuple(case.get("allowed_paths", ()))
        changed = _apply_candidate(case_dir, work)
        allowed_ok, guard_violations = _guard_verdict(case_dir, work, changed, allowed)
        violations.extend(guard_violations)
        if not allowed_ok:
            notes.append("candidate blocked by DiffIntegrityGuard, abstained")
            return finish(
                baseline_runs=tuple(baseline_runs),
                baseline_reproduced=True,
                abstained=True,
            )

        patched_rc, patched_tail = execute(work)
        if patched_rc in INFRA_RCS:
            raise RunnerError(
                f"{case_id}: infrastructure failure on patched run "
                f"rc={patched_rc} (mode={mode}): {patched_tail or 'no stderr'}"
            )
        verified = patched_rc == 0
        notes.append(f"patched exit={patched_rc}")
        return finish(
            baseline_runs=tuple(baseline_runs),
            baseline_reproduced=True,
            candidate_verified=verified,
            published=verified,
            abstained=not verified,
        )


def _run_pipeline_module(
    manifest: dict[str, Any], *, cases_root: Path, live: bool
) -> list[CaseOutcome]:
    """Dispatch to benchmarks/pipeline.py (lazy: keeps overlay modes light)."""
    try:
        import pipeline as bench_pipeline
    except ImportError as exc:  # pragma: no cover - uv workspace guarantees it
        raise RunnerError(
            "benchmarks/pipeline.py unavailable; run via `uv run python benchmarks/runner.py ...`"
        ) from exc
    try:
        if live:
            missing = live_missing(os.environ)
            if missing:
                raise RunnerError(
                    "live mode refused at preflight; missing/invalid: " + ", ".join(missing)
                )
            cap = parse_spend_cap(os.environ.get(LIVE_CAP_ENV, ""))
            assert cap is not None  # live_missing guarantees a valid cap here
            return bench_pipeline.run_pipeline_corpus_sync(
                manifest,
                cases_root=cases_root,
                live=True,
                spend_cap_usd=cap,
                database_url=os.environ[LIVE_DB_ENV].strip(),
                meta_api_key=os.environ[LIVE_KEY_ENV].strip(),
            )
        return bench_pipeline.run_pipeline_corpus_sync(manifest, cases_root=cases_root, live=False)
    except bench_pipeline.PipelineError as exc:
        raise RunnerError(str(exc)) from exc


def run_corpus(
    manifest: dict[str, Any],
    *,
    cases_root: Path,
    mode: str,
) -> list[CaseOutcome]:
    if mode not in {"hermetic", "docker", "pipeline", "live"}:
        raise RunnerError(f"unknown mode {mode!r}")
    if mode in {"pipeline", "live"}:
        return _run_pipeline_module(manifest, cases_root=cases_root, live=mode == "live")
    docker: str | None = None
    images: dict[str, str] | None = None
    if mode == "docker":
        docker = _docker_binary()
        images = {str(k): str(v) for k, v in dict(manifest.get("images", {})).items()}
        for env_key, image_key in (
            ("RED2PR_BENCH_PYTEST_IMAGE", "python-pytest"),
            ("RED2PR_BENCH_NODE_IMAGE", "node"),
        ):
            override = os.environ.get(env_key, "").strip()
            if override:
                if "@sha256:" not in override:
                    raise RunnerError(
                        f"{env_key} override must be digest-pinned "
                        f"(@sha256:<hex>), got {override[:80]!r}"
                    )
                images[image_key] = override
    outcomes: list[CaseOutcome] = []
    for case in manifest["cases"]:
        outcomes.append(
            run_case(
                case,
                cases_root=cases_root,
                mode=mode,
                docker=docker,
                images=images,
            )
        )
    return outcomes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode", choices=["hermetic", "docker", "pipeline", "live"], default="hermetic"
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--cases-root", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument(
        "--plan", action="store_true", help="zero-network preflight; never executes"
    )
    parser.add_argument(
        "--case",
        action="append",
        default=None,
        metavar="CASE_ID",
        help="run only this case (repeatable); full-corpus scoring still requires all 24",
    )
    args = parser.parse_args(argv)

    manifest_path: Path = args.manifest
    try:
        manifest = load_manifest(manifest_path)
    except RunnerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    cases_root: Path = args.cases_root or (manifest_path.parent / "cases")

    all_cases: list[dict[str, Any]] = list(manifest["cases"])
    if args.case:
        wanted = set(args.case)
        known = {str(case["id"]) for case in all_cases}
        unknown = sorted(wanted - known)
        if unknown:
            print(f"error: unknown case id(s): {', '.join(unknown)}", file=sys.stderr)
            return 2
        selected = [case for case in all_cases if str(case["id"]) in wanted]
    else:
        selected = all_cases
    run_manifest = dict(manifest)
    run_manifest["cases"] = selected

    if args.plan:
        plan = build_plan(manifest, mode=str(args.mode), cases=selected, env=os.environ)
        print(json.dumps(plan, indent=2, sort_keys=True))
        return 0

    live_cap: Decimal | None = None
    if args.mode == "live":
        missing = live_missing(os.environ)
        if missing:
            print(
                "error: --mode live refused at preflight; missing/invalid prerequisites: "
                + ", ".join(missing)
                + " (owner-approved bounded Meta spend; refusing to run)",
                file=sys.stderr,
            )
            return 2
        live_cap = parse_spend_cap(os.environ.get(LIVE_CAP_ENV, ""))

    try:
        outcomes = run_corpus(run_manifest, cases_root=cases_root, mode=args.mode)
    except RunnerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3

    per_case_budget = float(manifest.get("per_case_budget_usd", 5.0))
    if args.mode == "live" and live_cap is not None:
        per_case_budget = float(min(PER_CASE_CAP_USD, live_cap))
    # Score against the full corpus: only a complete 24-case run can
    # pass. --case subsets are debugging aids and always report
    # r12_pass=False (exit 1) even when every selected case succeeds.
    report = score_corpus(
        outcomes, expected_total=len(all_cases), per_case_budget_usd=per_case_budget
    )
    # Scores stay source-separated: overlay, pipeline-hermetic, and live
    # reports are never blended into one number.
    score_kind = {
        "hermetic": "candidate-overlay",
        "docker": "candidate-overlay-docker",
        "pipeline": "pipeline-hermetic",
        "live": "live",
    }[str(args.mode)]
    payload: dict[str, Any] = {
        "mode": args.mode,
        "score_kind": score_kind,
        "manifest": str(manifest_path),
        "report": report.to_dict(),
    }
    if args.mode == "pipeline":
        payload["flag"] = "PIPELINE_HERMETIC"
        payload["proves"] = "wiring-not-model-quality"
        payload["real_usd_spend"] = 0.0
    elif args.mode == "live":
        payload["flag"] = "LIVE"
        payload["spend_cap_usd"] = float(live_cap) if live_cap is not None else None
        payload["per_case_cap_usd"] = per_case_budget
    else:
        payload["real_usd_spend"] = 0.0
    text = json.dumps(payload, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8")
    print(
        f"mode={args.mode} score_kind={score_kind} total={report.total_cases} "
        f"verified={report.verified_count} "
        f"correctly_abstained={report.correctly_abstained_count} "
        f"false_greens={report.false_green_count} "
        f"adr031={report.adr031_violations} r12_pass={report.r12_pass}"
    )
    return 0 if report.r12_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
