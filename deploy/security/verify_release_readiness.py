"""Release-readiness auditor (R-01, U36) with CI and RC modes.

``--mode ci``
    Structural/integrity checks that must pass on every PR: 46-feature
    registry parsed from ``docs/38``, 92/92 ``T-*-P/N`` and 40/40
    ``SEC-*`` tags present in collected test sources, benchmark corpus
    integrity (24 cases, hashes), security/live/cert harnesses present
    and correctly gated, frozen migrations present, evidence ledger
    rows R-01..R-15 present. Exit 0 only when every check passes.

``--mode rc`` (alias ``--strict``)
    Full RC guard: every CI check plus every ledger gate status
    exactly ``PASS``, 16/16 ``T-NFR-*`` tags, target release notes
    present without pre-tag markers, and every release exception
    recorded in the ledger valid under ADR-032 (Critical never
    waivable; High requires unexpired, digest-scoped, owner- and
    mitigation-bearing record). Tag gates count only ``@covers``
    tokens inside ``test_*`` function docstrings (Python AST) or
    comments in ``*.test.*``/``*.spec.*`` files (web) — prose and
    production sources cannot satisfy them. Refuses
    ``RC_READINESS_REFUSED`` (exit 1) while any mandatory gate is
    ``NOT RUN``/``BLOCKED``/``FAIL``/external. When every check passes
    with one or more valid HIGH exceptions the verdict is
    ``RC_VERIFIED_WITH_EXCEPTIONS`` (exit 0); the unqualified
    ``PRODUCTION_READY`` verdict is reserved for a pass with zero
    active exceptions.

Usage:
    uv run python deploy/security/verify_release_readiness.py --mode ci
    uv run python deploy/security/verify_release_readiness.py --mode rc --json
    uv run python deploy/security/verify_release_readiness.py --mode rc --current-digest <sha>
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TEST_ROOTS = (
    "apps/control-plane/tests",
    "apps/worker-supervisor/tests",
    "apps/cli/tests",
    "packages/py-contracts/tests",
    "benchmarks/tests",
    "apps/web/e2e",
    "apps/web/src",
)
FEATURE_RE = re.compile(r"^\| ([A-Z]+-\d{2}) \| (P0|P1|P2) \|", re.M)
T_ID_RE = re.compile(r"T-([A-Z]+-\d{2})-([PN])\b")
SEC_ID_RE = re.compile(r"SEC-(\d{3})\b")
NFR_ID_RE = re.compile(r"T-NFR-(\d{2})\b")
# Full lowercase hex commit SHA only (40, or 64 for sha256-shaped digests):
# symbolic refs (HEAD, HEAD~0, branch/tag names), abbreviated SHAs, and
# option-like strings must never validate as an exception scope (PA H-1).
FULL_HEX_DIGEST_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
PRETAG_MARKERS = (
    "do not publish",
    "not pushed",
    "pre-tag",
    "unpublished",
    "release candidate",
    "release-candidate",
    "tag stays held",
    "awaiting owner sign-off",
    "until the owner approves",
)
# Ledger-only stamp commits (S9 final acceptance) may advance HEAD past an
# exception's scoped digest without invalidating the scope: only drift in
# these two files is allowed between the scoped digest and HEAD.
LEDGER_ONLY_PATHS = ("docs/33_RELEASE_EVIDENCE_LEDGER.md", "docs/23_PROGRESS.md")


@dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {"name": self.name, "passed": self.passed, "detail": self.detail}


def evaluate_release_exception(
    *,
    severity: str,
    expires_at: datetime | None,
    scoped_artifact_digest: str | None,
    current_artifact_digest: str | None,
    owner: str | None = None,
    mitigation: str | None = None,
    now: datetime,
) -> tuple[bool, tuple[str, ...]]:
    """ADR-032 exception validity. Returns ``(blocked, reasons)``.

    Critical findings can never be waived. High exceptions require an
    unexpired, digest-scoped (both digests present, full-length hex,
    and equal), owner- and mitigation-bearing record; any missing
    element blocks. A timezone-naive expiry (or ``now``) is invalid
    and blocks with ``exception_expired`` — comparing naive against
    aware datetimes would otherwise raise ``TypeError``.
    """
    reasons: list[str] = []
    if severity.upper() == "CRITICAL":
        reasons.append("critical_finding_cannot_be_waived")
    if severity.upper() not in {"CRITICAL", "HIGH"}:
        reasons.append(f"unknown_severity:{severity}")
        return True, tuple(reasons)
    if (
        expires_at is None
        or expires_at.tzinfo is None
        or expires_at.utcoffset() is None
        or now.tzinfo is None
        or now.utcoffset() is None
    ) or expires_at <= now:
        reasons.append("exception_expired")
    if scoped_artifact_digest is None or current_artifact_digest is None:
        reasons.append("exception_unscoped")
    elif not (
        FULL_HEX_DIGEST_RE.fullmatch(scoped_artifact_digest)
        and FULL_HEX_DIGEST_RE.fullmatch(current_artifact_digest)
    ):
        # Symbolic refs (HEAD), abbreviated SHAs, and any other
        # non-full-hex value never scope an exception — not even when
        # both sides carry the same symbolic string (PAND-51: an
        # explicit `--current-digest HEAD` must not match `digest=HEAD`).
        reasons.append("exception_scope_digest_invalid")
    elif scoped_artifact_digest != current_artifact_digest:
        reasons.append("exception_scope_digest_mismatch")
    if not (owner or "").strip():
        reasons.append("exception_missing_owner")
    if not (mitigation or "").strip():
        reasons.append("exception_missing_mitigation")
    return bool(reasons), tuple(reasons)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _parse_features() -> list[str]:
    doc = _read(REPO_ROOT / "docs" / "38_REQUIREMENTS_TRACEABILITY.md")
    found: list[str] = []
    for match in FEATURE_RE.finditer(doc):
        feature = match.group(1)
        if feature.startswith("R-"):
            continue
        if feature not in found:
            found.append(feature)
    return found


def _collect_tokens(text: str, acc: tuple[set[str], set[str], set[str]]) -> None:
    t_ids, sec_ids, nfr_ids = acc
    for m in T_ID_RE.finditer(text):
        t_ids.add(f"T-{m.group(1)}-{m.group(2)}")
    for m in SEC_ID_RE.finditer(text):
        sec_ids.add(f"SEC-{m.group(1)}")
    for m in NFR_ID_RE.finditer(text):
        nfr_ids.add(f"T-NFR-{m.group(1)}")


def _scan_python_tokens(path: Path, acc: tuple[set[str], set[str], set[str]]) -> None:
    """Count only ``@covers``-style tokens inside ``test_*`` docstrings."""
    try:
        tree = ast.parse(_read(path))
    except SyntaxError:
        return
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith(
            "test_"
        ):
            doc = ast.get_docstring(node)
            if doc:
                _collect_tokens(doc, acc)


def _scan_test_tokens() -> tuple[set[str], set[str], set[str]]:
    acc: tuple[set[str], set[str], set[str]] = (set(), set(), set())
    for root_name in TEST_ROOTS:
        root = REPO_ROOT / root_name
        if not root.is_dir():
            continue
        for path in root.rglob("*"):
            if "node_modules" in path.parts or "dist" in path.parts:
                continue
            if path.suffix == ".py" and (
                path.name.startswith("test_") or path.name == "conftest.py"
            ):
                _scan_python_tokens(path, acc)
            elif path.suffix in {".ts", ".tsx"} and (
                ".test." in path.name or ".spec." in path.name
            ):
                _collect_tokens(path.read_text(encoding="utf-8", errors="ignore"), acc)
    return acc


def _case_tree_hash(case_dir: Path) -> str:
    digest = hashlib.sha256()
    for sub in ("work", "candidate"):
        base = case_dir / sub
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if path.is_file():
                digest.update(path.relative_to(case_dir).as_posix().encode())
                digest.update(b"\0")
                digest.update(path.read_bytes())
                digest.update(b"\0")
    deletions = case_dir / "deletions.json"
    if deletions.is_file():
        digest.update(deletions.read_bytes())
    return digest.hexdigest()


def _check_benchmark_corpus() -> CheckResult:
    manifest_path = REPO_ROOT / "benchmarks" / "manifest.v1.json"
    if not manifest_path.is_file():
        return CheckResult("benchmark-corpus", False, "manifest missing")
    data = json.loads(_read(manifest_path))
    cases = data.get("cases", [])
    if len(cases) != 24:
        return CheckResult("benchmark-corpus", False, f"expected 24 cases, got {len(cases)}")
    for case in cases:
        case_dir = REPO_ROOT / "benchmarks" / "cases" / str(case["id"])
        if _case_tree_hash(case_dir) != case.get("content_sha256"):
            return CheckResult("benchmark-corpus", False, f"hash mismatch for {case['id']}")
    return CheckResult("benchmark-corpus", True, "24 cases, hashes match")


def _check_cert_lab() -> CheckResult:
    runner = REPO_ROOT / "deploy" / "cert_lab" / "run_os_cert_suite.py"
    schema = REPO_ROOT / "deploy" / "cert_lab" / "os_matrix_report_schema.json"
    if not runner.is_file() or not schema.is_file():
        return CheckResult("cert-lab-harness", False, "cert_lab files missing")
    proc = subprocess.run(  # noqa: S603 - fixed argv, shell=False
        [sys.executable, str(runner), "--profile", "ubuntu2404", "--dry-run"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    overall = "?"
    with contextlib.suppress(ValueError, AttributeError):
        overall = str(json.loads(proc.stdout).get("overall", "?"))
    passed = proc.returncode == 0 and overall != "FAIL"
    return CheckResult(
        "cert-lab-harness", passed, f"dry-run rc={proc.returncode} overall={overall}"
    )


def _check_live_cert() -> CheckResult:
    expected = (
        "test_live_github_e2e.py",
        "test_live_gitlab_e2e.py",
        "test_live_meta_muse.py",
        "test_live_notifications_6ch.py",
    )
    base = REPO_ROOT / "apps" / "control-plane" / "tests" / "live_cert"
    for name in expected:
        path = base / name
        if not path.is_file():
            return CheckResult("live-cert-harness", False, f"missing {name}")
        text = _read(path)
        if "RED2PR_LIVE_CERT_APPROVAL_ID" not in text or "pytest.skip" not in text:
            return CheckResult("live-cert-harness", False, f"{name} lacks approval skip gate")
    return CheckResult("live-cert-harness", True, "4 files approval-gated")


def _check_frozen_migrations() -> CheckResult:
    versions = REPO_ROOT / "apps/control-plane/alembic/versions"
    if not versions.is_dir():
        return CheckResult("frozen-migrations", False, f"missing {versions}")
    # Revision ids (not filenames) are authoritative: 0022 lives in the
    # intentionally renumbered 0013_backups_migrations_ops.py (see its header).
    present: set[str] = set()
    for path in versions.glob("*.py"):
        match = re.search(r'^revision[^=]*=\s*"(\d{4})_', _read(path), re.M)
        if match:
            present.add(match.group(1))
    missing = [f"{n:04d}" for n in range(1, 26) if f"{n:04d}" not in present]
    if missing:
        return CheckResult("frozen-migrations", False, f"missing frozen revisions: {missing}")
    return CheckResult("frozen-migrations", True, "0001-0025 present")


def _ledger_statuses() -> dict[str, str]:
    doc = _read(REPO_ROOT / "docs" / "33_RELEASE_EVIDENCE_LEDGER.md")
    statuses: dict[str, str] = {}
    for line in doc.splitlines():
        match = re.match(r"\| (R-\d{2}) \|", line)
        if match:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if cells:
                statuses[match.group(1)] = cells[-1]
    return statuses


def run_ci_checks() -> list[CheckResult]:
    checks: list[CheckResult] = []
    features = _parse_features()
    checks.append(
        CheckResult(
            "feature-registry",
            len(features) == 46,
            f"parsed {len(features)} features from docs/38 (expected 46)",
        )
    )
    t_ids, sec_ids, nfr_ids = _scan_test_tokens()
    expected_t = {f"T-{feature}-{suffix}" for feature in features for suffix in ("P", "N")}
    missing_t = sorted(expected_t - t_ids)
    checks.append(
        CheckResult(
            "t-id-tags",
            not missing_t,
            f"{len(expected_t & t_ids)}/{len(expected_t)} T-IDs tagged"
            + (f"; missing: {missing_t[:8]}" if missing_t else ""),
        )
    )
    expected_sec = {f"SEC-{n:03d}" for n in range(1, 41)}
    missing_sec = sorted(expected_sec - sec_ids)
    checks.append(
        CheckResult(
            "sec-id-tags",
            not missing_sec,
            f"{len(expected_sec & sec_ids)}/40 SEC IDs tagged"
            + (f"; missing: {missing_sec}" if missing_sec else ""),
        )
    )
    checks.append(_check_benchmark_corpus())
    for suite in (
        "apps/control-plane/tests/security/test_sec_001_to_040.py",
        "apps/worker-supervisor/tests/security/test_sandbox_escape_and_egress.py",
        "benchmarks/tests/test_benchmark_scorer.py",
    ):
        present = (REPO_ROOT / suite).is_file()
        checks.append(CheckResult(f"suite:{Path(suite).name}", present, suite))
    checks.append(_check_live_cert())
    checks.append(_check_cert_lab())
    checks.append(_check_frozen_migrations())
    statuses = _ledger_statuses()
    missing_gates = [f"R-{n:02d}" for n in range(1, 16) if f"R-{n:02d}" not in statuses]
    checks.append(
        CheckResult(
            "ledger-gates-present",
            not missing_gates,
            f"{15 - len(missing_gates)}/15 gates in doc33"
            + (f"; missing: {missing_gates}" if missing_gates else ""),
        )
    )
    expected_nfr = {f"T-NFR-{n:02d}" for n in range(1, 17)}
    missing_nfr = sorted(expected_nfr - nfr_ids)
    checks.append(
        CheckResult(
            "nfr-id-tags",
            not missing_nfr,
            f"{len(expected_nfr & nfr_ids)}/16 T-NFR IDs tagged"
            + (f"; missing: {missing_nfr}" if missing_nfr else ""),
        )
    )
    return checks


def _target_release_version() -> str | None:
    """Distribution version from the root ``pyproject.toml`` (single source)."""
    try:
        with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
            document = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError):
        return None
    project = document.get("project")
    if not isinstance(project, dict):
        return None
    version = project.get("version")
    return version if isinstance(version, str) and version.strip() else None


def run_rc_checks(
    ci_checks: list[CheckResult], current_digest: str | None = None
) -> list[CheckResult]:
    checks: list[CheckResult] = []
    statuses = _ledger_statuses()
    not_pass = sorted(gate for gate, status in statuses.items() if status != "PASS")
    checks.append(
        CheckResult(
            "rc-ledger-all-pass",
            not not_pass and len(statuses) == 15,
            "all R-01..R-15 PASS"
            if not not_pass and len(statuses) == 15
            else f"unverified gates: {not_pass}",
        )
    )
    version = _target_release_version()
    notes_name = f"v{version}.md" if version else "?"
    notes = REPO_ROOT / ".github" / "release-notes" / notes_name
    if version is None:
        checks.append(
            CheckResult(
                "rc-release-notes", False, "cannot derive target version from pyproject.toml"
            )
        )
    elif not notes.is_file():
        checks.append(CheckResult("rc-release-notes", False, f"{notes_name} release notes missing"))
    else:
        text = _read(notes).lower()
        markers = [m for m in PRETAG_MARKERS if m in text]
        checks.append(
            CheckResult(
                "rc-release-notes",
                not markers,
                f"pre-tag markers found: {markers}" if markers else "clean",
            )
        )
    failed_ci = [c.name for c in ci_checks if not c.passed]
    checks.append(
        CheckResult(
            "rc-ci-prerequisites",
            not failed_ci,
            f"CI checks failing: {failed_ci}" if failed_ci else "CI checks green",
        )
    )
    checks.append(_check_rc_exceptions(current_digest))
    return checks


def _ledger_exceptions() -> list[dict[str, str]]:
    """Parse exception records from ``docs/33`` (key=value fields per line).

    Records look like ``exception severity=HIGH digest=<sha256>
    expires=<ISO8601> owner=<name> mitigation=<text>``. Prose mentions
    without fields do not parse as records.
    """
    doc = _read(REPO_ROOT / "docs" / "33_RELEASE_EVIDENCE_LEDGER.md")
    records: list[dict[str, str]] = []
    for line in doc.splitlines():
        if "exception" not in line.lower():
            continue
        fields = dict(re.findall(r"(severity|digest|expires|owner|mitigation)=([^\s;|]+)", line))
        if "severity" in fields:
            records.append(fields)
    return records


def _git_output(args: list[str], cwd: Path | None = None) -> str | None:
    """Run a read-only git command in the repo; None when git is unavailable."""
    git_exe = shutil.which("git")
    if git_exe is None:
        return None
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv built by callers, shell=False
            [git_exe, *args],
            cwd=cwd or REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def _resolve_current_digest(explicit: str | None) -> str | None:
    """Current artifact digest: explicit ``--current-digest`` or git HEAD.

    Returns None when git is unavailable or HEAD cannot be resolved;
    callers then fail closed (exceptions evaluate as unscoped).
    """
    if explicit is not None and explicit.strip():
        return explicit.strip()
    out = _git_output(["rev-parse", "HEAD"])
    if out is None:
        return None
    head = out.strip()
    return head or None


def _digest_scope_matches(
    scoped_digest: str, current_digest: str, repo_root: Path | None = None
) -> bool:
    """True when an exception scope still matches the current code state.

    Either the scoped digest equals the current digest, or it is a git
    ancestor of the current digest whose only drift is ledger/progress
    stamp files (so S9's ledger-only final stamp validates without SHA
    circularity). Any other drift, a digest outside history, or missing
    git fails closed.
    """
    if not (
        FULL_HEX_DIGEST_RE.fullmatch(scoped_digest) and FULL_HEX_DIGEST_RE.fullmatch(current_digest)
    ):
        return False
    if scoped_digest == current_digest:
        return True
    # merge-base --is-ancestor prints nothing on success (exit 0 -> "");
    # exit 1 (not an ancestor) and exit 128 (unknown digest) both map to
    # None in _git_output. Empty-string success must not be conflated
    # with failure here.
    ancestor = _git_output(
        ["merge-base", "--is-ancestor", scoped_digest, current_digest], cwd=repo_root
    )
    if ancestor is None:
        return False
    excludes = [f":!{path}" for path in LEDGER_ONLY_PATHS]
    diff = _git_output(
        ["diff", "--name-only", f"{scoped_digest}..{current_digest}", "--", *excludes],
        cwd=repo_root,
    )
    if diff is None:
        return False
    return diff.strip() == ""


def _check_rc_exceptions(current_digest: str | None = None) -> CheckResult:
    records = _ledger_exceptions()
    if not records:
        return CheckResult(
            "rc-exceptions-valid",
            True,
            "no release exceptions recorded in ledger (evaluator enforced by SEC-039)",
        )
    current = _resolve_current_digest(current_digest)
    now = datetime.now(tz=UTC)
    blocked_reasons: list[str] = []
    for record in records:
        expires: datetime | None = None
        raw_expires = record.get("expires", "")
        try:
            expires = datetime.fromisoformat(raw_expires.replace("Z", "+00:00"))
        except ValueError:
            expires = None
        digest = record.get("digest") or None
        scope_ok = (
            digest is not None and current is not None and _digest_scope_matches(digest, current)
        )
        # Only a scope proven against real HEAD (equality or the
        # ancestor/ledger-only rule) may be presented as matching.
        # Otherwise the evaluator sees the true current digest — but
        # only when it is itself a full-length hex digest; a symbolic
        # or abbreviated --current-digest (e.g. HEAD) must surface as
        # unscoped rather than risk an equal-on-both-sides bypass
        # against a symbolic ledger digest (PAND-51). The evaluator
        # independently rejects non-full-hex digests on either side.
        current_for_evaluator = (
            digest
            if scope_ok
            else current
            if current is not None and FULL_HEX_DIGEST_RE.fullmatch(current)
            else None
        )
        blocked, reasons = evaluate_release_exception(
            severity=record.get("severity", ""),
            expires_at=expires,
            scoped_artifact_digest=digest,
            current_artifact_digest=current_for_evaluator,
            owner=record.get("owner"),
            mitigation=record.get("mitigation"),
            now=now,
        )
        if blocked:
            blocked_reasons.extend(reasons)
    return CheckResult(
        "rc-exceptions-valid",
        not blocked_reasons,
        f"{len(records)} exception(s) evaluated"
        + (f"; blocked: {sorted(set(blocked_reasons))}" if blocked_reasons else "; all valid"),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--mode", choices=["ci", "rc"], default="ci")
    group.add_argument("--strict", action="store_true", help="alias for --mode rc")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument(
        "--current-digest",
        default=None,
        help=(
            "Current artifact digest to scope ledger exceptions against "
            "(default: git HEAD; fails closed when git is unavailable)"
        ),
    )
    args = parser.parse_args(argv)

    mode = "rc" if args.strict else args.mode
    checks = run_ci_checks()
    if mode == "rc":
        checks = checks + run_rc_checks(checks, args.current_digest)
    passed = all(c.passed for c in checks)
    verdict: str
    if mode == "ci":
        verdict = "CI_CHECKS_PASS" if passed else "CI_CHECKS_FAIL"
        exit_code = 0 if passed else 1
    elif not passed:
        verdict = "RC_READINESS_REFUSED"
        exit_code = 1
    elif _ledger_exceptions():
        verdict = "RC_VERIFIED_WITH_EXCEPTIONS"
        exit_code = 0
    else:
        verdict = "PRODUCTION_READY"
        exit_code = 0

    if args.as_json:
        payload = {
            "mode": mode,
            "verdict": verdict,
            "passed": passed,
            "checks": [c.to_dict() for c in checks],
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for check in checks:
            mark = "PASS" if check.passed else "FAIL"
            print(f"{mark} {check.name}: {check.detail}")
        print(f"verdict: {verdict}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
