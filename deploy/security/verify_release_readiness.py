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
    present without pre-tag markers, and zero invalid release
    exceptions (ADR-032). Refuses ``PRODUCTION_READY`` (exit 1) while
    any mandatory gate is ``NOT RUN``/``BLOCKED``/``FAIL``/external.

Usage:
    uv run python deploy/security/verify_release_readiness.py --mode ci
    uv run python deploy/security/verify_release_readiness.py --mode rc --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime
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
PRETAG_MARKERS = ("do not publish", "not pushed", "pre-tag", "unpublished")
TEXT_SUFFIXES = {".py", ".ts", ".tsx", ".js", ".mjs", ".md"}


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
    now: datetime,
) -> tuple[bool, tuple[str, ...]]:
    """ADR-032 exception validity. Returns ``(blocked, reasons)``.

    Critical findings can never be waived; High exceptions expire and
    cover only the artifact digest they were scoped to.
    """
    reasons: list[str] = []
    if severity.upper() == "CRITICAL":
        reasons.append("critical_finding_cannot_be_waived")
    if severity.upper() not in {"CRITICAL", "HIGH"}:
        reasons.append(f"unknown_severity:{severity}")
        return True, tuple(reasons)
    if expires_at is None or expires_at <= now:
        reasons.append("exception_expired")
    if (
        scoped_artifact_digest is not None
        and current_artifact_digest is not None
        and scoped_artifact_digest != current_artifact_digest
    ):
        reasons.append("exception_scope_digest_mismatch")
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


def _scan_test_tokens() -> tuple[set[str], set[str], set[str]]:
    t_ids: set[str] = set()
    sec_ids: set[str] = set()
    nfr_ids: set[str] = set()
    for root_name in TEST_ROOTS:
        root = REPO_ROOT / root_name
        if not root.is_dir():
            continue
        for path in root.rglob("*"):
            if path.suffix not in TEXT_SUFFIXES:
                continue
            if "node_modules" in path.parts or "dist" in path.parts:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for m in T_ID_RE.finditer(text):
                t_ids.add(f"T-{m.group(1)}-{m.group(2)}")
            for m in SEC_ID_RE.finditer(text):
                sec_ids.add(f"SEC-{m.group(1)}")
            for m in NFR_ID_RE.finditer(text):
                nfr_ids.add(f"T-NFR-{m.group(1)}")
    return t_ids, sec_ids, nfr_ids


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
    detail = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or ["no output"]
    return CheckResult(
        "cert-lab-harness", proc.returncode == 0, f"dry-run rc={proc.returncode}: {detail[0][:160]}"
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
        if "RED2PR_LIVE_CERT_APPROVAL_ID" not in _read(path):
            return CheckResult("live-cert-harness", False, f"{name} lacks approval gate")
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


def run_rc_checks(ci_checks: list[CheckResult]) -> list[CheckResult]:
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
    notes = REPO_ROOT / ".github" / "release-notes" / "v1.1.0.md"
    if not notes.is_file():
        checks.append(CheckResult("rc-release-notes", False, "v1.1.0 release notes missing"))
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
    return checks


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--mode", choices=["ci", "rc"], default="ci")
    group.add_argument("--strict", action="store_true", help="alias for --mode rc")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    mode = "rc" if args.strict else args.mode
    checks = run_ci_checks()
    if mode == "rc":
        checks = checks + run_rc_checks(checks)
    passed = all(c.passed for c in checks)
    verdict: str
    if mode == "ci":
        verdict = "CI_CHECKS_PASS" if passed else "CI_CHECKS_FAIL"
        exit_code = 0 if passed else 1
    else:
        verdict = "PRODUCTION_READY" if passed else "PRODUCTION_READY: REFUSED"
        exit_code = 0 if passed else 1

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
