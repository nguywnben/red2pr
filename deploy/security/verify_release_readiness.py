"""Release-readiness auditor (R-01, U36) with CI and RC modes.

``--mode ci``
    Structural/integrity checks that must pass on every PR: 46-feature
    registry parsed from ``docs/38``, 92/92 ``T-*-P/N`` and 40/40
    ``SEC-*`` tags present in collected test sources, benchmark corpus
    integrity (24 cases, hashes), security/live/cert harnesses present
    and correctly gated, frozen migrations present, evidence ledger
    rows R-01..R-15 present. Exit 0 only when every check passes.

``--mode standard``
    Hermetic Standard Release guard (ADR-062 two-tier model, PAND-147):
    every CI check plus every ledger gate's ``standard_tier_status``
    exactly ``PASS`` or ``DRESS_REHEARSAL_PASS`` (the Standard tier
    certifies dress-rehearsal evidence for the live-evidence gates,
    honestly labeled), target release notes present without pre-tag
    markers, and every recorded release exception valid. Strictly
    offline — never queries GitHub or any other API. Emits only
    ``STANDARD_RELEASE_VERIFIED``/``STANDARD_RELEASE_REFUSED``; never
    ``PRODUCTION_READY``. Refused cleanly on the pre-G4 ledger shape
    (no ``standard_tier_status`` column); the G4 restamp (PAND-149)
    carries the column.

``--mode rc`` (alias ``--strict``)
    Full RC guard: every CI check plus every ledger gate status
    exactly ``PASS``, 16/16 ``T-NFR-*`` tags, target release notes
    present without pre-tag markers, and every release exception
    recorded in the ledger valid under ADR-032 (Critical never
    waivable; High requires an unexpired, digest-scoped, owner- and
    mitigation-bearing record whose lifetime does not exceed the
    30-day maximum window). The live-evidence gates ``R-02``,
    ``R-03``, ``R-04``, ``R-06`` and ``R-08`` additionally refuse a
    ``PASS`` backed by rehearsal-flagged evidence
    (``evidence_mode=DRESS_REHEARSAL``/``REHEARSAL``) or by no
    declared evidence mode at all — only ``evidence_mode=LIVE`` in
    the ledger row satisfies them (C7b auditor honesty; C8 stamps
    the modes when it refreshes the ledger). Tag gates count only ``@covers``
    tokens inside ``test_*`` function docstrings (Python AST) or
    comments in ``*.test.*``/``*.spec.*`` files (web) — prose and
    production sources cannot satisfy them. Refuses
    ``RC_READINESS_REFUSED`` (exit 1) while any mandatory gate is
    ``NOT RUN``/``BLOCKED``/``FAIL``/external. Both modes include a
    read-only repository-protection check: it validates the
    protection-as-code files under ``.github/`` locally and reports
    ``NOT_APPLIED`` — live GitHub settings are never read or changed
    by this script, and applying them requires explicit Owner
    approval (see ``.github/rulesets/README.md``). When every check passes
    with one or more valid HIGH exceptions the verdict is
    ``RC_VERIFIED_WITH_EXCEPTIONS`` (exit 0); the unqualified
    ``PRODUCTION_READY`` verdict is reserved for a pass with zero
    active exceptions.

Usage:
    uv run python deploy/security/verify_release_readiness.py --mode ci
    uv run python deploy/security/verify_release_readiness.py --mode standard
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
from datetime import UTC, datetime, timedelta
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
# Must stay in lockstep with the publish-job marker guard in
# .github/workflows/release.yml (10/10 substrings, PAND-147).
PRETAG_MARKERS = (
    "do not publish",
    "not pushed",
    "pre-tag",
    "tag pending",
    "unpublished",
    "release candidate",
    "release-candidate",
    "tag stays held",
    "awaiting owner sign-off",
    "until the owner approves",
)
# Ledger gate-matrix columns (ADR-062 two-tier model, PAND-147): statuses
# resolve by explicit header name, never by blind position, so adding the
# Standard column can never make --mode rc read Standard statuses.
RC_SCOPE_COLUMN = "rc_scope_status"
STANDARD_SCOPE_COLUMN = "standard_tier_status"
# Standard-tier pass tokens: PASS for internally verified gates,
# DRESS_REHEARSAL_PASS where the Standard scope is honestly limited to
# dress-rehearsal evidence (live-evidence gates under S-A).
STANDARD_PASS_STATUSES = frozenset({"PASS", "DRESS_REHEARSAL_PASS"})
# Ledger-only stamp commits (S9 final acceptance) may advance HEAD past an
# exception's scoped digest without invalidating the scope: only drift in
# these two files is allowed between the scoped digest and HEAD.
LEDGER_ONLY_PATHS = ("docs/33_RELEASE_EVIDENCE_LEDGER.md", "docs/23_PROGRESS.md")
# ADR-036 proposed maximum High-waiver lifetime, enforced by C7b
# (PA Finding 4a): an exception whose expiry is more than 30 days
# after it was issued blocks the RC verdict.
MAX_EXCEPTION_WINDOW = timedelta(days=30)
# Gates whose PASS must be backed by LIVE certification evidence
# (PA Finding 2 / C7b): dress-rehearsal reports from the C4a/C4b
# orchestrators are flagged DRESS_REHEARSAL and can never satisfy
# them; an undeclared evidence mode fails closed the same way.
LIVE_EVIDENCE_GATES = ("R-02", "R-03", "R-04", "R-06", "R-08")
# ADR-062 tag-ruleset split (PAND-149, D3=A preparation): the immutable
# tag ruleset binds everyone including the Owner (bypass_actors must
# stay []), while the creation ruleset carries exactly one bypass
# actor — the repository Owner as a GitHub User — because a ruleset's
# bypass actors apply to every rule in that ruleset. The id is the
# public User id for @nguywnben (GET /users/nguywnben, 2026-12-14);
# never a guessed actor id.
TAG_OWNER_ACTOR_ID = 180827106
TAG_REF_INCLUDE = ["refs/tags/v*"]
REHEARSAL_EVIDENCE_MODES = frozenset({"DRESS_REHEARSAL", "REHEARSAL", "DRESS"})
# Exact required status-check contexts for the main-branch ruleset
# (protection-as-code, NOT_APPLIED until the Owner applies it).
# Derived from .github/workflows/ci.yml job display names expanded
# over their matrices at C7b time: 13 plain jobs + 4 python-tests
# shards + 3 e2e-a11y browsers = 20. (The planning note said 17:
# that count predates the published-upgrade-rehearsal and
# os-cert-lab jobs merged by C2/C5; requiring the stale 17 would
# leave those gates unprotected.) Update this tuple together with
# ci.yml job names — _validate_repository_protection fails on drift.
EXPECTED_REQUIRED_CONTEXTS = (
    "Python gates (lock, lint, format, typecheck, contracts)",
    "Python tests shard 0/4 (real Redis 7)",
    "Python tests shard 1/4 (real Redis 7)",
    "Python tests shard 2/4 (real Redis 7)",
    "Python tests shard 3/4 (real Redis 7)",
    "Installer rehearsal (install, upgrade, rollback, purge)",
    "Published v1.0.0 upgrade/rollback rehearsal (ADR-060)",
    "OS cert lab self-driving lifecycle (PAND-60)",
    "Frontend gates (build, typecheck, lint, test)",
    "Website lint & build",
    "Browser E2E & WCAG 2.2 AA (chromium)",
    "Browser E2E & WCAG 2.2 AA (firefox)",
    "Browser E2E & WCAG 2.2 AA (webkit)",
    "Live-stack E2E against real dev_stack.py (Chromium)",
    "PowerShell installer dry-run contracts (pwsh)",
    "Supply-chain scans (pip-audit, pnpm audit, SBOM, grype, licenses)",
    "Secrets scan (gitleaks, full history)",
    "Quickstart smoke test",
    "Live-cert dress rehearsal (local doubles, no live calls)",
    "All CI gates",
)
# The validator expands ci.yml job names over their matrices
# (_ci_job_contexts) and requires exact set equality with this
# tuple — additions, removals, and renames all fail closed.
# CODEOWNERS must carry explicit @owner entries for these sensitive
# paths (a lone "* @owner" line is not protection-as-code).
REQUIRED_CODEOWNER_PATHS = (
    ".github/workflows/",
    "deploy/security/",
    "docs/33_RELEASE_EVIDENCE_LEDGER.md",
)
CODEOWNER_TOKEN_RE = re.compile(r"^@[A-Za-z0-9][A-Za-z0-9-]*(?:/[A-Za-z0-9][A-Za-z0-9_-]*)?$")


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
    issued_at: datetime | None = None,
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

    When ``issued_at`` is supplied, the exception lifetime
    ``expires_at - issued_at`` must not exceed the 30-day maximum
    window (``exception_window_exceeds_maximum``); a naive or
    future-dated ``issued_at`` (after ``now``) blocks with
    ``exception_window_invalid`` — future-dating must not mint a
    longer effective waiver. Callers that cannot anchor an issue
    time pass ``None`` and keep the pre-C7b behavior; the ledger
    path always anchors (record ``issued=`` field, else the scoped
    digest's commit time) and blocks when no anchor resolves.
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
    if issued_at is not None:
        issued_naive = issued_at.tzinfo is None or issued_at.utcoffset() is None
        future_issued = (
            not issued_naive
            and now.tzinfo is not None
            and now.utcoffset() is not None
            and issued_at > now
        )
        if issued_naive or future_issued:
            reasons.append("exception_window_invalid")
        elif (
            expires_at is not None
            and expires_at.tzinfo is not None
            and expires_at.utcoffset() is not None
        ):
            if expires_at <= issued_at:
                reasons.append("exception_window_invalid")
            elif expires_at - issued_at > MAX_EXCEPTION_WINDOW:
                reasons.append("exception_window_exceeds_maximum")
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


def live_gate_refusal_reasons(
    gate_id: str, status: str | None, evidence_mode: str | None
) -> tuple[str, ...]:
    """C7b auditor honesty: live-evidence gates refuse rehearsal PASS.

    ``R-02``/``R-03``/``R-04``/``R-06``/``R-08`` certify live vendor
    behavior (GitHub, GitLab, Meta, corporate IdP, notification
    sinks). A ``PASS`` for one of them is accepted only when the
    ledger row declares ``evidence_mode=LIVE``. Rehearsal-flagged
    evidence (``DRESS_REHEARSAL``/``REHEARSAL``/``DRESS`` — the
    modes the C4a/C4b CI orchestrators emit) and undeclared modes
    both refuse, so dress-rehearsal success can never be stamped
    into a live PASS. Non-PASS statuses and non-live gates are
    governed by the other RC checks and return no reasons here.
    """
    if gate_id not in LIVE_EVIDENCE_GATES or status != "PASS":
        return ()
    mode = (evidence_mode or "").strip().upper()
    if mode in REHEARSAL_EVIDENCE_MODES:
        return (f"rehearsal_evidence_cannot_satisfy_live_gate:{gate_id}",)
    if mode == "LIVE":
        return ()
    return (f"live_evidence_mode_undeclared:{gate_id}",)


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


def _ledger_header_columns(text: str) -> list[str] | None:
    """Header cells of the gate matrix, or None when no header row exists.

    A header row is any table row carrying a ``rc_scope_status`` or
    ``standard_tier_status`` cell (backticks tolerated). The live
    ledger's provenance table never matches.
    """
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [c.strip().strip("`") for c in stripped.strip("|").split("|")]
        if RC_SCOPE_COLUMN in cells or STANDARD_SCOPE_COLUMN in cells:
            return cells
    return None


def _parse_ledger_gate_rows(
    text: str,
    *,
    column: str = RC_SCOPE_COLUMN,
) -> tuple[dict[str, str], dict[str, str], list[str]]:
    """Parse ledger gate rows in one pass: (statuses, modes, problems).

    Statuses resolve by explicit header-name column resolution
    (``column``; ``rc_scope_status`` stays rightmost as
    defense-in-depth and a non-rightmost RC column is a structural
    problem), never by blind ``cells[-1]`` — so the Standard column
    can never leak into ``--mode rc``. Text without a header naming
    ``column`` fails closed (``missing_ledger_column:...``).

    The ``evidence_mode`` token is captured in full
    (``[A-Za-z0-9][A-Za-z0-9_-]*``) so ``LIVE2``/``LIVE-foo`` can
    never truncate into ``LIVE``. Duplicate gate rows and rows
    carrying multiple ``evidence_mode`` tokens are structural
    problems the caller must fail closed on — status and mode are
    never merged across rows.
    """
    statuses: dict[str, str] = {}
    modes: dict[str, str] = {}
    problems: list[str] = []
    header = _ledger_header_columns(text)
    column_index: int | None
    if header is not None:
        if column not in header:
            problems.append(f"missing_ledger_column:{column}")
            column_index = None
        else:
            column_index = header.index(column)
            if column == RC_SCOPE_COLUMN and column_index != len(header) - 1:
                problems.append("rc_scope_status_not_rightmost")
    else:
        problems.append(f"missing_ledger_column:{column}")
        column_index = None
    for line in text.splitlines():
        match = re.match(r"\| (R-\d{2}) \|", line)
        if not match:
            continue
        gate = match.group(1)
        if gate in statuses:
            problems.append(f"duplicate_ledger_gate_row:{gate}")
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if column_index is not None:
            if -len(cells) <= column_index < len(cells):
                statuses[gate] = cells[column_index]
            else:
                problems.append(f"ledger_row_too_short:{gate}")
                continue
        tokens = re.findall(r"evidence_mode=([A-Za-z0-9][A-Za-z0-9_-]*)", line)
        if len(tokens) > 1:
            problems.append(f"multiple_evidence_modes:{gate}")
        if tokens:
            modes[gate] = tokens[0]
    return statuses, modes, problems


def _ledger_statuses(column: str = RC_SCOPE_COLUMN) -> dict[str, str]:
    """Per-gate statuses from ``column`` (Enterprise RC column by default)."""
    statuses, _modes, _problems = _parse_ledger_gate_rows(
        _read(REPO_ROOT / "docs" / "33_RELEASE_EVIDENCE_LEDGER.md"),
        column=column,
    )
    return statuses


def _ledger_gate_evidence_modes() -> dict[str, str]:
    """Per-gate ``evidence_mode=<token>`` declarations from ``docs/33``.

    Machine token in the same key=value style as the exception
    records (e.g. ``evidence_mode=LIVE``). Absent token means the
    row declares no evidence mode — ``live_gate_refusal_reasons``
    fails closed on that for live-evidence gates.
    """
    _statuses, modes, _problems = _parse_ledger_gate_rows(
        _read(REPO_ROOT / "docs" / "33_RELEASE_EVIDENCE_LEDGER.md")
    )
    return modes


def _check_rc_live_evidence() -> CheckResult:
    statuses, modes, parse_problems = _parse_ledger_gate_rows(
        _read(REPO_ROOT / "docs" / "33_RELEASE_EVIDENCE_LEDGER.md")
    )
    reasons: list[str] = list(parse_problems)
    for gate in LIVE_EVIDENCE_GATES:
        reasons.extend(live_gate_refusal_reasons(gate, statuses.get(gate), modes.get(gate)))
    if reasons:
        return CheckResult("rc-live-evidence", False, f"blocked: {reasons}")
    # Passing only means no live gate claims PASS without LIVE evidence.
    # Name the gates that do not read PASS at all so the detail never
    # implies LIVE backing that does not exist (C8 honesty).
    live_pass = [g for g in LIVE_EVIDENCE_GATES if statuses.get(g) == "PASS"]
    not_pass = [g for g in LIVE_EVIDENCE_GATES if statuses.get(g) != "PASS"]
    return CheckResult(
        "rc-live-evidence",
        True,
        "no live-evidence gate claims PASS without evidence_mode=LIVE; "
        f"LIVE-backed PASS: {live_pass}; "
        f"not PASS (refused by rc-ledger-all-pass): {not_pass}",
    )


def _load_json_file(path: Path) -> dict[str, object] | None:
    try:
        parsed = json.loads(_read(path))
    except (OSError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _ruleset_rule_types(ruleset: dict[str, object]) -> list[str]:
    rules = ruleset.get("rules")
    if not isinstance(rules, list):
        return []
    return [r["type"] for r in rules if isinstance(r, dict) and isinstance(r.get("type"), str)]


def _ruleset_parameters(ruleset: dict[str, object], rule_type: str) -> dict[str, object] | None:
    rules = ruleset.get("rules")
    if not isinstance(rules, list):
        return None
    for rule in rules:
        if isinstance(rule, dict) and rule.get("type") == rule_type:
            params = rule.get("parameters")
            return params if isinstance(params, dict) else None
    return None


def _ruleset_exclude(ruleset: dict[str, object]) -> list[str]:
    conditions = ruleset.get("conditions")
    if isinstance(conditions, dict):
        ref_name = conditions.get("ref_name")
        if isinstance(ref_name, dict) and isinstance(ref_name.get("exclude"), list):
            return [str(item) for item in ref_name["exclude"]]
    return []


def _ruleset_include(ruleset: dict[str, object]) -> list[str]:
    conditions = ruleset.get("conditions")
    if isinstance(conditions, dict):
        ref_name = conditions.get("ref_name")
        if isinstance(ref_name, dict) and isinstance(ref_name.get("include"), list):
            return [str(item) for item in ref_name["include"]]
    return []


def _ruleset_header_problems(
    ruleset: dict[str, object], label: str, target: str, expected_include: list[str]
) -> list[str]:
    """Semantics a weakened ruleset must not hide behind (enforcement,
    target, conditions, bypass actors) — presence-only checks pass
    on `enforcement: evaluate` or an admin bypass, so assert values.
    """
    problems: list[str] = []
    if ruleset.get("enforcement") != "active":
        problems.append(f"{label} ruleset enforcement must be active")
    if ruleset.get("target") != target:
        problems.append(f"{label} ruleset target must be {target}")
    if ruleset.get("bypass_actors") != []:
        problems.append(f"{label} ruleset bypass_actors must be []")
    if _ruleset_include(ruleset) != expected_include:
        problems.append(f"{label} ruleset conditions must include exactly {expected_include}")
    if _ruleset_exclude(ruleset) != []:
        problems.append(f"{label} ruleset conditions exclude must be []")
    return problems


def _load_yaml_file(path: Path) -> dict[str, object] | None:
    """Parse a YAML file to a dict; None on any failure (fail closed).

    PyYAML is a declared workspace dependency (control-plane/cli);
    the import stays local so the pure exception/live-gate
    evaluators remain importable without it.
    """
    try:
        import yaml
    except ImportError:
        return None
    try:
        parsed = yaml.safe_load(_read(path))
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def _ci_job_contexts(jobs: dict[str, object]) -> set[str]:
    """Expand ci.yml job display names over their matrices.

    Handles standard matrix axes (cartesian product) and
    ``include`` entries; jobs without a matrix contribute their
    ``name`` (or job id). Expansion must equal the expected
    required-contexts set exactly — additions fail too.
    """
    contexts: set[str] = set()
    for job_id, job in jobs.items():
        template = str(job.get("name", job_id)) if isinstance(job, dict) else str(job_id)
        matrix: dict[str, object] = {}
        if isinstance(job, dict):
            strategy = job.get("strategy")
            if isinstance(strategy, dict) and isinstance(strategy.get("matrix"), dict):
                matrix = strategy["matrix"]
        if not matrix:
            contexts.add(template)
            continue
        names: list[str] = []
        include = matrix.get("include")
        if isinstance(include, list) and include:
            for entry in include:
                if isinstance(entry, dict):
                    name = template
                    for key, value in entry.items():
                        name = name.replace("${{ matrix." + str(key) + " }}", str(value))
                        name = name.replace("${{matrix." + str(key) + "}}", str(value))
                    names.append(name)
        axes = [
            (str(key), value if isinstance(value, list) else [value])
            for key, value in matrix.items()
            if key not in {"include", "exclude"}
        ]
        if axes:
            combos: list[dict[str, object]] = [{}]
            for key, values in axes:
                combos = [{**combo, key: value} for combo in combos for value in values]
            for combo in combos:
                name = template
                for key, value in combo.items():
                    name = name.replace("${{ matrix." + key + " }}", str(value))
                    name = name.replace("${{matrix." + key + "}}", str(value))
                names.append(name)
        contexts.update(names or [template])
    return contexts


def _validate_repository_protection(root: Path) -> tuple[bool, str]:
    """Validate protection-as-code under ``root/.github`` (read-only).

    Checks the local files only — this never reads or writes live
    GitHub settings. A valid tree reports ``NOT_APPLIED``: the
    rulesets/codeowners/dependabot settings take effect only when
    the Owner applies them (see ``.github/rulesets/README.md``);
    the CodeQL workflow activates on merge by design.
    """
    problems: list[str] = []
    github = root / ".github"

    branch = _load_json_file(github / "rulesets" / "main-branch.json")
    if branch is None:
        problems.append("rulesets/main-branch.json missing or invalid JSON")
    else:
        problems.extend(
            _ruleset_header_problems(branch, "main-branch", "branch", ["refs/heads/main"])
        )
        pr_params = _ruleset_parameters(branch, "pull_request")
        if pr_params is None:
            problems.append("main-branch pull_request rule missing parameters")
        else:
            count = pr_params.get("required_approving_review_count")
            if not (isinstance(count, int) and not isinstance(count, bool) and count >= 1):
                problems.append("main-branch pull_request must require >=1 approving review")
            for flag in (
                "require_code_owner_review",
                "dismiss_stale_reviews_on_push",
                "require_last_push_approval",
                "required_review_thread_resolution",
            ):
                if pr_params.get(flag) is not True:
                    problems.append(f"main-branch pull_request parameters must set {flag}: true")
        rule_types = _ruleset_rule_types(branch)
        for required in ("deletion", "non_fast_forward", "pull_request"):
            if required not in rule_types:
                problems.append(f"main-branch ruleset missing rule: {required}")
        contexts: list[str] = []
        strict_ok = False
        rules = branch.get("rules")
        if isinstance(rules, list):
            for rule in rules:
                if not isinstance(rule, dict) or rule.get("type") != "required_status_checks":
                    continue
                params = rule.get("parameters")
                if isinstance(params, dict):
                    strict_ok = params.get("strict_required_status_checks_policy") is True
                    checks = params.get("required_status_checks")
                    if isinstance(checks, list):
                        contexts = [
                            str(c["context"])
                            for c in checks
                            if isinstance(c, dict) and "context" in c
                        ]
        if set(contexts) != set(EXPECTED_REQUIRED_CONTEXTS) or len(contexts) != len(
            EXPECTED_REQUIRED_CONTEXTS
        ):
            problems.append(
                "main-branch required contexts drift: "
                f"missing={sorted(set(EXPECTED_REQUIRED_CONTEXTS) - set(contexts))} "
                f"extra={sorted(set(contexts) - set(EXPECTED_REQUIRED_CONTEXTS))}"
            )
        if not strict_ok:
            problems.append("main-branch ruleset must use strict required status checks")

    # ADR-062 tag split (PAND-149): bypass_actors applies to every rule
    # in a ruleset, so immutability (no deletion/force-update, binds
    # everyone) and creation (Owner only) must live in separate files.
    immutable = _load_json_file(github / "rulesets" / "release-tags-immutable.json")
    if immutable is None:
        problems.append("rulesets/release-tags-immutable.json missing or invalid JSON")
    else:
        problems.extend(
            _ruleset_header_problems(immutable, "release-tags-immutable", "tag", TAG_REF_INCLUDE)
        )
        immutable_types = _ruleset_rule_types(immutable)
        if immutable_types != ["deletion", "non_fast_forward", "update"]:
            problems.append(
                "release-tags-immutable ruleset must carry exactly "
                "deletion/non_fast_forward/update rules "
                "(creation lives in release-tags-creation.json)"
            )
        update_params = _ruleset_parameters(immutable, "update")
        if update_params is None or update_params.get("update_allows_fetch_and_merge") is not False:
            problems.append(
                "release-tags-immutable update rule must set update_allows_fetch_and_merge: false"
            )

    creation = _load_json_file(github / "rulesets" / "release-tags-creation.json")
    if creation is None:
        problems.append("rulesets/release-tags-creation.json missing or invalid JSON")
    else:
        # Header check minus the shared bypass==[] assertion: this
        # ruleset's whole purpose is the single Owner bypass actor.
        if creation.get("enforcement") != "active":
            problems.append("release-tags-creation ruleset enforcement must be active")
        if creation.get("target") != "tag":
            problems.append("release-tags-creation ruleset target must be tag")
        if _ruleset_include(creation) != TAG_REF_INCLUDE:
            problems.append(
                f"release-tags-creation ruleset conditions must include exactly {TAG_REF_INCLUDE}"
            )
        if _ruleset_exclude(creation) != []:
            problems.append("release-tags-creation ruleset conditions exclude must be []")
        bypass = creation.get("bypass_actors")
        if (
            not isinstance(bypass, list)
            or len(bypass) != 1
            or not isinstance(bypass[0], dict)
            or bypass[0].get("actor_type") != "User"
            or bypass[0].get("bypass_mode") != "always"
            or type(bypass[0].get("actor_id")) is not int
            or bypass[0].get("actor_id") != TAG_OWNER_ACTOR_ID
        ):
            problems.append(
                "release-tags-creation bypass_actors must be exactly the Owner "
                "User actor (actor_type=User, bypass_mode=always, pinned actor_id)"
            )
        creation_types = _ruleset_rule_types(creation)
        if creation_types != ["creation"]:
            problems.append(
                "release-tags-creation ruleset must carry exactly the creation rule "
                "(deletion/non_fast_forward/update belong to the immutable ruleset)"
            )
        elif _ruleset_parameters(creation, "creation") is not None:
            problems.append("release-tags-creation creation rule must not carry parameters")

    codeowners_path = github / "CODEOWNERS"
    if not codeowners_path.is_file():
        problems.append("CODEOWNERS missing")
    else:
        entries: dict[str, list[str]] = {}
        for line in _read(codeowners_path).splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            tokens = stripped.split()
            if len(tokens) < 2:
                problems.append(f"CODEOWNERS entry without owner: {tokens[0] if tokens else line}")
                continue
            entries[tokens[0]] = tokens[1:]
            for token in tokens[1:]:
                if not CODEOWNER_TOKEN_RE.match(token):
                    problems.append(f"CODEOWNERS invalid owner token: {token}")
        for required_path in REQUIRED_CODEOWNER_PATHS:
            if required_path not in entries:
                problems.append(f"CODEOWNERS missing explicit entry: {required_path}")

    dependabot_path = github / "dependabot.yml"
    if not dependabot_path.is_file():
        problems.append("dependabot.yml missing")
    else:
        dependabot = _load_yaml_file(dependabot_path)
        if dependabot is None:
            problems.append("dependabot.yml invalid YAML or PyYAML unavailable")
        else:
            if dependabot.get("version") != 2:
                problems.append("dependabot.yml missing: version: 2")
            updates = dependabot.get("updates")
            if not isinstance(updates, list):
                problems.append("dependabot.yml updates must be a list")
            else:
                ecosystems: set[str] = set()
                for update in updates:
                    if not isinstance(update, dict):
                        problems.append("dependabot.yml update entry must be a mapping")
                        continue
                    ecosystem = update.get("package-ecosystem")
                    if isinstance(ecosystem, str):
                        ecosystems.add(ecosystem)
                    schedule = update.get("schedule")
                    if not isinstance(schedule, dict) or "interval" not in schedule:
                        problems.append("dependabot.yml update missing schedule.interval")
                for ecosystem in ("github-actions", "pip", "npm"):
                    if ecosystem not in ecosystems:
                        problems.append(f"dependabot.yml missing ecosystem: {ecosystem}")

    codeql_path = github / "workflows" / "codeql.yml"
    if not codeql_path.is_file():
        problems.append("workflows/codeql.yml missing")
    else:
        codeql_doc = _load_yaml_file(codeql_path)
        if codeql_doc is None:
            problems.append("workflows/codeql.yml invalid YAML or PyYAML unavailable")
        else:
            permissions = codeql_doc.get("permissions")
            if not isinstance(permissions, dict):
                problems.append("workflows/codeql.yml permissions must be a mapping")
            else:
                if permissions.get("contents") != "read":
                    problems.append("workflows/codeql.yml permissions contents must be read")
                if permissions.get("security-events") != "write":
                    problems.append(
                        "workflows/codeql.yml permissions must grant security-events: write"
                    )
                for perm_name, perm_value in permissions.items():
                    if perm_value == "write" and perm_name != "security-events":
                        problems.append(
                            f"workflows/codeql.yml unexpected write permission: {perm_name}"
                        )
            jobs = codeql_doc.get("jobs")
            analyze = jobs.get("analyze") if isinstance(jobs, dict) else None
            steps = analyze.get("steps") if isinstance(analyze, dict) else None
            if not isinstance(steps, list):
                problems.append("workflows/codeql.yml analyze job steps missing")
            else:
                uses_list = [
                    str(step["uses"])
                    for step in steps
                    if isinstance(step, dict) and isinstance(step.get("uses"), str)
                ]
                for action in ("github/codeql-action/init", "github/codeql-action/analyze"):
                    matched = [u for u in uses_list if u.startswith(action + "@")]
                    if not matched:
                        problems.append(f"workflows/codeql.yml missing step: {action}")
                    elif not all(
                        re.fullmatch(r"[0-9a-f]{40}", u.split("@", 1)[1].strip()) for u in matched
                    ):
                        problems.append(f"workflows/codeql.yml {action} must be SHA-pinned")
                checkout_steps = [
                    step
                    for step in steps
                    if isinstance(step, dict)
                    and str(step.get("uses", "")).startswith("actions/checkout@")
                ]
                if not checkout_steps:
                    problems.append("workflows/codeql.yml missing checkout step")
                for step in checkout_steps:
                    with_block = step.get("with")
                    if (
                        not isinstance(with_block, dict)
                        or with_block.get("persist-credentials") is not False
                    ):
                        problems.append(
                            "workflows/codeql.yml checkout must set persist-credentials: false"
                        )

    readme_path = github / "rulesets" / "README.md"
    if not readme_path.is_file():
        problems.append("rulesets/README.md missing")
    else:
        readme_text = _read(readme_path).lower()
        if "not_applied" not in readme_text:
            problems.append("rulesets/README.md must state NOT_APPLIED")
        if "squash" not in readme_text:
            problems.append("rulesets/README.md must document the squash-disabled setting")

    ci_path = github / "workflows" / "ci.yml"
    if not ci_path.is_file():
        problems.append("workflows/ci.yml missing (cannot check context drift)")
    else:
        ci_doc = _load_yaml_file(ci_path)
        if ci_doc is None:
            problems.append("workflows/ci.yml invalid YAML or PyYAML unavailable")
        else:
            jobs = ci_doc.get("jobs")
            if not isinstance(jobs, dict):
                problems.append("workflows/ci.yml jobs must be a mapping")
            else:
                expanded = _ci_job_contexts(jobs)
                expected = set(EXPECTED_REQUIRED_CONTEXTS)
                if expanded != expected:
                    problems.append(
                        "ci.yml expanded job contexts drift: "
                        f"missing={sorted(expected - expanded)} extra={sorted(expanded - expected)}"
                    )
                guard = jobs.get("ci-guard")
                needs_raw = guard.get("needs") if isinstance(guard, dict) else None
                needs_list = (
                    needs_raw
                    if isinstance(needs_raw, list)
                    else [needs_raw]
                    if isinstance(needs_raw, str)
                    else []
                )
                expected_needs = set(jobs) - {"ci-guard"}
                if set(map(str, needs_list)) != expected_needs:
                    problems.append(
                        "ci-guard must need every other job: "
                        f"missing={sorted(expected_needs - set(map(str, needs_list)))} "
                        f"extra={sorted(set(map(str, needs_list)) - expected_needs)}"
                    )

    if problems:
        return False, "repository protection-as-code invalid: " + "; ".join(problems)
    return (
        True,
        "NOT_APPLIED: protection-as-code valid locally"
        " (rulesets, CODEOWNERS, dependabot, CodeQL); live GitHub settings"
        " not applied by this slice — Owner approval required",
    )


def _check_repository_protection() -> CheckResult:
    passed, detail = _validate_repository_protection(REPO_ROOT)
    return CheckResult("repository-protection", passed, detail)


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
    checks.append(_check_repository_protection())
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


def _check_release_notes(name: str) -> CheckResult:
    version = _target_release_version()
    notes_name = f"v{version}.md" if version else "?"
    notes = REPO_ROOT / ".github" / "release-notes" / notes_name
    if version is None:
        return CheckResult(name, False, "cannot derive target version from pyproject.toml")
    if not notes.is_file():
        return CheckResult(name, False, f"{notes_name} release notes missing")
    text = _read(notes).lower()
    markers = [m for m in PRETAG_MARKERS if m in text]
    return CheckResult(
        name,
        not markers,
        f"pre-tag markers found: {markers}" if markers else "clean",
    )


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
    checks.append(_check_release_notes("rc-release-notes"))
    failed_ci = [c.name for c in ci_checks if not c.passed]
    checks.append(
        CheckResult(
            "rc-ci-prerequisites",
            not failed_ci,
            f"CI checks failing: {failed_ci}" if failed_ci else "CI checks green",
        )
    )
    checks.append(_check_rc_exceptions(current_digest))
    checks.append(_check_rc_live_evidence())
    return checks


def _standard_ledger_check(text: str) -> CheckResult:
    """Standard-tier ledger gate over raw ledger text (pure, testable)."""
    statuses, _modes, problems = _parse_ledger_gate_rows(text, column=STANDARD_SCOPE_COLUMN)
    unverified = sorted(
        gate for gate, status in statuses.items() if status not in STANDARD_PASS_STATUSES
    )
    passed = not problems and not unverified and len(statuses) == 15
    if passed:
        detail = "all R-01..R-15 standard_tier_status PASS/DRESS_REHEARSAL_PASS"
    else:
        detail = f"unverified gates: {unverified}"
        if problems:
            detail += f"; structural problems: {problems}"
    return CheckResult("standard-ledger-all-pass", passed, detail)


def run_standard_checks(
    ci_checks: list[CheckResult], current_digest: str | None = None
) -> list[CheckResult]:
    """Hermetic Standard Release checks (ADR-062): CI + standard column.

    Strictly offline: reuses the local CI checks and ledger parsing
    only — no GitHub API or network access of any kind.
    """
    checks: list[CheckResult] = []
    checks.append(
        _standard_ledger_check(_read(REPO_ROOT / "docs" / "33_RELEASE_EVIDENCE_LEDGER.md"))
    )
    checks.append(_check_release_notes("standard-release-notes"))
    failed_ci = [c.name for c in ci_checks if not c.passed]
    checks.append(
        CheckResult(
            "standard-ci-prerequisites",
            not failed_ci,
            f"CI checks failing: {failed_ci}" if failed_ci else "CI checks green",
        )
    )
    exceptions = _check_rc_exceptions(current_digest)
    checks.append(CheckResult("standard-exceptions-valid", exceptions.passed, exceptions.detail))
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
        fields = dict(
            re.findall(r"(severity|digest|expires|issued|owner|mitigation)=([^\s;|]+)", line)
        )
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


def _git_commit_time(digest: str) -> datetime | None:
    """Commit time of a full-hex digest, or None when unavailable."""
    if not FULL_HEX_DIGEST_RE.fullmatch(digest):
        return None
    out = _git_output(["show", "-s", "--format=%cI", digest])
    if out is None:
        return None
    try:
        parsed = datetime.fromisoformat(out.strip())
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None and parsed.utcoffset() is not None else None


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
        # 30-day window anchor (C7b): explicit issued= when stamped,
        # else the scoped digest's commit time. An unparsable issued=
        # blocks, and so does an unresolvable anchor (digest outside
        # local history, shallow/no-git checkout) — the ledger path
        # never silently skips the window. Direct callers of
        # evaluate_release_exception keep the anchorless behavior.
        issued_at: datetime | None = None
        issued_invalid = False
        if record.get("issued"):
            try:
                issued_at = datetime.fromisoformat(record["issued"].replace("Z", "+00:00"))
            except ValueError:
                issued_invalid = True
        elif digest is not None:
            issued_at = _git_commit_time(digest)
            if issued_at is None:
                issued_invalid = True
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
            issued_at=issued_at,
            scoped_artifact_digest=digest,
            current_artifact_digest=current_for_evaluator,
            owner=record.get("owner"),
            mitigation=record.get("mitigation"),
            now=now,
        )
        if issued_invalid and "exception_window_invalid" not in reasons:
            reasons = (*reasons, "exception_window_invalid")
            blocked = True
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
    group.add_argument("--mode", choices=["ci", "rc", "standard"], default="ci")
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
    elif mode == "standard":
        checks = checks + run_standard_checks(checks, args.current_digest)
    passed = all(c.passed for c in checks)
    verdict: str
    if mode == "ci":
        verdict = "CI_CHECKS_PASS" if passed else "CI_CHECKS_FAIL"
        exit_code = 0 if passed else 1
    elif mode == "standard":
        # Standard tier never emits PRODUCTION_READY (ADR-062 anti-downgrade).
        verdict = "STANDARD_RELEASE_VERIFIED" if passed else "STANDARD_RELEASE_REFUSED"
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
