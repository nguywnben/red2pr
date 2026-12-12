"""C7b (PAND-62) auditor honesty: rehearsal refusal, 30-day window,
repository-protection-as-code validation (negative cases included).
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
VERIFIER_PATH = REPO_ROOT / "deploy" / "security" / "verify_release_readiness.py"

PROTECTION_FILES = (
    ".github/rulesets/main-branch.json",
    ".github/rulesets/release-tags.json",
    ".github/rulesets/README.md",
    ".github/CODEOWNERS",
    ".github/dependabot.yml",
    ".github/workflows/codeql.yml",
    ".github/workflows/ci.yml",
)


def _load_verifier() -> Any:
    spec = importlib.util.spec_from_file_location("red2pr_verify_pand62", VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _copy_protection_tree(destination: Path) -> None:
    for relative in PROTECTION_FILES:
        source = REPO_ROOT / relative
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)


def test_rehearsal_evidence_refused_for_live_gates() -> None:
    verifier = _load_verifier()
    for gate in verifier.LIVE_EVIDENCE_GATES:
        for mode in ("DRESS_REHEARSAL", "REHEARSAL", "dress", " Dress_Rehearsal "):
            reasons = verifier.live_gate_refusal_reasons(gate, "PASS", mode)
            assert reasons == (f"rehearsal_evidence_cannot_satisfy_live_gate:{gate}",), (
                gate,
                mode,
            )
        assert verifier.live_gate_refusal_reasons(gate, "PASS", "LIVE") == ()
        assert verifier.live_gate_refusal_reasons(gate, "PASS", "live") == ()


def test_undeclared_live_evidence_refused_and_scope() -> None:
    verifier = _load_verifier()
    for gate in ("R-02", "R-03", "R-04", "R-06", "R-08"):
        for mode in (None, "", "UNKNOWN"):
            assert verifier.live_gate_refusal_reasons(gate, "PASS", mode) == (
                f"live_evidence_mode_undeclared:{gate}",
            )
    # Non-live gates and non-PASS statuses are governed elsewhere.
    assert verifier.live_gate_refusal_reasons("R-09", "PASS", "DRESS_REHEARSAL") == ()
    assert verifier.live_gate_refusal_reasons("R-02", "BLOCKED", "DRESS_REHEARSAL") == ()
    assert verifier.live_gate_refusal_reasons("R-02", None, None) == ()


def test_rc_live_evidence_refuses_current_undeclared_ledger() -> None:
    verifier = _load_verifier()
    modes = verifier._ledger_gate_evidence_modes()
    check = verifier._check_rc_live_evidence()
    if any(modes.get(gate, "").upper() == "LIVE" for gate in verifier.LIVE_EVIDENCE_GATES):
        # C8 has stamped live evidence; every live gate must declare it.
        assert check.passed is True, check.detail
    else:
        # Today no ledger row declares evidence_mode=LIVE, so rc must
        # refuse to call the five live gates PASS (C8 tripwire).
        assert check.passed is False
        for gate in verifier.LIVE_EVIDENCE_GATES:
            assert gate in check.detail


def test_exception_window_enforced_at_30_days() -> None:
    verifier = _load_verifier()
    now = datetime(2026, 12, 12, tzinfo=UTC)
    digest = "a" * 64
    base = {
        "severity": "HIGH",
        "scoped_artifact_digest": digest,
        "current_artifact_digest": digest,
        "owner": "owner",
        "mitigation": "mitigation",
        "now": now,
    }
    # Exactly 30 days is inside the window.
    blocked, reasons = verifier.evaluate_release_exception(
        expires_at=now + timedelta(days=30), issued_at=now, **base
    )
    assert blocked is False, reasons
    # One second past the window blocks.
    blocked, reasons = verifier.evaluate_release_exception(
        expires_at=now + timedelta(days=30, seconds=1), issued_at=now, **base
    )
    assert blocked is True
    assert "exception_window_exceeds_maximum" in reasons
    # Expiry at or before issue is not a valid window.
    blocked, reasons = verifier.evaluate_release_exception(expires_at=now, issued_at=now, **base)
    assert blocked is True
    assert "exception_window_invalid" in reasons
    assert "exception_window_exceeds_maximum" not in reasons
    # Naive issued_at blocks structurally (never TypeError).
    blocked, reasons = verifier.evaluate_release_exception(
        expires_at=now + timedelta(days=7),
        issued_at=datetime(2026, 12, 12),
        **base,
    )
    assert blocked is True
    assert "exception_window_invalid" in reasons


def test_exception_without_issue_anchor_keeps_prior_behavior() -> None:
    verifier = _load_verifier()
    now = datetime(2026, 12, 12, tzinfo=UTC)
    digest = "a" * 64
    # Direct callers without an anchor (SEC-039 shape) are unchanged:
    # a far-future expiry is not blocked by a window nobody supplied.
    blocked, _reasons = verifier.evaluate_release_exception(
        severity="HIGH",
        expires_at=now + timedelta(days=3650),
        scoped_artifact_digest=digest,
        current_artifact_digest=digest,
        owner="owner",
        mitigation="mitigation",
        now=now,
    )
    assert blocked is False


def test_ledger_exception_window_anchored_on_scoped_digest() -> None:
    verifier = _load_verifier()
    records = verifier._ledger_exceptions()
    assert records, "evidence ledger must carry machine-checked exception records"
    scoped_digest = records[0]["digest"]
    # Real ledger records (expires 2027-01-10, scoped-digest commit
    # 2026-12-11) sit inside the 30-day window and validate.
    matched = verifier._check_rc_exceptions(current_digest=scoped_digest)
    assert matched.passed is True, matched.detail

    # A stamped issued= 40 days before expiry blocks through the
    # live ledger path even when the digest scope matches.
    verifier._ledger_exceptions = lambda: [
        {
            "severity": "HIGH",
            "digest": scoped_digest,
            "expires": "2027-01-10T00:00:00+00:00",
            "issued": "2026-12-01T00:00:00+00:00",
            "owner": "sec-owner",
            "mitigation": "compensating control in place",
        }
    ]
    over_window = verifier._check_rc_exceptions(current_digest=scoped_digest)
    assert over_window.passed is False
    assert "exception_window_exceeds_maximum" in over_window.detail

    # An unparsable issued= blocks instead of silently skipping.
    verifier._ledger_exceptions = lambda: [
        {
            "severity": "HIGH",
            "digest": scoped_digest,
            "expires": "2027-01-10T00:00:00+00:00",
            "issued": "not-a-date",
            "owner": "sec-owner",
            "mitigation": "compensating control in place",
        }
    ]
    invalid = verifier._check_rc_exceptions(current_digest=scoped_digest)
    assert invalid.passed is False
    assert "exception_window_invalid" in invalid.detail


def test_repository_protection_as_code_valid_but_not_applied() -> None:
    verifier = _load_verifier()
    passed, detail = verifier._validate_repository_protection(REPO_ROOT)
    assert passed is True, detail
    assert detail.startswith("NOT_APPLIED:")
    check = verifier._check_repository_protection()
    assert check.passed is True, check.detail
    assert check.name == "repository-protection"


def test_required_contexts_match_ruleset_and_ci() -> None:
    verifier = _load_verifier()
    assert len(verifier.EXPECTED_REQUIRED_CONTEXTS) == 20
    assert len(set(verifier.EXPECTED_REQUIRED_CONTEXTS)) == 20
    ruleset = json.loads(
        (REPO_ROOT / ".github" / "rulesets" / "main-branch.json").read_text(encoding="utf-8")
    )
    contexts = [
        entry["context"]
        for rule in ruleset["rules"]
        if rule["type"] == "required_status_checks"
        for entry in rule["parameters"]["required_status_checks"]
    ]
    assert set(contexts) == set(verifier.EXPECTED_REQUIRED_CONTEXTS)
    ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for marker in verifier.MATRIX_CONTEXT_MARKERS:
        assert marker in ci_text


def test_repository_protection_negative_cases(tmp_path: Path) -> None:
    verifier = _load_verifier()

    def fresh_tree() -> Path:
        tree = tmp_path / f"case-{len(list(tmp_path.iterdir()))}"
        tree.mkdir(parents=True)
        _copy_protection_tree(tree)
        valid, detail = verifier._validate_repository_protection(tree)
        assert valid is True, detail
        return tree

    # Missing required context in the branch ruleset.
    tree = fresh_tree()
    branch_path = tree / ".github" / "rulesets" / "main-branch.json"
    branch = json.loads(branch_path.read_text(encoding="utf-8"))
    for rule in branch["rules"]:
        if rule["type"] == "required_status_checks":
            rule["parameters"]["required_status_checks"] = rule["parameters"][
                "required_status_checks"
            ][:-1]
    branch_path.write_text(json.dumps(branch), encoding="utf-8")
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "required contexts drift" in detail

    # Force-push allowed again (non_fast_forward rule removed).
    tree = fresh_tree()
    branch_path = tree / ".github" / "rulesets" / "main-branch.json"
    branch = json.loads(branch_path.read_text(encoding="utf-8"))
    branch["rules"] = [r for r in branch["rules"] if r["type"] != "non_fast_forward"]
    branch_path.write_text(json.dumps(branch), encoding="utf-8")
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "non_fast_forward" in detail

    # CODEOWNERS without any @owner entry.
    tree = fresh_tree()
    (tree / ".github" / "CODEOWNERS").write_text("* somebody\n", encoding="utf-8")
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "CODEOWNERS" in detail

    # CodeQL workflow removed.
    tree = fresh_tree()
    (tree / ".github" / "workflows" / "codeql.yml").unlink()
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "codeql" in detail

    # Rulesets README no longer states NOT_APPLIED / squash setting.
    tree = fresh_tree()
    (tree / ".github" / "rulesets" / "README.md").write_text("protection\n", encoding="utf-8")
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "NOT_APPLIED" in detail

    # CI job renamed: a plain required context disappears from ci.yml.
    tree = fresh_tree()
    ci_path = tree / ".github" / "workflows" / "ci.yml"
    ci_path.write_text(
        ci_path.read_text(encoding="utf-8").replace("Quickstart smoke test", "Renamed job"),
        encoding="utf-8",
    )
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "ci.yml job name missing" in detail

    # Dependabot ecosystems present only in comments must not pass.
    tree = fresh_tree()
    (tree / ".github" / "dependabot.yml").write_text(
        '# version: 2 package-ecosystem: "github-actions" pip npm\nupdates: []\n',
        encoding="utf-8",
    )
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "dependabot.yml missing" in detail

    # CodeQL tokens present only in comments (empty jobs) must not pass.
    tree = fresh_tree()
    (tree / ".github" / "workflows" / "codeql.yml").write_text(
        "# github/codeql-action/init@v4 github/codeql-action/analyze@v4\n"
        "# security-events: write\njobs: {}\n",
        encoding="utf-8",
    )
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "codeql.yml missing" in detail

    # CODEOWNERS reduced to a lone wildcard @owner must not pass:
    # explicit sensitive-path entries are required.
    tree = fresh_tree()
    (tree / ".github" / "CODEOWNERS").write_text("* @nguywnben\n", encoding="utf-8")
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "CODEOWNERS missing explicit entry" in detail

    # CI job renamed only in its parenthesized suffix must fail the
    # exact-name check (prefix matching previously hid this).
    tree = fresh_tree()
    ci_path = tree / ".github" / "workflows" / "ci.yml"
    ci_path.write_text(
        ci_path.read_text(encoding="utf-8").replace(
            "PowerShell installer dry-run contracts (pwsh)",
            "PowerShell installer dry-run contracts (pwsh-renamed)",
        ),
        encoding="utf-8",
    )
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "ci.yml job name missing" in detail


def test_ci_checks_include_repository_protection() -> None:
    verifier = _load_verifier()
    checks = verifier.run_ci_checks()
    by_name = {c.name: c for c in checks}
    assert "repository-protection" in by_name
    failing = [c.name for c in checks if not c.passed]
    assert failing == [], failing
