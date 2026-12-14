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

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
VERIFIER_PATH = REPO_ROOT / "deploy" / "security" / "verify_release_readiness.py"

PROTECTION_FILES = (
    ".github/rulesets/main-branch.json",
    ".github/rulesets/release-tags-immutable.json",
    ".github/rulesets/release-tags-creation.json",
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
    """C8 tripwire on the real ledger: no live gate without LIVE evidence
    can let ``--mode rc`` pass, whichever way the ledger records it.

    A live gate that is not backed by ``evidence_mode=LIVE`` is refused
    either by ``rc-live-evidence`` (it reads ``PASS``) or by
    ``rc-ledger-all-pass`` (it honestly reads a non-PASS status such as
    ``EXTERNAL_GATE``). Both paths must name the gate; neither may be
    satisfied by rehearsal evidence.
    """
    verifier = _load_verifier()
    ledger = (REPO_ROOT / "docs" / "33_RELEASE_EVIDENCE_LEDGER.md").read_text(encoding="utf-8")
    statuses, modes, problems = verifier._parse_ledger_gate_rows(ledger)
    assert problems == [], problems
    live_check = verifier._check_rc_live_evidence()
    rc_checks = {c.name: c for c in verifier.run_rc_checks([])}
    all_pass_check = rc_checks["rc-ledger-all-pass"]
    unbacked_pass: list[str] = []
    for gate in verifier.LIVE_EVIDENCE_GATES:
        live_backed = modes.get(gate, "").upper() == "LIVE"
        if live_backed:
            continue
        if statuses.get(gate) == "PASS":
            unbacked_pass.append(gate)
            assert gate in live_check.detail, (gate, live_check.detail)
        else:
            # Honest non-PASS record: the all-PASS gate must refuse it.
            assert all_pass_check.passed is False
            assert gate in all_pass_check.detail, (gate, all_pass_check.detail)
            if live_check.passed:
                # The passing detail must list it as not PASS, never as
                # LIVE-backed.
                not_pass_part = live_check.detail.partition("not PASS")[2]
                assert gate in not_pass_part, (gate, live_check.detail)
                assert gate not in live_check.detail.partition("not PASS")[0]
    # PAND-82 tripwire (Security Auditor backlog): the current ledger
    # must carry no live-gate PASS that lacks LIVE-mode evidence. The
    # equivalence below still proves the checker refuses such a state;
    # this assert makes the state itself a test failure instead of a
    # tolerated condition.
    assert unbacked_pass == [], unbacked_pass
    assert live_check.passed is (not unbacked_pass), live_check.detail
    if not all(modes.get(g, "").upper() == "LIVE" for g in verifier.LIVE_EVIDENCE_GATES):
        assert not (live_check.passed and all_pass_check.passed)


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
    # Future-dated issued_at blocks: a waiver stamped a year ahead
    # must not validate today with a 394-day effective lifetime.
    blocked, reasons = verifier.evaluate_release_exception(
        expires_at=now + timedelta(days=394),
        issued_at=now + timedelta(days=365),
        **base,
    )
    assert blocked is True
    assert "exception_window_invalid" in reasons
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
    # PAND-147 retire-waiver readiness: deterministic synthetic fixture
    # instead of assuming the live ledger carries exception records (G4
    # retires the permanent Wave 2-3 waivers under ADR-062). Every
    # evaluate_release_exception/_check_rc_exceptions invariant below
    # is unchanged.
    scoped_digest = "a" * 64
    fixture_now = datetime.now(tz=UTC)
    verifier._ledger_exceptions = lambda: [
        {
            "severity": "HIGH",
            "digest": scoped_digest,
            "expires": (fixture_now + timedelta(days=20)).isoformat(),
            "issued": (fixture_now - timedelta(days=1)).isoformat(),
            "owner": "sec-owner",
            "mitigation": "compensating control in place",
        }
    ]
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

    # No stamped issued= and a digest outside local history: the
    # anchor cannot resolve, so the ledger path blocks instead of
    # silently skipping the window (far-future expiry included).
    synthetic_digest = "c" * 64
    verifier._ledger_exceptions = lambda: [
        {
            "severity": "HIGH",
            "digest": synthetic_digest,
            "expires": "2030-01-10T00:00:00+00:00",
            "owner": "sec-owner",
            "mitigation": "compensating control in place",
        }
    ]
    unanchored = verifier._check_rc_exceptions(current_digest=synthetic_digest)
    assert unanchored.passed is False
    assert "exception_window_invalid" in unanchored.detail


def test_ledger_parser_exact_tokens_and_rows() -> None:
    """Security Auditor M2: full-token capture, one-pass rows, no merging."""
    verifier = _load_verifier()

    # PAND-147: rows resolve by explicit header name (rc_scope_status
    # rightmost), never blind last-cell position.
    header = "| Gate ID | x | evidence | rc_scope_status |\n|---|---|---|---|"

    def row(gate: str, status: str, extra: str = "") -> str:
        return f"| {gate} | x | {extra} | {status} |"

    def parse(text: str) -> tuple[dict[str, str], dict[str, str], list[str]]:
        result: tuple[dict[str, str], dict[str, str], list[str]] = verifier._parse_ledger_gate_rows(
            f"{header}\n{text}"
        )
        return result

    # LIVE2 / LIVE-foo must parse whole and refuse as undeclared.
    for token in ("LIVE2", "LIVE-foo", "LIVE_REHEARSAL"):
        statuses, modes, problems = parse(row("R-02", "PASS", f"evidence_mode={token}"))
        assert problems == []
        assert modes["R-02"] == token
        assert verifier.live_gate_refusal_reasons("R-02", statuses["R-02"], modes["R-02"]) == (
            "live_evidence_mode_undeclared:R-02",
        )
    # Exact LIVE parses and satisfies.
    statuses, modes, problems = parse(row("R-02", "PASS", "evidence_mode=LIVE"))
    assert problems == []
    assert verifier.live_gate_refusal_reasons("R-02", statuses["R-02"], modes["R-02"]) == ()
    # Multiple tokens in one row fail closed (first-token smuggling).
    _statuses, _modes, problems = parse(
        row("R-02", "PASS", "not evidence_mode=LIVE; actual evidence_mode=DRESS_REHEARSAL")
    )
    assert problems == ["multiple_evidence_modes:R-02"]
    # Duplicate gate rows fail closed instead of merging status/mode.
    text = row("R-02", "PASS", "evidence_mode=LIVE") + "\n" + row("R-02", "PASS")
    _statuses, _modes, problems = parse(text)
    assert problems == ["duplicate_ledger_gate_row:R-02"]


def test_standard_parser_header_resolved_never_leaks_into_rc() -> None:
    """PAND-147 anti-downgrade: --mode rc reads rc_scope_status by header
    name only; the Standard column can never satisfy it (and vice versa).
    """
    verifier = _load_verifier()
    header = "| Gate ID | x | standard_tier_status | rc_scope_status |\n|---|---|---|---|"
    text = f"{header}\n| R-02 | x | PASS | EXTERNAL_GATE |"
    rc_statuses, _modes, problems = verifier._parse_ledger_gate_rows(text)
    assert problems == []
    assert rc_statuses["R-02"] == "EXTERNAL_GATE"
    std_statuses, _m, problems = verifier._parse_ledger_gate_rows(
        text, column=verifier.STANDARD_SCOPE_COLUMN
    )
    assert problems == []
    assert std_statuses["R-02"] == "PASS"
    # rc_scope_status must stay rightmost (defense-in-depth).
    swapped = (
        "| Gate ID | x | rc_scope_status | standard_tier_status |\n"
        "|---|---|---|---|\n"
        "| R-02 | x | EXTERNAL_GATE | PASS |"
    )
    _s, _m, problems = verifier._parse_ledger_gate_rows(swapped)
    assert problems == ["rc_scope_status_not_rightmost"]
    # Headerless text fails closed for every column (no cells[-1] fallback).
    _s, _m, problems = verifier._parse_ledger_gate_rows("| R-02 | x | PASS |")
    assert problems == ["missing_ledger_column:rc_scope_status"]
    # Pre-G4 ledger shape (RC column only): Standard fails closed.
    rc_only = "| Gate ID | x | rc_scope_status |\n|---|---|---|\n| R-02 | x | PASS |"
    std_statuses, _m, problems = verifier._parse_ledger_gate_rows(
        rc_only, column=verifier.STANDARD_SCOPE_COLUMN
    )
    assert std_statuses == {}
    assert problems == ["missing_ledger_column:standard_tier_status"]


def test_standard_ledger_check_synthetic_fixture() -> None:
    """PAND-147: synthetic all-standard-pass ledger verifies; any FAIL refuses."""
    verifier = _load_verifier()
    header = "| Gate ID | x | standard_tier_status | rc_scope_status |"
    rows = "\n".join(
        "| R-{:02d} | x | {} | EXTERNAL_GATE |".format(
            n, "DRESS_REHEARSAL_PASS" if n in {2, 3, 4, 6, 8} else "PASS"
        )
        for n in range(1, 16)
    )
    check = verifier._standard_ledger_check(f"{header}\n{rows}")
    assert check.passed is True, check.detail
    failed = f"{header}\n{rows.replace('| PASS | EXTERNAL_GATE |', '| FAIL | EXTERNAL_GATE |', 1)}"
    check = verifier._standard_ledger_check(failed)
    assert check.passed is False
    assert "R-01" in check.detail


def test_standard_mode_verifies_post_g4_ledger_and_refuses_pre_g4_shape(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """PAND-147/PAND-149: the pre-G4 ledger shape (no standard column)
    refuses cleanly, and the live post-G4 ledger verifies STANDARD —
    never emitting PRODUCTION_READY in either direction."""
    verifier = _load_verifier()
    assert "tag pending" in verifier.PRETAG_MARKERS
    assert len(verifier.PRETAG_MARKERS) == 10
    pre_g4 = verifier._standard_ledger_check(
        "| Gate ID | x | rc_scope_status |\n|---|---|---|\n| R-01 | x | PASS |"
    )
    assert pre_g4.passed is False
    assert "missing_ledger_column:standard_tier_status" in pre_g4.detail
    assert verifier.main(["--mode", "standard"]) == 0
    out = capsys.readouterr().out
    assert "STANDARD_RELEASE_VERIFIED" in out
    assert "PRODUCTION_READY" not in out
    assert verifier.main(["--mode", "standard", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == "standard"
    assert payload["verdict"] == "STANDARD_RELEASE_VERIFIED"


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
    ci_doc = verifier._load_yaml_file(REPO_ROOT / ".github" / "workflows" / "ci.yml")
    assert ci_doc is not None
    jobs = ci_doc["jobs"]
    assert isinstance(jobs, dict)
    assert verifier._ci_job_contexts(jobs) == set(verifier.EXPECTED_REQUIRED_CONTEXTS)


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
    assert "ci.yml expanded job contexts drift" in detail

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
    assert "workflows/codeql.yml" in detail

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
    assert "ci.yml expanded job contexts drift" in detail

    # --- Security Auditor M3: protection semantics, not just presence.
    def tamper_ruleset(file_name: str, mutate: Any) -> tuple[bool, str]:
        fresh = fresh_tree()
        path = fresh / ".github" / "rulesets" / file_name
        document = json.loads(path.read_text(encoding="utf-8"))
        mutate(document)
        path.write_text(json.dumps(document), encoding="utf-8")
        result: tuple[bool, str] = verifier._validate_repository_protection(fresh)
        return result

    passed, detail = tamper_ruleset(
        "main-branch.json", lambda d: d.__setitem__("enforcement", "evaluate")
    )
    assert passed is False
    assert "enforcement must be active" in detail

    passed, detail = tamper_ruleset(
        "main-branch.json", lambda d: d.__setitem__("bypass_actors", [{"actor_type": "always"}])
    )
    assert passed is False
    assert "bypass_actors must be []" in detail

    def weaken_pr(document: dict[str, Any]) -> None:
        for rule in document["rules"]:
            if rule["type"] == "pull_request":
                rule["parameters"]["required_approving_review_count"] = 0
                rule["parameters"]["require_code_owner_review"] = False

    passed, detail = tamper_ruleset("main-branch.json", weaken_pr)
    assert passed is False
    assert "pull_request" in detail

    def widen_tags(document: dict[str, Any]) -> None:
        document["conditions"]["ref_name"]["include"] = ["v*", "*"]

    passed, detail = tamper_ruleset("release-tags-immutable.json", widen_tags)
    assert passed is False
    assert "conditions must include exactly" in detail

    # ADR-062 split (PAND-149): an Owner bypass on the immutable ruleset
    # would let the Owner delete/force-update release tags.
    passed, detail = tamper_ruleset(
        "release-tags-immutable.json",
        lambda d: d.__setitem__(
            "bypass_actors",
            [{"actor_id": 180827106, "actor_type": "User", "bypass_mode": "always"}],
        ),
    )
    assert passed is False
    assert "release-tags-immutable ruleset bypass_actors must be []" in detail

    # A creation rule smuggled into the immutable ruleset breaks the split.
    def smuggle_creation(document: dict[str, Any]) -> None:
        document["rules"] = [*document["rules"], {"type": "creation"}]

    passed, detail = tamper_ruleset("release-tags-immutable.json", smuggle_creation)
    assert passed is False
    assert "must carry exactly deletion/non_fast_forward/update" in detail

    # Fetch-and-merge on the update rule reopens force-update history.
    def allow_fetch_merge(document: dict[str, Any]) -> None:
        for rule in document["rules"]:
            if rule["type"] == "update":
                rule["parameters"]["update_allows_fetch_and_merge"] = True

    passed, detail = tamper_ruleset("release-tags-immutable.json", allow_fetch_merge)
    assert passed is False
    assert "update_allows_fetch_and_merge: false" in detail

    # Creation ruleset without exactly the pinned Owner bypass fails.
    passed, detail = tamper_ruleset(
        "release-tags-creation.json", lambda d: d.__setitem__("bypass_actors", [])
    )
    assert passed is False
    assert "release-tags-creation bypass_actors must be exactly the Owner" in detail

    # A deletion rule in the creation ruleset would ride the Owner bypass.
    def smuggle_deletion(document: dict[str, Any]) -> None:
        document["rules"] = [*document["rules"], {"type": "deletion"}]

    passed, detail = tamper_ruleset("release-tags-creation.json", smuggle_deletion)
    assert passed is False
    assert "must carry exactly the creation rule" in detail

    # A non-empty exclude would neutralize the immutable ruleset.
    def exclude_tags(document: dict[str, Any]) -> None:
        document["conditions"]["ref_name"]["exclude"] = ["refs/tags/v*"]

    passed, detail = tamper_ruleset("release-tags-immutable.json", exclude_tags)
    assert passed is False
    assert "release-tags-immutable ruleset conditions exclude must be []" in detail

    # A float actor_id must not pass the exact-int Owner pin.
    def float_actor(document: dict[str, Any]) -> None:
        document["bypass_actors"][0]["actor_id"] = 180827106.0

    passed, detail = tamper_ruleset("release-tags-creation.json", float_actor)
    assert passed is False
    assert "release-tags-creation bypass_actors must be exactly the Owner" in detail

    # CodeQL permissions widened to contents: write.
    tree = fresh_tree()
    codeql_path = tree / ".github" / "workflows" / "codeql.yml"
    codeql_path.write_text(
        codeql_path.read_text(encoding="utf-8").replace("contents: read", "contents: write"),
        encoding="utf-8",
    )
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "contents must be read" in detail

    # CodeQL actions unpinned back to a mutable tag.
    tree = fresh_tree()
    codeql_path = tree / ".github" / "workflows" / "codeql.yml"
    codeql_path.write_text(
        codeql_path.read_text(encoding="utf-8").replace(
            "github/codeql-action/init@819595899d1cfe1cc8699600736abce75d59edb3",
            "github/codeql-action/init@v4",
        ),
        encoding="utf-8",
    )
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "must be SHA-pinned" in detail

    # CodeQL checkout credential persistence re-enabled.
    tree = fresh_tree()
    codeql_path = tree / ".github" / "workflows" / "codeql.yml"
    codeql_path.write_text(
        codeql_path.read_text(encoding="utf-8").replace(
            "persist-credentials: false", "persist-credentials: true"
        ),
        encoding="utf-8",
    )
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "persist-credentials: false" in detail

    # Matrix addition in ci.yml expands to a 21st context: drift.
    tree = fresh_tree()
    ci_path = tree / ".github" / "workflows" / "ci.yml"
    ci_path.write_text(
        ci_path.read_text(encoding="utf-8").replace(
            "browser: [chromium, firefox, webkit]", "browser: [chromium, firefox, webkit, edge]"
        ),
        encoding="utf-8",
    )
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "ci.yml expanded job contexts drift" in detail
    assert "edge" in detail

    # ci-guard dropping a job from needs fails the aggregate check.
    tree = fresh_tree()
    ci_path = tree / ".github" / "workflows" / "ci.yml"
    ci_path.write_text(
        ci_path.read_text(encoding="utf-8").replace(
            "\n      - published-upgrade-rehearsal\n", "\n"
        ),
        encoding="utf-8",
    )
    passed, detail = verifier._validate_repository_protection(tree)
    assert passed is False
    assert "ci-guard must need every other job" in detail


def test_ci_checks_include_repository_protection() -> None:
    verifier = _load_verifier()
    checks = verifier.run_ci_checks()
    by_name = {c.name: c for c in checks}
    assert "repository-protection" in by_name
    failing = [c.name for c in checks if not c.passed]
    assert failing == [], failing
