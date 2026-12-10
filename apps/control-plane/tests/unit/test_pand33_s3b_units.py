"""PAND-33 (S3B) unit regressions: FX tamper block, approval intent, V-04 routing."""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from dataclasses import replace
from pathlib import Path

from red2pr_control.approvals.service import classify_patch_intent
from red2pr_control.orchestrator.reproducer import (
    RunnerProfileRegistry,
    select_profile_for_ci_job,
)
from red2pr_control.repositories.policy_engine import (
    PolicyHierarchyContext,
    evaluate_readiness_gates,
)
from red2pr_control.runtime_pipeline import apply_llm_profile_proposal

_U18_PATH = (
    Path(__file__).resolve().parent.parent / "integration" / "test_deterministic_verifier.py"
)
_U18_SPEC = importlib.util.spec_from_file_location("red2pr_pand33_u18_support", _U18_PATH)
assert _U18_SPEC is not None and _U18_SPEC.loader is not None
_U18 = importlib.util.module_from_spec(_U18_SPEC)
sys.modules[_U18_SPEC.name] = _U18
_U18_SPEC.loader.exec_module(_U18)


def test_llm_proposal_cannot_flip_fx_unsupported_to_supported() -> None:
    registry = RunnerProfileRegistry()
    abstained = select_profile_for_ci_job(
        ci_job_name="pytest (windows-latest)",
        repo_files=["pyproject.toml"],
        registry=registry,
    )
    assert abstained.supported is False
    assert abstained.fidelity_grade == "FX_UNSUPPORTED"

    result = apply_llm_profile_proposal(
        abstained,
        proposed_profile="python-pytest-linux",
        proposed_command_ids=["pytest-repro"],
        registry=registry,
    )

    assert result.supported is False
    assert result.profile_id is None
    assert result.fidelity_grade == "FX_UNSUPPORTED"


def test_llm_proposal_cannot_select_custom_profile_or_upgrade_fidelity() -> None:
    registry = RunnerProfileRegistry()
    supported = select_profile_for_ci_job(
        ci_job_name="pytest (ubuntu-latest)",
        repo_files=["pyproject.toml"],
        registry=registry,
    )
    assert supported.supported is True

    custom = apply_llm_profile_proposal(
        supported,
        proposed_profile="custom-linux-declared",
        proposed_command_ids=["declared-repro"],
        registry=registry,
    )
    assert custom.profile_id == supported.profile_id
    assert custom.fidelity_grade == supported.fidelity_grade

    unknown = apply_llm_profile_proposal(
        supported,
        proposed_profile="no-such-profile",
        proposed_command_ids=["pytest-repro"],
        registry=registry,
    )
    assert unknown.profile_id == supported.profile_id


def test_llm_proposal_can_refine_within_supported_selection() -> None:
    registry = RunnerProfileRegistry()
    supported = select_profile_for_ci_job(
        ci_job_name="pytest (ubuntu-latest)",
        repo_files=["pyproject.toml"],
        registry=registry,
    )
    refined = apply_llm_profile_proposal(
        supported,
        proposed_profile="python-pytest-linux",
        proposed_command_ids=["pytest-targeted"],
        registry=registry,
    )
    assert refined.supported is True
    assert refined.profile_id == "python-pytest-linux"
    assert refined.repro_command_ids == ("pytest-targeted",)
    assert refined.fidelity_grade == supported.fidelity_grade


def test_classify_patch_intent_uses_glob_guard_not_substrings() -> None:
    # "latest" contains "test" as a substring but is not a test file.
    assert classify_patch_intent(["src/latest.py"]) == ("publish_draft_pr", False)
    assert classify_patch_intent(["src/calc.py"]) == ("publish_draft_pr", False)
    assert classify_patch_intent(["tests/test_calc.py"]) == ("test_modification", True)
    assert classify_patch_intent(["src/calc.test.ts"]) == ("test_modification", True)
    assert classify_patch_intent([".github/workflows/ci.yml"]) == (
        "sensitive_path_change",
        True,
    )
    assert classify_patch_intent(["uv.lock"]) == ("sensitive_path_change", True)
    assert classify_patch_intent(["pyproject.toml"]) == ("sensitive_path_change", True)
    # Uncanonicalizable paths fail closed as sensitive.
    assert classify_patch_intent(["../escape.py"]) == ("sensitive_path_change", True)
    assert classify_patch_intent(["/absolute/path.py"]) == ("sensitive_path_change", True)


def test_workflow_hazard_blocks_only_auto_repair_readiness() -> None:
    ctx = PolicyHierarchyContext(workflow_hazard_blocked=True)
    approval_gates = evaluate_readiness_gates(ctx, target_mode="approval")
    assert not any("hazard" in reason.lower() for reason in approval_gates.blocking_reasons)

    auto_gates = evaluate_readiness_gates(ctx, target_mode="auto_repair")
    assert any("hazard" in reason.lower() for reason in auto_gates.blocking_reasons)


def test_v04_passes_review_class_integrity_but_blocks_sec008_reject() -> None:
    verifier, facts = _U18.build_trusted_verification()

    sensitive_diff = (
        "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n"
        "--- a/.github/workflows/ci.yml\n"
        "+++ b/.github/workflows/ci.yml\n"
        "@@ -1 +1 @@\n-old\n+new\n"
    )
    sensitive_facts = replace(
        facts,
        diff_text=sensitive_diff,
        diff_digest=hashlib.sha256(sensitive_diff.encode()).hexdigest(),
        changed_paths=(".github/workflows/ci.yml",),
        allowed_paths=(".github/workflows/ci.yml",),
    )
    sensitive_decision = verifier.evaluate(sensitive_facts)
    assert sensitive_decision.integrity.disposition == "human_review"
    assert sensitive_decision.gates[3].outcome == "pass"

    deleted_test_diff = (
        "diff --git a/tests/test_fix.py b/tests/test_fix.py\n"
        "deleted file mode 100644\n"
        "--- a/tests/test_fix.py\n"
        "+++ /dev/null\n"
        "@@ -1 +0,0 @@\n-def test_fix():\n-    assert True\n"
    )
    rejected_facts = replace(
        facts,
        diff_text=deleted_test_diff,
        diff_digest=hashlib.sha256(deleted_test_diff.encode()).hexdigest(),
        changed_paths=("tests/test_fix.py",),
        allowed_paths=("tests/test_fix.py",),
    )
    rejected_decision = verifier.evaluate(rejected_facts)
    assert rejected_decision.integrity.disposition == "reject"
    assert rejected_decision.gates[3].outcome == "fail"
    assert rejected_decision.publication_eligible is False
