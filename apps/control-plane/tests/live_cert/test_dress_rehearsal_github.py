"""C4a (PAND-56) GitHub dress rehearsal: full orchestrator walk vs local double.

Drives the production GitHubAppAdapter (RS256 App JWT verified by the
double, JIT installation tokens, branch/push/draft/checks APIs) through
the cert orchestrator. Flagged DRESS_REHEARSAL in evidence; no network.
"""

from __future__ import annotations

from cert_doubles import make_dress_github_stack


async def test_github_dress_rehearsal_walks_full_flow() -> None:
    orch, double = make_dress_github_stack()
    report = await orch.run()
    assert report.overall == "PASS", [
        (leg.id, leg.status, leg.detail) for leg in report.legs if leg.status != "PASS"
    ]
    by_id = {leg.id: leg for leg in report.legs}

    connect = by_id["connect_provider"].evidence
    assert connect["missing_required_permissions"] == []
    assert connect["api_version"] == "2026-03-10"

    pushed = by_id["push_seeded_failing_commit"].evidence
    assert pushed["failing_sha"]

    webhook = by_id["webhook_ingest"].evidence
    assert webhook["verified"] is True
    assert webhook["run_conclusion"] == "failure"

    sandbox = by_id["sandbox_ab_verification"].evidence
    assert sandbox["gates"] == ["pass"] * 7
    assert sandbox["publication_eligible"] is True

    draft = by_id["draft_pr_mr"].evidence
    assert draft["draft"] is True
    assert draft["number"]
    assert by_id["draft_pr_mr"].evidence["idempotent_number"] == draft["number"]

    v08 = by_id["v08_remote_ci"].evidence
    assert v08["outcome"] == "passed"
    assert v08["missing_required"] == []

    assert by_id["negative_fork_block"].evidence["allow_auto_repair"] is False
    assert by_id["negative_revocation_mid_flow"].evidence["error_code"] == "REVOKED"

    cleanup = by_id["cleanup"].evidence
    assert cleanup["draft_closed"] is True
    assert cleanup["branches_deleted"] == 2
    assert double.draft_state(draft["number"]) == "closed"
    assert double.branch_sha("red2pr/cert-fix") is None
