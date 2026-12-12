"""C4a (PAND-56) GitLab dress rehearsal: full orchestrator walk vs local double.

Drives the production GitLabAdapter (token auth, signed Standard
Webhooks v1.9 verification, branch/push/draft-MR/statuses APIs)
through the cert orchestrator. Flagged DRESS_REHEARSAL; no network.
"""

from __future__ import annotations

from cert_doubles import make_dress_gitlab_stack


async def test_gitlab_dress_rehearsal_walks_full_flow() -> None:
    orch, double = make_dress_gitlab_stack()
    report = await orch.run()
    assert report.overall == "PASS", [
        (leg.id, leg.status, leg.detail) for leg in report.legs if leg.status != "PASS"
    ]
    by_id = {leg.id: leg for leg in report.legs}

    connect = by_id["connect_provider"].evidence
    assert connect["missing_required_permissions"] == []

    webhook = by_id["webhook_ingest"].evidence
    assert webhook["verified"] is True
    assert webhook["run_conclusion"] == "failure"

    draft = by_id["draft_pr_mr"].evidence
    assert draft["number"]
    assert (double.mr_title(draft["number"]) or "").lower().startswith("draft:")

    v08 = by_id["v08_remote_ci"].evidence
    assert v08["outcome"] == "passed"

    assert by_id["negative_revocation_mid_flow"].evidence["error_code"] == "REVOKED"

    cleanup = by_id["cleanup"].evidence
    assert cleanup["draft_closed"] is True
    assert cleanup["branches_deleted"] == 2
    assert double.branch_sha("red2pr/cert-fix") is None
