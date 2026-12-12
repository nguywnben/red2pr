"""C4a (PAND-56) Meta dress rehearsal leg: local TLS double, real egress path.

The meta leg runs inside the GitHub dress orchestrator against a
loopback TLS double fronted by the production EgressSafeHttpClient
(DNS pinning + CA verification + SNI). A wrong API key must fail the
leg, proving the PASS is earned, not fabricated.
"""

from __future__ import annotations

from decimal import Decimal

from cert_doubles import make_dress_github_stack


async def test_meta_leg_earns_pass_against_tls_double() -> None:
    orch, double = make_dress_github_stack()
    report = await orch.run()
    by_id = {leg.id: leg for leg in report.legs}
    meta = by_id["meta_diagnosis_patch"]
    assert meta.status == "PASS", meta.detail
    assert meta.evidence["model"] == "muse-spark-1.3"
    assert meta.evidence["pricing_revision"] == "cert-dress-pricing-v1"
    assert meta.evidence["max_tokens_bound"] > 0
    assert Decimal(meta.evidence["cost_usd"]) <= Decimal(meta.evidence["spend_cap_usd"])
    assert "root_cause" in meta.evidence["diagnosis_keys"]
    assert double.meta_double is not None
    assert double.meta_double.sni_seen
    assert set(double.meta_double.sni_seen) == {"api.meta.ai"}
    chat = [r for r in double.meta_double.requests if r.path.endswith("/chat/completions")]
    assert len(chat) == 1
    assert chat[0].authorization_present is True


async def test_meta_leg_fails_closed_with_wrong_key() -> None:
    orch, _double = make_dress_github_stack(meta_api_key="wrong-dress-key")
    report = await orch.run()
    by_id = {leg.id: leg for leg in report.legs}
    assert by_id["meta_diagnosis_patch"].status == "FAIL"
    assert report.overall == "FAIL"
    # Downstream legs that depend on the diagnosis must not PASS.
    assert by_id["draft_pr_mr"].status == "NOT_RUN"
