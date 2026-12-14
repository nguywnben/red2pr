"""PAND-158 (I3) disposable-env automation gates.

Covers ``product_e2e_env`` plus the Security Auditor carries from
PAND-157: https-only stack URL (loopback excepted), daily cap defaults
to the approved session cap, and honest digest crosscheck wording inputs.
No network, no credentials: seeding/teardown execute paths are never
invoked here (dry-run plans and pre-flight refusals only).
"""

from __future__ import annotations

import dataclasses
import json
import os
import stat
from decimal import Decimal
from pathlib import Path

import pytest
from product_e2e_env import (
    _argv_has_dev_stack,
    build_plan,
    check_env_problems,
    collect_evidence,
    disposable_repo_problem,
    execute_seed_repo,
    execute_teardown,
    generate_webhook_secret_file,
    main,
    record_step,
    redact_evidence,
    spend_cap_problem,
    stack_url_problem,
    teardown_steps,
    validate_scenario,
)
from product_e2e_orchestrator import (
    ProductE2EConfig,
    daily_cap_for,
    product_gate_problems,
)

CANDIDATE_SHA = "cb7d2410c1d070d0219c7b2e7c0be9b12d4aa160"
FAKE_SECRET = "dress-secret-value-never-real-0000"


def test_stack_url_policy_https_or_loopback() -> None:
    assert stack_url_problem("https://stack.example.test") is None
    assert stack_url_problem("http://127.0.0.1:4280") is None
    assert stack_url_problem("http://localhost:4280") is None
    assert stack_url_problem("http://[::1]:4280") is None
    problem = stack_url_problem("http://203.0.113.10:4280")
    assert problem is not None and "https" in problem
    assert stack_url_problem("") is not None
    assert stack_url_problem("stack.example.test") is not None


def test_product_gate_refuses_plaintext_remote_stack_url() -> None:
    cfg = ProductE2EConfig(
        mode="LIVE",
        approval_id="owner-ticket-158",
        stack_url="http://203.0.113.10:4280",
        workspace_slug="cert-e2e",
        candidate_sha=CANDIDATE_SHA,
        repo_full_name="cert-owner/cert-repo",
        spend_cap_usd=Decimal("5.00"),
        has_bootstrap_token=True,
        has_github_app_credentials=True,
        has_webhook_secret=True,
        has_meta_api_key=True,
    )
    problems = product_gate_problems(cfg, {"has_bootstrap_token": True}, in_ci=False)
    # Presence flags incomplete in this probe; the URL refusal must appear.
    assert any("https" in p for p in problems), problems
    loopback = dataclasses.replace(cfg, stack_url="http://127.0.0.1:4280")
    loopback_problems = product_gate_problems(
        loopback,
        {
            "has_bootstrap_token": True,
            "has_github_app_credentials": True,
            "has_webhook_secret": True,
            "has_meta_api_key": True,
        },
        in_ci=False,
    )
    assert not any("https" in p for p in loopback_problems), loopback_problems


def test_daily_cap_defaults_to_approved_session_cap() -> None:
    assert daily_cap_for(Decimal("5.00")) == Decimal("5.00")
    assert daily_cap_for(Decimal("0.50")) == Decimal("0.50")


def test_disposable_repo_guard() -> None:
    assert disposable_repo_problem("nguywnben/red2pr") is not None
    assert disposable_repo_problem("NGUYWNBen/Red2Pr") is not None
    assert disposable_repo_problem("red2pr") is not None
    assert disposable_repo_problem("cert-owner/cert-repo") is None
    assert disposable_repo_problem("bad owner/repo") is not None
    assert spend_cap_problem("5.00") is None
    assert spend_cap_problem("0") is not None
    assert spend_cap_problem("1001") is not None
    assert spend_cap_problem("not-a-number") is not None


def test_check_env_fail_closed_and_names_only() -> None:
    problems = check_env_problems({})
    assert problems  # everything missing on an empty env
    full = {
        "RED2PR_LIVE_CERT_APPROVAL_ID": "owner-ticket-158",
        "RED2PR_PRODUCT_E2E_STACK_URL": "https://stack.example.test",
        "RED2PR_PRODUCT_E2E_WORKSPACE": "cert-e2e",
        "RED2PR_PRODUCT_E2E_CANDIDATE_SHA": CANDIDATE_SHA,
        "RED2PR_PRODUCT_E2E_GITHUB_REPO": "cert-owner/cert-repo",
        "RED2PR_PRODUCT_E2E_GITHUB_APP_ID": "123",
        "RED2PR_PRODUCT_E2E_GITHUB_INSTALLATION_ID": "456",
        "RED2PR_PRODUCT_E2E_GITHUB_APP_PEM": FAKE_SECRET,
        "RED2PR_PRODUCT_E2E_GITHUB_WEBHOOK_SECRET": FAKE_SECRET,
        "RED2PR_PRODUCT_E2E_META_API_KEY": FAKE_SECRET,
        "RED2PR_PRODUCT_E2E_META_SPEND_CAP_USD": "5.00",
        "RED2PR_PRODUCT_E2E_BOOTSTRAP_TOKEN": FAKE_SECRET,
    }
    assert check_env_problems(full, expected_candidate_sha=CANDIDATE_SHA) == []
    wrong_sha = {**full, "RED2PR_PRODUCT_E2E_CANDIDATE_SHA": "0" * 40}
    problems = check_env_problems(wrong_sha, expected_candidate_sha=CANDIDATE_SHA)
    assert any("candidate SHA" in p for p in problems), problems
    assert FAKE_SECRET not in json.dumps(problems)
    plaintext = {**full, "RED2PR_PRODUCT_E2E_STACK_URL": "http://203.0.113.10:4280"}
    assert any("https" in p for p in check_env_problems(plaintext))
    # CR-1: email alone (no password, no token) mirrors a harness refusal.
    email_only = {
        **full,
        "RED2PR_PRODUCT_E2E_BOOTSTRAP_TOKEN": "",
        "RED2PR_PRODUCT_E2E_OWNER_EMAIL": "owner@example.test",
        "RED2PR_PRODUCT_E2E_OWNER_PASSWORD": "",
    }
    problems = check_env_problems(email_only, expected_candidate_sha=CANDIDATE_SHA)
    assert any("owner bootstrap" in p for p in problems), problems
    # CR-1: hostile workspace slug is refused (harness interpolates it).
    hostile_slug = {**full, "RED2PR_PRODUCT_E2E_WORKSPACE": "../admin?x=1"}
    problems = check_env_problems(hostile_slug, expected_candidate_sha=CANDIDATE_SHA)
    assert any("workspace slug" in p for p in problems), problems


def test_webhook_secret_file_owner_only_never_printed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "webhook.txt"
    assert (
        main(
            ["--state-dir", str(tmp_path / "state"), "webhook-secret", "--output-file", str(target)]
        )
        == 0
    )
    secret_value = target.read_text(encoding="ascii").strip()
    out = capsys.readouterr().out
    assert secret_value not in out
    assert len(secret_value) == 64
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
    with pytest.raises(ValueError, match="overwrite"):
        generate_webhook_secret_file(target)
    # State records only the fingerprint, never the value.
    state_text = (tmp_path / "state" / "state.json").read_text(encoding="utf-8")
    assert secret_value not in state_text


def test_validate_scenario_baseline_red(tmp_path: Path) -> None:
    facts = validate_scenario(tmp_path / "scenario")
    assert facts["ok"] is True, facts
    assert facts["pytest_red"] is True
    assert facts["workflow_jobs"] == ["cert-ci", "cert-unit"]


def test_plan_and_state_idempotency(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    bad = build_plan(
        repo_full_name="nguywnben/red2pr",
        candidate_sha=CANDIDATE_SHA,
        stack_url="http://127.0.0.1:4280",
        state_dir=state_dir,
    )
    assert any("product repository" in p for p in bad["problems"]), bad["problems"]
    good = build_plan(
        repo_full_name="cert-owner/cert-repo",
        candidate_sha=CANDIDATE_SHA,
        stack_url="https://stack.example.test",
        state_dir=state_dir,
    )
    assert good["problems"] == []
    ids = [step["id"] for step in good["steps"]]
    assert ids[0] == "pin_check" and ids[-1] == "teardown"
    assert all(step["already_done"] is False for step in good["steps"])
    record_step(state_dir, "pin_check", {"candidate_sha": CANDIDATE_SHA})
    again = build_plan(
        repo_full_name="cert-owner/cert-repo",
        candidate_sha=CANDIDATE_SHA,
        stack_url="https://stack.example.test",
        state_dir=state_dir,
    )
    pinned = next(step for step in again["steps"] if step["id"] == "pin_check")
    assert pinned["already_done"] is True
    assert pinned["recorded_facts"]["candidate_sha"] == CANDIDATE_SHA


def test_collect_evidence_redacts_and_refuses_adapter(tmp_path: Path) -> None:
    assert redact_evidence({"api_key": FAKE_SECRET, "nested": {"v": 1}}) == {
        "api_key": "[REDACTED]",
        "nested": {"v": 1},
    }
    # SA Low: dash-form keys, auth/credential-family keys, and
    # credential-shaped string values under innocuous keys.
    probed = redact_evidence(
        {
            "x-api-key": FAKE_SECRET,
            "Authorization": FAKE_SECRET,
            "credentials": FAKE_SECRET,
            "owner_totp": FAKE_SECRET,
            "note": "Bearer abcdefgh12345678",
            "blob": "-----BEGIN RSA PRIVATE KEY-----\ndress\n-----END RSA PRIVATE KEY-----",
            "plain": "cert-owner/cert-repo",
        }
    )
    assert probed == {
        "x-api-key": "[REDACTED]",
        "Authorization": "[REDACTED]",
        "credentials": "[REDACTED]",
        "owner_totp": "[REDACTED]",
        "note": "[REDACTED]",
        "blob": "[REDACTED]",
        "plain": "cert-owner/cert-repo",
    }
    adapter = tmp_path / "adapter.json"
    adapter.write_text(
        json.dumps({"evidence_level": "adapter", "schema_version": "live-cert-evidence.v1"}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="relabeled"):
        collect_evidence(adapter, tmp_path / "state")
    product = tmp_path / "product.json"
    product.write_text(
        json.dumps(
            {
                "evidence_level": "product_e2e",
                "schema_version": "product-e2e-evidence.v1",
                "candidate_sha": CANDIDATE_SHA,
                "overall": "PASS",
                "product_e2e_pass": True,
                "legs": [{"id": "x", "meta_api_key": FAKE_SECRET}],
            }
        ),
        encoding="utf-8",
    )
    manifest = collect_evidence(product, tmp_path / "state")
    assert manifest["candidate_sha"] == CANDIDATE_SHA
    assert manifest["product_e2e_pass"] is True
    redacted_text = Path(manifest["redacted_path"]).read_text(encoding="utf-8")
    assert FAKE_SECRET not in redacted_text
    assert "[REDACTED]" in redacted_text


def test_teardown_plan_and_execute_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CI", raising=False)
    steps = teardown_steps("cert-owner/cert-repo")
    assert [s["id"] for s in steps] == [
        "close_draft_prs",
        "archive_or_delete_repo",
        "uninstall_app_reference",
        "stop_stack",
        "unset_env",
        "shred_local_copies",
    ]
    with pytest.raises(ValueError, match="product repository"):
        teardown_steps("nguywnben/red2pr")
    with pytest.raises(ValueError, match="confirm-disposable"):
        execute_teardown(
            "cert-owner/cert-repo",
            confirm_disposable="someone/else",
            delete_repo=False,
            pid_file=None,
            state_dir=tmp_path / "state",
        )


def test_seed_and_teardown_dry_run_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    state = str(tmp_path / "state")
    assert main(["--state-dir", state, "seed-repo", "--repo", "cert-owner/cert-repo"]) == 0
    out = capsys.readouterr().out
    assert "gh repo create cert-owner/cert-repo --private" in out
    assert main(["--state-dir", state, "seed-repo", "--repo", "nguywnben/red2pr"]) == 1
    out = capsys.readouterr().out
    assert "product repository" in out
    assert main(["--state-dir", state, "teardown", "--repo", "cert-owner/cert-repo"]) == 0
    out = capsys.readouterr().out
    assert "dry_run" in out and "unset_env" in out
    assert main(["--state-dir", state, "start-stack"]) == 0
    out = capsys.readouterr().out
    assert "dev_stack.py" in out


def test_seed_execute_short_circuits_from_recorded_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR-3: a recorded successful seed re-runs without any gh/git call."""
    monkeypatch.delenv("CI", raising=False)
    state_dir = tmp_path / "state"
    record_step(
        state_dir,
        "seed_disposable_repo",
        {"repo": "cert-owner/cert-repo", "seed_commit": "a" * 40, "visibility": "private"},
    )

    def _boom(*args: object, **kwargs: object) -> None:
        raise AssertionError("seed re-run must not shell out after recorded success")

    monkeypatch.setattr("product_e2e_env._run", _boom)
    facts = execute_seed_repo("cert-owner/cert-repo", state_dir)
    assert facts["short_circuit"] is True
    assert facts["repo"] == "cert-owner/cert-repo"
    assert facts["seed_commit"] == "a" * 40


def test_validate_scenario_guard_root(tmp_path: Path) -> None:
    guard = tmp_path / "guard"
    guard.mkdir()
    with pytest.raises(ValueError, match="outside the guard root"):
        validate_scenario(tmp_path / "elsewhere", guard_root=guard)
    facts = validate_scenario(guard / "scenario-check", guard_root=guard)
    assert facts["ok"] is True


def test_argv_has_dev_stack_requires_element_match() -> None:
    assert _argv_has_dev_stack(["python", "scripts/dev_stack.py", "up"]) is True
    assert _argv_has_dev_stack(["python", "/abs/scripts/dev_stack.py"]) is True
    assert _argv_has_dev_stack(["python", "dev_stack.py.bak"]) is False
    assert _argv_has_dev_stack(["echo", "mentioning dev_stack.py in prose"]) is False
    assert _argv_has_dev_stack([]) is False
