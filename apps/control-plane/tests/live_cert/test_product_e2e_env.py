"""PAND-158 (I3) disposable-env automation gates + PAND-160 hardening.

Covers ``product_e2e_env`` plus the Security Auditor carries from
PAND-157: https-only stack URL (loopback excepted), daily cap defaults
to the approved session cap (explicit opt-in only), and honest digest
crosscheck wording inputs. PAND-160 adds: obfuscated-URL refusals,
daily-cap opt-in validation, segment-aware redaction keys, credential
value shapes (``key=value``/JWT/GitHub-token/userinfo), substring
exception-text redaction, and redacted ``gh`` stderr in execute paths.
No network, no credentials: seeding/teardown execute paths run only
against monkeypatched subprocess doubles here.
"""

from __future__ import annotations

import dataclasses
import json
import os
import stat
import subprocess
from collections.abc import Sequence
from decimal import Decimal
from pathlib import Path

import pytest
from product_e2e_env import (
    REPO_ROOT,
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
    redact_text,
    spend_cap_problem,
    stack_url_problem,
    teardown_steps,
    validate_scenario,
)
from product_e2e_orchestrator import (
    PRODUCT_LEG_IDS,
    ProductE2EConfig,
    daily_cap_for,
    product_gate_problems,
)

CANDIDATE_SHA = "b81d04d5745de0de99f370a66de483706788c734"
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


def test_stack_url_policy_rejects_obfuscated_remote_forms() -> None:
    """PAND-160 (a): scheme/case/userinfo/loopback lookalikes fail closed."""
    for url in (
        "HTTP://203.0.113.10:4280",  # uppercase scheme is still plaintext http
        "Http://stack.example.test",
        "http://127.0.0.1@203.0.113.10:4280",  # userinfo trick: host is remote
        "http://localhost.:4280",  # trailing-dot host is not the loopback name
        "http://127.1:4280",  # shortened IP form is not an accepted loopback literal
        "http://2130706433:4280",  # integer-encoded 127.0.0.1
        "http://[0:0:0:0:0:0:0:1]:4280",  # expanded IPv6 loopback form
        "ftp://stack.example.test",
    ):
        assert stack_url_problem(url) is not None, url
    # Case-insensitive loopback names and padded URLs still resolve.
    assert stack_url_problem("http://LOCALHOST:4280") is None
    assert stack_url_problem("  https://stack.example.test  ") is None


def test_daily_cap_defaults_to_approved_session_cap() -> None:
    assert daily_cap_for(Decimal("5.00")) == Decimal("5.00")
    assert daily_cap_for(Decimal("0.50")) == Decimal("0.50")


def test_daily_cap_explicit_opt_in_only() -> None:
    """PAND-160 (c): the daily cap exceeds the session cap only on opt-in."""
    assert daily_cap_for(Decimal("5.00"), None) == Decimal("5.00")
    assert daily_cap_for(Decimal("5.00"), Decimal("20.00")) == Decimal("20.00")
    assert daily_cap_for(Decimal("5.00"), Decimal("2.50")) == Decimal("2.50")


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
    # PAND-163 carry 3: the collector recomputes verdicts from validated
    # legs, so the honest fixture carries the full leg set (gate + product
    # legs, all PASS) with the secret probe inside one leg's evidence.
    honest_legs = [
        {
            "id": "live_gate",
            "status": "PASS",
            "detail": "gate",
            "evidence": {},
            "evidence_level": "product_e2e",
        }
    ] + [
        {
            "id": leg_id,
            "status": "PASS",
            "detail": "ok",
            "evidence": {"meta_api_key": FAKE_SECRET}
            if leg_id == "model_config_consent_budget"
            else {},
            "evidence_level": "product_e2e",
        }
        for leg_id in PRODUCT_LEG_IDS
    ]
    product.write_text(
        json.dumps(
            {
                "evidence_level": "product_e2e",
                "schema_version": "product-e2e-evidence.v1",
                "mode": "LIVE",
                "run_id": "run-158-honest",
                "candidate_sha": CANDIDATE_SHA,
                "overall": "PASS",
                "product_e2e_pass": True,
                "legs": honest_legs,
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
    # PAND-163 carry 1: identity is now strict interpreter + this repo's
    # script at the exact argv position (see test_pand163_k1_carries.py
    # for the wrong-interpreter / script-as-argument refusals). A foreign
    # absolute dev_stack.py no longer matches.
    assert _argv_has_dev_stack(["python", "scripts/dev_stack.py", "up"]) is True
    assert _argv_has_dev_stack(["python", str(REPO_ROOT / "scripts" / "dev_stack.py")]) is True
    assert _argv_has_dev_stack(["python", "/abs/scripts/dev_stack.py"]) is False
    assert _argv_has_dev_stack(["python", "dev_stack.py.bak"]) is False
    assert _argv_has_dev_stack(["echo", "mentioning dev_stack.py in prose"]) is False
    assert _argv_has_dev_stack([]) is False


def _full_env() -> dict[str, str]:
    return {
        "RED2PR_LIVE_CERT_APPROVAL_ID": "owner-ticket-160",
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


def test_check_env_validates_daily_cap_opt_in() -> None:
    """PAND-160 (c): malformed opt-in is a problem; a valid one is not."""
    from product_e2e_env import env_presence

    full = _full_env()
    assert "RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD" in env_presence(full)
    for bad in ("0", "-5.00", "not-a-number"):
        env = {**full, "RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD": bad}
        problems = check_env_problems(env, expected_candidate_sha=CANDIDATE_SHA)
        assert any("DAILY_WORKSPACE_CAP" in p for p in problems), (bad, problems)
        assert bad not in json.dumps(problems)
    good = {**full, "RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD": "20.00"}
    assert check_env_problems(good, expected_candidate_sha=CANDIDATE_SHA) == []
    # SA Low 6 (taken): ceiling at the session-cap maximum, and the
    # production validator floor (daily >= session cap) fail at check-env.
    for bad in ("1000.01", "2000", "2.50"):
        env = {**full, "RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD": bad}
        problems = check_env_problems(env, expected_candidate_sha=CANDIDATE_SHA)
        assert any("DAILY_WORKSPACE_CAP" in p for p in problems), (bad, problems)
    boundary = {**full, "RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD": "1000"}
    assert check_env_problems(boundary, expected_candidate_sha=CANDIDATE_SHA) == []


def test_redact_evidence_value_shapes_and_key_precision() -> None:
    """PAND-160 (d): key=value/JWT/token/userinfo values redact; money/author keys do not."""
    jwt = (
        "eyJhbGciOiJIUzI1NiJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    probed = redact_evidence(
        {
            "detail": f"token={FAKE_SECRET}",
            "auth_line": f"Authorization: Bearer {FAKE_SECRET}",
            "session_jwt": jwt,
            "gh_token": "ghp_" + "a1" * 20,
            "remote": f"https://operator:{FAKE_SECRET}@stack.example.test/cb",
            "author": "owner-1",
            "max_cost_per_session": {"amount": "5.000000", "currency": "USD"},
            "session_token": FAKE_SECRET,
            "ssh_key": FAKE_SECRET,
        }
    )
    assert probed["detail"] == "[REDACTED]"
    assert probed["auth_line"] == "[REDACTED]"
    assert probed["session_jwt"] == "[REDACTED]"
    assert probed["gh_token"] == "[REDACTED]"
    assert probed["remote"] == "[REDACTED]"
    assert probed["author"] == "owner-1"
    assert probed["max_cost_per_session"] == {"amount": "5.000000", "currency": "USD"}
    assert probed["session_token"] == "[REDACTED]"
    assert probed["ssh_key"] == "[REDACTED]"
    assert FAKE_SECRET not in json.dumps(probed)
    assert jwt not in json.dumps(probed)


def test_redact_text_substitutes_secret_shapes() -> None:
    """PAND-160 (d): exception text keeps its shape, loses the secret."""
    jwt = (
        "eyJhbGciOiJIUzI1NiJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    text = (
        f"failed token={FAKE_SECRET} bearer {FAKE_SECRET} jwt={jwt} "
        f"ghp_{'a1' * 20} https://operator:{FAKE_SECRET}@stack.example.test/x "
        "plain context stays"
    )
    out = redact_text(text)
    assert FAKE_SECRET not in out
    assert jwt not in out
    assert "ghp_" not in out
    assert "[REDACTED]" in out
    assert "plain context stays" in out
    pem_out = redact_text(
        "key:\n-----BEGIN RSA PRIVATE KEY-----\ndress\n-----END RSA PRIVATE KEY-----\nend"
    )
    assert "BEGIN" not in pem_out and "[REDACTED]" in pem_out


def test_seed_execute_error_redacts_stderr(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PAND-160 (d): gh stderr fragments never reach the raised error verbatim."""
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr("product_e2e_env.shutil.which", lambda _name: "/bin/true")

    def fake_run(
        argv: Sequence[str], *, cwd: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        args = list(argv)
        if args[:3] == ["gh", "repo", "view"]:
            return subprocess.CompletedProcess(args, 1, "", "not found")
        return subprocess.CompletedProcess(
            args, 1, "", f"denied token={FAKE_SECRET} Authorization: Bearer {FAKE_SECRET}"
        )

    monkeypatch.setattr("product_e2e_env._run", fake_run)
    with pytest.raises(ValueError) as excinfo:
        execute_seed_repo("cert-owner/cert-repo", tmp_path / "state")
    message = str(excinfo.value)
    assert FAKE_SECRET not in message
    assert "[REDACTED]" in message


def test_teardown_error_redacts_stderr(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """PAND-160 (d): teardown gh failures redact stderr before surfacing."""
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr("product_e2e_env.shutil.which", lambda _name: "/bin/true")

    def fake_run(
        argv: Sequence[str], *, cwd: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        args = list(argv)
        if args[:3] == ["gh", "pr", "list"]:
            return subprocess.CompletedProcess(args, 0, "[]", "")
        return subprocess.CompletedProcess(args, 1, "", f"nope password={FAKE_SECRET}")

    monkeypatch.setattr("product_e2e_env._run", fake_run)
    with pytest.raises(ValueError) as excinfo:
        execute_teardown(
            "cert-owner/cert-repo",
            confirm_disposable="cert-owner/cert-repo",
            delete_repo=False,
            pid_file=None,
            state_dir=tmp_path / "state",
        )
    message = str(excinfo.value)
    assert FAKE_SECRET not in message
    assert "[REDACTED]" in message


def test_redact_text_sa_probe_shapes() -> None:
    """SA Medium probes: underscore compounds, Basic auth, token userinfo, quoted values."""
    basic = "dXNlcjpwYXNzd29yZA=="
    text = (
        f"client_secret={FAKE_SECRET} access_token={FAKE_SECRET} "
        f"session_token={FAKE_SECRET} db_password={FAKE_SECRET} "
        f"Authorization: Basic {basic} "
        f"https://{FAKE_SECRET}@github.com/cert-owner/cert-repo.git "
        'token="abc defgh123" tail'
    )
    out = redact_text(text)
    assert FAKE_SECRET not in out, out
    assert basic not in out, out
    # Spaced quoted values redact WHOLE (CR round-3 regression): assert the
    # second word absent separately — the joined-string check alone passes
    # vacuously when only the first word is consumed.
    assert "defgh123" not in out, out
    assert "abc defgh123" not in out, out
    json_out = redact_text('{"password": "alphaone bravotwo9"}')
    assert "alphaone" not in json_out and "bravotwo9" not in json_out, json_out
    assert "github.com/cert-owner/cert-repo.git" in out
    assert out.count("[REDACTED]") >= 6, out


def test_redact_evidence_sa_probe_shapes() -> None:
    """SA Medium/Low probes in evidence: value shapes + concatenated keys."""
    basic = "dXNlcjpwYXNzd29yZA=="
    probed = redact_evidence(
        {
            "detail": f"client_secret={FAKE_SECRET}",
            "auth_line": f"Authorization: Basic {basic}",
            "remote": f"https://{FAKE_SECRET}@github.com/cert-owner/cert-repo.git",
            "quoted": 'token="abc defgh123"',
            "bearerToken": FAKE_SECRET,
            "sessionid": FAKE_SECRET,
            "sessionId": FAKE_SECRET,
            "mysecret": FAKE_SECRET,
            "secretkey": FAKE_SECRET,
            "tokenvalue": FAKE_SECRET,
            "cookieValue": FAKE_SECRET,
            "mycredentials": FAKE_SECRET,
            "author": "owner-1",
            "max_cost_per_session": {"amount": "5.000000", "currency": "USD"},
        }
    )
    for key in (
        "detail",
        "auth_line",
        "remote",
        "quoted",
        "bearerToken",
        "sessionid",
        "sessionId",
        "mysecret",
        "secretkey",
        "tokenvalue",
        "cookieValue",
        "mycredentials",
    ):
        assert probed[key] == "[REDACTED]", (key, probed)
    assert probed["author"] == "owner-1"
    assert probed["max_cost_per_session"] == {"amount": "5.000000", "currency": "USD"}
    assert FAKE_SECRET not in json.dumps(probed)
    assert basic not in json.dumps(probed)


def test_redact_evidence_cr_r1_compound_keys() -> None:
    """CR R1: camelCase/compound credential keys redact; innocuous keys pass."""
    probed = redact_evidence(
        {
            "accessToken": FAKE_SECRET,
            "clientSecret": FAKE_SECRET,
            "oauth": FAKE_SECRET,
            "sessionToken": FAKE_SECRET,
            "privateKey": FAKE_SECRET,
            "sessiontoken": FAKE_SECRET,
            "accesstoken": FAKE_SECRET,
            "refreshtoken": FAKE_SECRET,
            "csrftoken": FAKE_SECRET,
            "secretkey": FAKE_SECRET,
            "sshkey": FAKE_SECRET,
            "apitoken": FAKE_SECRET,
            "userpassword": FAKE_SECRET,
            "privatekey": FAKE_SECRET,
            "author": "owner-1",
            "max_cost_per_session": {"amount": "5.000000", "currency": "USD"},
        }
    )
    for key in (
        "accessToken",
        "clientSecret",
        "oauth",
        "sessionToken",
        "privateKey",
        "sessiontoken",
        "accesstoken",
        "refreshtoken",
        "csrftoken",
        "secretkey",
        "sshkey",
        "apitoken",
        "userpassword",
        "privatekey",
    ):
        assert probed[key] == "[REDACTED]", (key, probed)
    assert probed["author"] == "owner-1"
    assert probed["max_cost_per_session"] == {"amount": "5.000000", "currency": "USD"}


def test_redact_text_cr_r2_json_and_unterminated_pem() -> None:
    """CR R2: JSON-quoted credential pairs and unterminated PEM bodies redact."""
    # Headers are constructed so the literal private-key block never appears
    # in source (gitleaks CI scan); the runtime strings are identical.
    pem_begin = "-" * 5 + "BEGIN RSA PRIVATE KEY" + "-" * 5
    openssh_begin = "-" * 5 + "BEGIN OPENSSH PRIVATE KEY" + "-" * 5
    json_out = redact_text('{"password": "' + FAKE_SECRET + '", "user": "owner-1"}')
    assert FAKE_SECRET not in json_out, json_out
    pem_out = redact_text(f"start\n{pem_begin}\n{FAKE_SECRET}\nno end line")
    assert FAKE_SECRET not in pem_out, pem_out
    assert "BEGIN" not in pem_out
    probed = redact_evidence(
        {
            "detail": '{"password": "' + FAKE_SECRET + '"}',
            "blob": f"{openssh_begin}\n{FAKE_SECRET}",
        }
    )
    assert probed["detail"] == "[REDACTED]"
    assert probed["blob"] == "[REDACTED]"
