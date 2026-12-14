"""Disposable-environment automation for the genuine product-E2E run (PAND-158, I3).

Stdlib-only operator tooling around the PAND-157 product-E2E harness
(``product_e2e_orchestrator`` / ``test_live_product_e2e``). It automates
everything authorized without credentials and fails closed on everything
else:

- ``plan``: ordered dry-run plan (names only, no secret values, no network).
- ``check-env``: presence/policy matrix for the ``RED2PR_PRODUCT_E2E_*``
  names plus the live-cert approval id. Values are never printed.
- ``validate-scenario``: materializes the seeded scenario locally and
  proves baseline-red / compile-green without any network.
- ``webhook-secret``: generates the GitHub webhook secret locally
  (``secrets`` RNG, owner-only file). The value is never printed, logged,
  or posted; the operator delivers it to GitHub and the stack over a
  secure channel at execution time.
- ``seed-repo``: creates/pushes the disposable repo (dry-run by default;
  ``--execute`` shells to ``gh``/``git`` with argv lists, no shell).
- ``start-stack``: ``dev_stack.py check`` then foreground ``up``
  (dry-run by default). Public HTTPS ingress (Path C: tunnel/VPS in
  front of loopback) stays operator infrastructure; this tool validates
  the URL policy and prints the requirement, it does not provision it.
- ``collect-evidence``: redacts + hashes a ``product-e2e-evidence.v1``
  report and writes a manifest. Adapter evidence is refused, never
  relabeled.
- ``teardown``: ordered teardown plan; destructive steps require an
  exact ``--confirm-disposable <owner/repo>`` match and ``--execute``.

Standing rules: never target ``nguywnben/red2pr``; never print secret
values; never merge Dependabot PRs; no spending or settings writes here.
State (non-secret facts only) lives in ``--state-dir`` (default
``.local-data/product-e2e``) so reruns are idempotent.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[4]
SCENARIO_DIR = Path(__file__).resolve().parent / "product_e2e_scenario"
PROTECTED_REPO = "nguywnben/red2pr"
STATE_FILE_NAME = "state.json"
ENV_CLI = "uv run python apps/control-plane/tests/live_cert/product_e2e_env.py"
APPROVAL_ENV = "RED2PR_LIVE_CERT_APPROVAL_ID"

# Env names the credentialed session must supply (presence only checked).
REQUIRED_ENV_NAMES: tuple[str, ...] = (
    APPROVAL_ENV,
    "RED2PR_PRODUCT_E2E_STACK_URL",
    "RED2PR_PRODUCT_E2E_WORKSPACE",
    "RED2PR_PRODUCT_E2E_CANDIDATE_SHA",
    "RED2PR_PRODUCT_E2E_GITHUB_REPO",
    "RED2PR_PRODUCT_E2E_GITHUB_APP_ID",
    "RED2PR_PRODUCT_E2E_GITHUB_INSTALLATION_ID",
    "RED2PR_PRODUCT_E2E_GITHUB_APP_PEM",
    "RED2PR_PRODUCT_E2E_GITHUB_WEBHOOK_SECRET",
    "RED2PR_PRODUCT_E2E_META_API_KEY",
    "RED2PR_PRODUCT_E2E_META_SPEND_CAP_USD",
)
# Either a fresh bootstrap token or an owner login (+TOTP when enrolled).
BOOTSTRAP_ENV_NAMES: tuple[str, ...] = (
    "RED2PR_PRODUCT_E2E_BOOTSTRAP_TOKEN",
    "RED2PR_PRODUCT_E2E_OWNER_EMAIL",
    "RED2PR_PRODUCT_E2E_OWNER_PASSWORD",
    "RED2PR_PRODUCT_E2E_OWNER_TOTP_SECRET",
)
OPTIONAL_ENV_NAMES: tuple[str, ...] = (
    "RED2PR_PRODUCT_E2E_REQUIRED_CHECKS",
    "RED2PR_PRODUCT_E2E_DEADLINE_SECONDS",
    "RED2PR_PRODUCT_E2E_POLL_INTERVAL_SECONDS",
    "RED2PR_PRODUCT_E2E_EVIDENCE_PATH",
    "RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD",
)
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_REPO_RE = re.compile(r"^[^/\s]+/[^/\s]+$")
_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
# Key segments are matched after lowercasing and normalizing -/_ so dash
# and underscore spellings cannot slip past (Security Auditor Low, PAND-158).
# Matching is segment-aware (PAND-160): innocuous keys that merely contain
# a marker as a substring ("author", "max_cost_per_session") are not
# over-redacted, while every credential-family segment still redacts.
_SECRET_KEY_SEGMENTS = frozenset(
    {
        "secret",
        "password",
        "passwd",
        "pem",
        "token",
        "credential",
        "private",
        "totp",
        "bearer",
        "cookie",
        "ssh",
    }
)
# Segments that make a "session" segment a money/limit key, not a session id.
_SESSION_MONEY_SEGMENTS = frozenset({"cost", "spend", "cap", "limit", "max", "per"})
# Strong substrings catch concatenated spellings (bearerToken, mysecret,
# sessionid) that segment-exact matching misses (SA Low 4). Fail-closed:
# a segment merely containing one of these is treated as credential-class.
_STRONG_KEY_SUBSTRINGS = (
    "secret",
    "password",
    "passwd",
    "token",
    "bearer",
    "cookie",
    "credential",
    "ssh",
    "private",
    "pem",
    "totp",
)
# "auth..." segments that are attribution words, not credentials. Exact set:
# "authorization" shares the "author" prefix and must still redact.
_AUTH_INNOCUOUS_SEGMENTS = frozenset(
    {"author", "authors", "authority", "authoritative", "authorship"}
)
_CREDENTIAL_VALUE_RE = (
    r"(?:api[_-]?key|apikey|password|passwd|secret|token|authorization|"
    r"credentials?|private[_-]?key)"
)
# Value group: quoted strings redact whole (SA Medium follow-up), bare
# values run to whitespace/comma/semicolon.
_CREDENTIAL_VALUE_GROUP = r"""(?:"[^"]*"|'[^']*'|[^\s,;]+)"""
# Key=value detection allows a word-char prefix (client_secret=...): a \b
# anchor cannot match after "_" (SA Medium 1). The credential name must
# still be immediately followed by the separator, so innocuous long words
# (tokenizer=, secretary=) do not match.
_REDACT_VALUE_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{8,}"),
    re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/=_-]{8,}"),
    re.compile(r"(?i)\bsk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    # Optional quotes around the KEY cover JSON shapes {"password": "v"}
    # (CR R2); the value group itself consumes any quoted value whole, so
    # no quote is consumed after the separator (spaced quoted values
    # would otherwise leak their second word, CR round 3).
    re.compile(
        r"(?i)[\"']?[A-Za-z0-9_-]*?"
        + _CREDENTIAL_VALUE_RE
        + r"[\"']?\s*[:=]\s*"
        + _CREDENTIAL_VALUE_GROUP
    ),
    # Token-only userinfo (https://<token>@host) redacts too (SA Medium 3).
    re.compile(r"://[^/\s:@]+(?::[^/\s@]*)?@"),
)
# Substring substitutions for free-text (exceptions, subprocess stderr):
# the surrounding context stays readable, the secret itself does not.
_REDACT_TEXT_SUBSTITUTIONS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        # Unterminated blocks redact to end-of-text (CR R2, fail closed).
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
            re.DOTALL,
        ),
        "[REDACTED]",
    ),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._-]{8,}"), r"\1[REDACTED]"),
    # Basic before key=value, or the key=value rule eats only "Basic" (SA 2).
    (re.compile(r"(?i)\b(basic\s+)[A-Za-z0-9+/=_-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\bsk-[A-Za-z0-9_-]{8,}"), "[REDACTED]"),
    (
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
        ),
        "[REDACTED]",
    ),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "[REDACTED]"),
    (re.compile(r"(://)[^/\s:@]+(?::[^/\s@]*)?@"), r"\1[REDACTED]@"),
    (
        re.compile(
            r"(?i)([\"']?[A-Za-z0-9_-]*?"
            + _CREDENTIAL_VALUE_RE
            + r"[\"']?)(\s*[:=]\s*)"
            + _CREDENTIAL_VALUE_GROUP
        ),
        r"\1\2[REDACTED]",
    ),
)


def redact_text(text: str) -> str:
    """Replace credential-shaped substrings in free text with ``[REDACTED]``.

    Applied to exception text and subprocess stderr before either reaches
    evidence, state files, or stdout (PAND-160 item (d)). Fail-closed
    direction: anything matching a credential shape is substituted even
    when the surrounding key is innocuous.
    """
    redacted = text
    for pattern, replacement in _REDACT_TEXT_SUBSTITUTIONS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


MAX_SPEND_CAP_USD = Decimal("1000")


def stack_url_problem(stack_url: str) -> str | None:
    """HTTPS required except loopback (Security Auditor Low, PAND-157 -> I3)."""
    parsed = urlparse(stack_url.strip())
    if not parsed.scheme or not parsed.hostname:
        return "stack URL is missing or malformed (RED2PR_PRODUCT_E2E_STACK_URL)"
    if parsed.scheme == "https":
        return None
    if parsed.scheme == "http" and parsed.hostname.lower() in LOOPBACK_HOSTS:
        return None
    return (
        "stack URL must use https (http is allowed only for loopback hosts); "
        "refusing to send credentials over plaintext"
    )


def disposable_repo_problem(repo_full_name: str) -> str | None:
    """Fail closed unless the target is a disposable owner/repo, never red2pr."""
    name = repo_full_name.strip()
    if not _REPO_RE.match(name):
        return "disposable repo must have the form <owner>/<repo>"
    owner, repo = name.split("/", 1)
    if not _SLUG_RE.match(owner) or not _SLUG_RE.match(repo):
        return "disposable repo owner/name contain unsupported characters"
    if name.lower() == PROTECTED_REPO:
        return "refusing to target the product repository (nguywnben/red2pr)"
    return None


def spend_cap_problem(raw: str) -> str | None:
    try:
        cap = Decimal(raw.strip())
    except (InvalidOperation, ValueError):
        return "spend cap is missing or not a decimal amount"
    if not cap.is_finite() or not (Decimal("0") < cap <= MAX_SPEND_CAP_USD):
        return "spend cap must satisfy 0 < cap <= 1000 USD"
    return None


def candidate_sha_problem(sha: str, *, expected: str | None = None) -> str | None:
    value = sha.strip().lower()
    if not _SHA_RE.match(value):
        return "candidate SHA must be a full 40-hex commit SHA (pin-check the successor SHA)"
    if expected is not None and value != expected.strip().lower():
        return "candidate SHA does not match the pinned successor SHA"
    return None


def _in_ci(env: Mapping[str, str] | None = None) -> bool:
    source = os.environ if env is None else env
    return source.get("CI", "").strip().lower() in {"true", "1", "yes"}


def workspace_slug_problem(slug: str) -> str | None:
    """Workspace slug charset guard (the harness interpolates it into API paths)."""
    if not _SLUG_RE.match(slug.strip()):
        return "workspace slug contains unsupported characters (RED2PR_PRODUCT_E2E_WORKSPACE)"
    return None


def env_presence(
    env: Mapping[str, str] | None = None,
) -> dict[str, bool]:
    """Presence flags by env NAME only; values never leave this function.

    Includes the harness-consumed optional names so the matrix covers
    every name the credentialed session may set (Code Reviewer optional).
    """
    source = os.environ if env is None else env
    presence = {name: bool(source.get(name, "").strip()) for name in REQUIRED_ENV_NAMES}
    presence.update({name: bool(source.get(name, "").strip()) for name in BOOTSTRAP_ENV_NAMES})
    presence.update({name: bool(source.get(name, "").strip()) for name in OPTIONAL_ENV_NAMES})
    return presence


def check_env_problems(
    env: Mapping[str, str] | None = None,
    *,
    expected_candidate_sha: str | None = None,
) -> list[str]:
    """Fail-closed pre-flight for the credentialed session. Names only."""
    source = os.environ if env is None else env
    problems: list[str] = []
    if _in_ci(source):
        problems.append("CI detected: the live product-E2E must never run in CI")
    presence = env_presence(source)
    for name in REQUIRED_ENV_NAMES:
        if not presence[name]:
            problems.append(f"missing env value: {name}")
    # Mirror the harness gate exactly: a bootstrap token, or an owner
    # login defined as email AND password (CR-1). Email alone is refused.
    has_owner_login = (
        presence["RED2PR_PRODUCT_E2E_OWNER_EMAIL"] and presence["RED2PR_PRODUCT_E2E_OWNER_PASSWORD"]
    )
    if not (presence["RED2PR_PRODUCT_E2E_BOOTSTRAP_TOKEN"] or has_owner_login):
        problems.append(
            "missing owner bootstrap: set RED2PR_PRODUCT_E2E_BOOTSTRAP_TOKEN "
            "(fresh stack claim) or RED2PR_PRODUCT_E2E_OWNER_EMAIL + "
            "RED2PR_PRODUCT_E2E_OWNER_PASSWORD"
        )
    workspace = source.get("RED2PR_PRODUCT_E2E_WORKSPACE", "").strip()
    if workspace:
        problem = workspace_slug_problem(workspace)
        if problem:
            problems.append(problem)
    stack_url = source.get("RED2PR_PRODUCT_E2E_STACK_URL", "").strip()
    if stack_url:
        problem = stack_url_problem(stack_url)
        if problem:
            problems.append(problem)
    repo = source.get("RED2PR_PRODUCT_E2E_GITHUB_REPO", "").strip()
    if repo:
        problem = disposable_repo_problem(repo)
        if problem:
            problems.append(problem)
    cap_raw = source.get("RED2PR_PRODUCT_E2E_META_SPEND_CAP_USD", "").strip()
    if cap_raw:
        problem = spend_cap_problem(cap_raw)
        if problem:
            problems.append(problem)
    # PAND-160 (c): the daily-cap opt-in, when set, must be a positive
    # amount; malformed input refuses here instead of silently defaulting.
    # SA Low 6 (taken): ceiling at MAX_SPEND_CAP_USD, and the production
    # validator floor (positive daily must be >= the session cap).
    daily_raw = source.get("RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD", "").strip()
    if daily_raw:
        try:
            daily_cap = Decimal(daily_raw)
        except (InvalidOperation, ValueError):
            daily_cap = Decimal("0")
        if not daily_cap.is_finite() or daily_cap <= 0:
            problems.append(
                "daily workspace cap opt-in must be a positive decimal amount "
                "(RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD)"
            )
        elif daily_cap > MAX_SPEND_CAP_USD:
            problems.append(
                "daily workspace cap opt-in exceeds the maximum spend cap "
                "(RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD)"
            )
        elif cap_raw:
            try:
                session_cap = Decimal(cap_raw)
            except (InvalidOperation, ValueError):
                session_cap = Decimal("0")
            if session_cap.is_finite() and session_cap > 0 and daily_cap < session_cap:
                problems.append(
                    "daily workspace cap opt-in must be at least the approved "
                    "session cap (RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD)"
                )
    sha = source.get("RED2PR_PRODUCT_E2E_CANDIDATE_SHA", "").strip()
    if sha:
        problem = candidate_sha_problem(sha, expected=expected_candidate_sha)
        if problem:
            problems.append(problem)
    return problems


def generate_webhook_secret_file(path: Path) -> str:
    """Write a fresh webhook secret to an owner-only file; never print it.

    Returns a short sha256 fingerprint (first 12 hex) for log correlation.
    Refuses to overwrite and refuses symlink targets (fail closed).
    """
    if path.is_symlink():
        raise ValueError(f"refusing symlink secret path: {path}")
    if path.exists():
        raise ValueError(f"refusing to overwrite existing secret file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    value = secrets.token_hex(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, (value + "\n").encode("ascii"))
    finally:
        os.close(fd)
    if os.name != "nt":
        path.chmod(0o600)
    return hashlib.sha256(value.encode("ascii")).hexdigest()[:12]


def load_state(state_dir: Path) -> dict[str, Any]:
    state_path = state_dir / STATE_FILE_NAME
    if not state_path.is_file():
        return {"steps": {}}
    data = json.loads(state_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("steps"), dict):
        raise ValueError(f"corrupt state file: {state_path}")
    return data


def save_state(state_dir: Path, state: Mapping[str, Any]) -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    state_path = state_dir / STATE_FILE_NAME
    state_path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return state_path


def record_step(state_dir: Path, step: str, facts: Mapping[str, Any]) -> dict[str, Any]:
    """Record one completed step (non-secret facts only) and persist it."""
    state = load_state(state_dir)
    steps: dict[str, Any] = state["steps"]
    steps[step] = {
        "status": "done",
        "at": datetime.now(tz=UTC).isoformat(),
        "facts": dict(facts),
    }
    save_state(state_dir, state)
    return state


def validate_scenario(
    work_dir: Path,
    scenario_dir: Path = SCENARIO_DIR,
    *,
    guard_root: Path | None = None,
) -> dict[str, Any]:
    """Prove baseline-red / compile-green locally. No network, no credentials.

    Copies the scenario assets, runs ``python -m pytest -q`` (must fail
    with the seeded ``assert 0 == 4``) and ``py_compile`` (must pass, the
    ``cert-unit`` job shape). Returns non-secret facts for the state file.
    When ``guard_root`` is given, ``work_dir`` must sit strictly inside
    it before anything is deleted (the CLI passes the state dir).
    """
    if guard_root is not None:
        resolved_root = guard_root.resolve()
        resolved_work = work_dir.resolve()
        if resolved_work == resolved_root or resolved_root not in resolved_work.parents:
            raise ValueError("refusing scenario work dir outside the guard root")
    if work_dir.exists():
        shutil.rmtree(work_dir)
    shutil.copytree(scenario_dir, work_dir)
    pytest_run = subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
        cwd=work_dir,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    compile_run = subprocess.run(
        [sys.executable, "-m", "py_compile", "src/calc.py"],
        cwd=work_dir,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    red = pytest_run.returncode != 0 and "assert 0 == 4" in (pytest_run.stdout + pytest_run.stderr)
    return {
        "scenario_dir": str(scenario_dir),
        "pytest_red": red,
        "pytest_returncode": pytest_run.returncode,
        "py_compile_returncode": compile_run.returncode,
        "workflow_jobs": ["cert-ci", "cert-unit"],
        "ok": bool(red and compile_run.returncode == 0),
    }


def _key_is_secret(key: object) -> bool:
    """Segment-aware credential-key classification (PAND-160 item (d)).

    A key redacts when any ``_``-separated segment (after ``-``/``_``
    normalization) names a credential family, when the key is an api-key
    spelling, when a segment is an ``auth*`` form other than ``author*``,
    or when a ``session`` segment denotes a session identifier rather
    than a money/limit key. Unknown credential-adjacent spellings stay
    fail-closed via the exact/plural segment rules.
    """
    # Split camelCase boundaries first (accessToken -> access_token,
    # SSHKey -> ssh_key) so compound spellings segment like their
    # snake_case equivalents (CR R1); then lowercase and normalize -/_.
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", str(key))
    normalized = spaced.lower().replace("-", "_")
    if "api_key" in normalized or "apikey" in normalized.replace("_", ""):
        return True
    segments = [segment for segment in normalized.split("_") if segment]
    for segment in segments:
        if segment in _SECRET_KEY_SEGMENTS or segment.rstrip("s") in _SECRET_KEY_SEGMENTS:
            return True
        if any(strong in segment for strong in _STRONG_KEY_SUBSTRINGS):
            return True
        if segment.startswith("credential"):
            return True
        if segment.startswith("oauth"):
            return True
        if segment.startswith("session") and not (_SESSION_MONEY_SEGMENTS & set(segments)):
            return True
        # "authorization" starts with "author", so the innocuous forms are
        # an exact set rather than a prefix exclusion.
        if segment.startswith("auth") and segment not in _AUTH_INNOCUOUS_SEGMENTS:
            return True
    return False


def _value_looks_secret(value: str) -> bool:
    return any(pattern.search(value) for pattern in _REDACT_VALUE_PATTERNS)


def redact_evidence(value: Any) -> Any:
    """Defense-in-depth redaction for evidence files (keys by meaning).

    Keys are matched after lowercasing and ``-``/``_`` normalization;
    string values matching credential shapes (PEM blocks, bearer
    tokens, ``sk-`` keys) are redacted regardless of their key.
    """
    if isinstance(value, Mapping):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            if _key_is_secret(key):
                redacted[str(key)] = "[REDACTED]"
            else:
                redacted[str(key)] = redact_evidence(item)
        return redacted
    if isinstance(value, list):
        return [redact_evidence(item) for item in value]
    if isinstance(value, str) and _value_looks_secret(value):
        return "[REDACTED]"
    return value


# Mirror of PRODUCT_LEG_IDS in product_e2e_orchestrator. This module stays
# stdlib-only (the orchestrator imports from here), so the collector carries
# its own copy and a test pins the two against drift (PAND-163 carry 3).
PRODUCT_EVIDENCE_LEG_IDS: tuple[str, ...] = (
    "stack_health",
    "owner_session_mfa",
    "workspace_bootstrap",
    "provider_connection",
    "catalog_sync_repo",
    "model_config_consent_budget",
    "repo_policy",
    "worker_enrollment",
    "seed_disposable_repo",
    "webhook_repair_persisted",
    "sandbox_patch_awaiting_approval",
    "persisted_approval",
    "approval_decision",
    "draft_pr_nonempty_diff",
    "remote_ci_bounded_wait",
    "evidence_crosscheck",
)
_PRODUCT_GATE_LEG_IDS = {"LIVE": "live_gate", "DRESS_REHEARSAL": "dress_rehearsal_gate"}
_PRODUCT_LEG_STATUSES = frozenset({"PASS", "FAIL", "BLOCKED", "NOT_RUN"})


def _recompute_product_verdict(payload: Mapping[str, Any]) -> tuple[str, bool]:
    """Validate legs strictly, then recompute (overall, product_e2e_pass).

    Stored verdict fields are treated as untrusted claims: a tampered or
    stale ``overall``/``product_e2e_pass`` (one that no longer matches the
    legs in the same payload) refuses collection, as do missing, duplicate,
    unknown, or adapter-level legs. The recomputation mirrors
    ``ProductReport`` exactly, including gate-blocked inference for payloads
    that predate an explicit ``gate_blocked`` field: a refused gate emits
    the gate leg FAIL with every product leg NOT_RUN and overall BLOCKED.
    """
    mode = payload.get("mode")
    if not isinstance(mode, str) or mode not in _PRODUCT_GATE_LEG_IDS:
        raise ValueError(f"evidence mode {mode!r} is not a product mode; refusing to collect")
    run_id = payload.get("run_id")
    if not isinstance(run_id, str) or not run_id.strip():
        raise ValueError("evidence run_id is missing; refusing incomplete evidence")
    candidate_sha = payload.get("candidate_sha")
    if candidate_sha is not None and (
        not isinstance(candidate_sha, str) or candidate_sha_problem(candidate_sha)
    ):
        raise ValueError("evidence candidate_sha is malformed; refusing to collect")
    raw_legs = payload.get("legs")
    if not isinstance(raw_legs, list) or not raw_legs:
        raise ValueError("evidence legs are missing or empty; refusing incomplete evidence")
    gate_id = _PRODUCT_GATE_LEG_IDS[mode]
    expected_ids = [gate_id, *PRODUCT_EVIDENCE_LEG_IDS]
    statuses: dict[str, str] = {}
    for leg in raw_legs:
        if not isinstance(leg, Mapping):
            raise ValueError("evidence leg is not an object; refusing incomplete evidence")
        leg_id = leg.get("id")
        if not isinstance(leg_id, str) or not leg_id.strip():
            raise ValueError("evidence leg without an id; refusing incomplete evidence")
        if leg_id in statuses:
            raise ValueError(f"duplicate evidence leg {leg_id!r}; refusing")
        status = leg.get("status")
        if not isinstance(status, str) or status not in _PRODUCT_LEG_STATUSES:
            raise ValueError(f"evidence leg {leg_id!r} has no valid status; refusing")
        if leg.get("evidence_level") != "product_e2e":
            raise ValueError(
                f"evidence leg {leg_id!r} is not product_e2e level; "
                "adapter legs are never relabeled"
            )
        statuses[leg_id] = str(status)
    if set(statuses) != set(expected_ids):
        missing = sorted(set(expected_ids) - set(statuses))
        unexpected = sorted(set(statuses) - set(expected_ids))
        raise ValueError(
            f"evidence legs incomplete or unexpected (missing={missing}, "
            f"unexpected={unexpected}); refusing"
        )
    gate_blocked_shape = statuses[gate_id] == "FAIL" and all(
        statuses[leg_id] == "NOT_RUN" for leg_id in PRODUCT_EVIDENCE_LEG_IDS
    )
    explicit_gate = payload.get("gate_blocked")
    if explicit_gate is not None and not isinstance(explicit_gate, bool):
        raise ValueError("evidence gate_blocked is not a boolean; refusing")
    gate_blocked = bool(explicit_gate) if explicit_gate is not None else gate_blocked_shape
    if gate_blocked and not gate_blocked_shape:
        raise ValueError("evidence claims gate-blocked but legs contradict it; refusing")
    values = [statuses[leg_id] for leg_id in expected_ids]
    if gate_blocked:
        overall = "BLOCKED"
    elif any(s == "FAIL" for s in values):
        overall = "FAIL"
    elif any(s != "PASS" for s in values):
        overall = "BLOCKED"
    elif mode == "DRESS_REHEARSAL":
        # Dress proves mechanics only; it can never emit product PASS.
        overall = "BLOCKED"
    else:
        overall = "PASS"
    product_e2e_pass = (
        mode == "LIVE" and not gate_blocked and bool(values) and all(s == "PASS" for s in values)
    )
    if payload.get("overall") != overall:
        raise ValueError(
            f"stored overall {payload.get('overall')!r} contradicts recomputed "
            f"{overall!r} from legs; refusing inconsistent evidence"
        )
    stored_pass = payload.get("product_e2e_pass")
    if type(stored_pass) is not bool or stored_pass != product_e2e_pass:
        raise ValueError(
            f"stored product_e2e_pass {stored_pass!r} contradicts recomputed "
            f"{product_e2e_pass!r} from legs; refusing inconsistent evidence"
        )
    return overall, product_e2e_pass


def collect_evidence(evidence_path: Path, state_dir: Path) -> dict[str, Any]:
    """Redact + hash a product-E2E evidence report; refuse adapter reports.

    PAND-163 carry 3: verdicts are recomputed from validated legs and any
    inconsistency (missing legs, tampered/stale stored verdicts, adapter
    legs) refuses before anything is written.
    """
    payload = json.loads(evidence_path.read_text(encoding="utf-8"))
    if not isinstance(payload, Mapping):
        raise ValueError("evidence payload is not a JSON object; refusing to collect")
    if payload.get("evidence_level") != "product_e2e":
        raise ValueError("evidence_level is not product_e2e; adapter evidence is never relabeled")
    if payload.get("schema_version") != "product-e2e-evidence.v1":
        raise ValueError("evidence schema is not product-e2e-evidence.v1; refusing")
    overall, product_e2e_pass = _recompute_product_verdict(payload)
    redacted = redact_evidence(payload)
    encoded = (json.dumps(redacted, indent=2, sort_keys=True) + "\n").encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()
    state_dir.mkdir(parents=True, exist_ok=True)
    out_path = state_dir / "product-e2e-evidence.redacted.json"
    out_path.write_bytes(encoded)
    manifest = {
        "source": str(evidence_path),
        "redacted_path": str(out_path),
        "sha256": digest,
        "candidate_sha": payload.get("candidate_sha"),
        "overall": overall,
        "product_e2e_pass": product_e2e_pass,
        "collected_at": datetime.now(tz=UTC).isoformat(),
    }
    (state_dir / "evidence-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest


def build_plan(
    *,
    repo_full_name: str,
    candidate_sha: str,
    stack_url: str,
    state_dir: Path,
) -> dict[str, Any]:
    """Ordered credentialed-session plan. Pure: no network, no subprocess."""
    problems: list[str] = []
    repo_problem = disposable_repo_problem(repo_full_name)
    if repo_problem:
        problems.append(repo_problem)
    sha_problem = candidate_sha_problem(candidate_sha)
    if sha_problem:
        problems.append(sha_problem)
    url_problem = stack_url_problem(stack_url)
    if url_problem:
        problems.append(url_problem)
    done: dict[str, Any] = {}
    if state_dir.is_dir():
        try:
            done = load_state(state_dir)["steps"]
        except (ValueError, json.JSONDecodeError):
            problems.append("existing state file is corrupt; refusing to plan over it")
    steps: list[dict[str, Any]] = [
        {
            "id": "pin_check",
            "detail": (
                "git ls-remote origin refs/heads/main must equal the pinned "
                f"candidate SHA {candidate_sha[:12]}...; checkout that SHA clean"
            ),
        },
        {
            "id": "webhook_secret",
            "detail": (
                f"generate locally with: {ENV_CLI} webhook-secret "
                "--output-file <vault-file> (0600, value never printed); deliver "
                "to GitHub App webhook config + RED2PR_PRODUCT_E2E_GITHUB_WEBHOOK_SECRET "
                "over a secure channel at execution time only"
            ),
        },
        {
            "id": "validate_scenario",
            "detail": f"{ENV_CLI} validate-scenario (local red/green proof)",
        },
        {
            "id": "seed_disposable_repo",
            "detail": (
                f"create private disposable repo {repo_full_name} and push the "
                "broken-main scenario (jobs cert-ci/cert-unit); dry-run first, "
                "then --execute once"
            ),
        },
        {
            "id": "start_stack",
            "detail": (
                "uv run python scripts/dev_stack.py check, then foreground up "
                "(loopback default). Path C: put HTTPS ingress (tunnel/VPS "
                "reverse proxy with TLS) in front of loopback and set "
                "RED2PR_PRODUCT_E2E_STACK_URL to the public https URL; GitHub "
                "webhooks cannot reach loopback"
            ),
        },
        {
            "id": "check_env",
            "detail": (
                f"{ENV_CLI} check-env --expected-candidate-sha "
                f"{candidate_sha} (names only; CI must be unset)"
            ),
        },
        {
            "id": "worker_supervisor",
            "detail": (
                "start red2pr-worker supervisor; the deployed stack mints the "
                "one-use enrollment token during the run "
                "(POST /api/v1/system/workers/enrollments) and the supervisor "
                "presents it over mTLS itself. Pull the pinned runner image "
                "digest from apps/worker-supervisor/profiles/python_pytest_linux/"
            ),
        },
        {
            "id": "run_product_e2e_once",
            "detail": (
                "single approved LIVE attempt: uv run pytest "
                "apps/control-plane/tests/live_cert/test_live_product_e2e.py -v "
                "with RED2PR_PRODUCT_E2E_EVIDENCE_PATH set. Polling inside the "
                "harness never re-spends Meta; a rerun is a new attempt under "
                "a new approval (spend cap multiplies per attempt)"
            ),
        },
        {
            "id": "collect_evidence",
            "detail": f"{ENV_CLI} collect-evidence --evidence <path>",
        },
        {
            "id": "teardown",
            "detail": (
                f"{ENV_CLI} teardown --confirm-disposable "
                f"{repo_full_name} (dry-run first; --execute to apply)"
            ),
        },
    ]
    for step in steps:
        step["already_done"] = step["id"] in done
        step["recorded_facts"] = done.get(step["id"], {}).get("facts")
    return {"problems": problems, "steps": steps}


def teardown_steps(repo_full_name: str, *, delete_repo: bool = False) -> list[dict[str, Any]]:
    """Ordered teardown. Pure plan; execution gates live in the CLI."""
    problem = disposable_repo_problem(repo_full_name)
    if problem:
        raise ValueError(problem)
    steps: list[dict[str, Any]] = [
        {
            "id": "close_draft_prs",
            "detail": (
                f"for each open PR on {repo_full_name}: "
                f"gh pr close <number> --repo {repo_full_name} --delete-branch"
            ),
        },
        {
            "id": "archive_or_delete_repo",
            "detail": (
                f"gh repo archive {repo_full_name} --yes"
                if not delete_repo
                else f"gh repo delete {repo_full_name} --yes (irreversible)"
            ),
        },
        {
            "id": "uninstall_app_reference",
            "detail": (
                "manual Owner step (no safe API automation): GitHub Settings -> "
                "Developer settings -> GitHub Apps -> <cert app> -> Uninstall "
                "from the disposable repo, then suspend/revoke as needed. The "
                "script prints this step; it never calls it unaudited."
            ),
        },
        {
            "id": "stop_stack",
            "detail": (
                "stop the dev_stack foreground process (Ctrl+C in its terminal; "
                "instance data under the data dir is preserved). With "
                "--pid-file, only a pid whose command line is exactly a Python "
                "interpreter running this repo's scripts/dev_stack.py (or the "
                "uv run equivalent) is signalled (SIGTERM); the identity is "
                "validated before any teardown step runs."
            ),
        },
        {
            "id": "unset_env",
            "detail": "unset " + " ".join([*REQUIRED_ENV_NAMES, *BOOTSTRAP_ENV_NAMES]),
        },
        {
            "id": "shred_local_copies",
            "detail": (
                "delete the local webhook-secret file and any exported credential "
                "files from the operator host (shred/rm); evidence redacted copy "
                "and manifest in the state dir are the retained record"
            ),
        },
    ]
    return steps


def _run(argv: Sequence[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv lists only, never shell
        list(argv), cwd=cwd, capture_output=True, text=True, timeout=600, check=False
    )


def seed_repo_commands(repo_full_name: str, seed_dir: Path) -> list[list[str]]:
    """Exact command plan for seeding (also the dry-run output)."""
    remote = f"https://github.com/{repo_full_name}.git"
    return [
        ["gh", "repo", "view", repo_full_name],
        ["gh", "repo", "create", repo_full_name, "--private"],
        ["git", "init", "-b", "main", str(seed_dir)],
        ["git", "-C", str(seed_dir), "add", "-A"],
        [
            "git",
            "-C",
            str(seed_dir),
            "-c",
            "user.name=red2pr-cert-e2e",
            "-c",
            "user.email=cert-e2e@localhost",
            "commit",
            "-m",
            "cert-e2e: seed broken main for product E2E (PAND-158)",
        ],
        ["git", "-C", str(seed_dir), "remote", "add", "origin", remote],
        ["git", "-C", str(seed_dir), "push", "-u", "origin", "main"],
    ]


def execute_seed_repo(repo_full_name: str, state_dir: Path) -> dict[str, Any]:
    """Create (or reuse) the disposable repo and push the scenario. Idempotent.

    A recorded successful seed for the same repo short-circuits from
    state (CR-3): re-running after success performs no `gh`/`git` calls
    and returns the recorded facts, instead of failing non-fast-forward.
    """
    problem = disposable_repo_problem(repo_full_name)
    if problem:
        raise ValueError(problem)
    if _in_ci():
        raise ValueError("refusing to seed from CI; the live session is local/manual only")
    if state_dir.is_dir():
        recorded: dict[str, Any] = (
            load_state(state_dir)["steps"].get("seed_disposable_repo", {}).get("facts", {})
        )
        if isinstance(recorded, Mapping) and recorded.get("repo") == repo_full_name:
            return {**dict(recorded), "short_circuit": True, "already_recorded": True}
    if shutil.which("gh") is None or shutil.which("git") is None:
        raise ValueError("gh and git must be on PATH for seed-repo --execute")
    view = _run(["gh", "repo", "view", repo_full_name, "--json", "nameWithOwner,visibility"])
    reused = view.returncode == 0
    visibility = "private"
    if reused:
        try:
            payload = json.loads(view.stdout or "{}")
        except json.JSONDecodeError:
            payload = {}
        seen_visibility = (
            str(payload.get("visibility") or "").upper() if isinstance(payload, Mapping) else ""
        )
        if seen_visibility != "PRIVATE":
            raise ValueError(
                f"refusing to push the scenario to {repo_full_name}: existing repo "
                f"visibility is {seen_visibility or 'unknown'}, expected PRIVATE"
            )
    else:
        created = _run(["gh", "repo", "create", repo_full_name, "--private"])
        if created.returncode != 0:
            raise ValueError(f"gh repo create failed: {redact_text(created.stderr)[:300]}")
    seed_dir = state_dir / "seed-repo"
    if seed_dir.exists():
        shutil.rmtree(seed_dir)
    shutil.copytree(SCENARIO_DIR, seed_dir)
    for argv in seed_repo_commands(repo_full_name, seed_dir)[2:]:
        run = _run(argv)
        if run.returncode != 0:
            raise ValueError(
                f"seed step failed ({argv[0]} {argv[1] if len(argv) > 1 else ''}): "
                f"{redact_text(run.stderr or run.stdout)[:300]}"
            )
    head = _run(["git", "-C", str(seed_dir), "rev-parse", "HEAD"])
    facts: dict[str, Any] = {
        "repo": repo_full_name,
        "reused": reused,
        "seed_commit": head.stdout.strip() or None,
        "required_checks": ["cert-ci", "cert-unit"],
        "visibility": visibility,
    }
    record_step(state_dir, "seed_disposable_repo", facts)
    return facts


DEV_STACK_SCRIPT = REPO_ROOT / "scripts" / "dev_stack.py"
_PYTHON_INTERPRETER_RE = re.compile(r"^python(\d+(\.\d+)*)?$")


def _interpreter_is_python(token: str) -> bool:
    """Exact interpreter identity: basename is python / python3 / python3.x."""
    base = token.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return bool(_PYTHON_INTERPRETER_RE.match(base))


def _script_is_dev_stack(token: str, *, cwd: Path) -> bool:
    """Exact script identity: token resolves to this repo's dev_stack.py."""
    candidate = Path(token)
    resolved = candidate.resolve() if candidate.is_absolute() else (cwd / candidate).resolve()
    try:
        return resolved == DEV_STACK_SCRIPT.resolve()
    except OSError:
        return False


def _dev_stack_cmdline_problem(parts: Sequence[str], *, cwd: Path) -> str | None:
    """None only for an exact dev_stack invocation; else the refusal reason.

    Accepted shapes (positions are exact, never "any argv element"):
    ``[python*, <repo>/scripts/dev_stack.py, ...]`` and the ``uv run``
    wrapper form ``[uv, run, python*, <repo>/scripts/dev_stack.py, ...]``
    (``start-stack --execute`` launches via ``uv run python``). A correct
    script name under the wrong interpreter, the script name passed as a
    later argument, or a foreign ``dev_stack.py`` all refuse.
    """
    if (
        len(parts) >= 2
        and _interpreter_is_python(parts[0])
        and _script_is_dev_stack(parts[1], cwd=cwd)
    ):
        return None
    if (
        len(parts) >= 4
        and parts[0].replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] == "uv"
        and parts[1] == "run"
        and _interpreter_is_python(parts[2])
        and _script_is_dev_stack(parts[3], cwd=cwd)
    ):
        return None
    return (
        "pid command line does not match the exact dev_stack process identity "
        "(python interpreter + this repo's scripts/dev_stack.py); "
        "refusing to signal it"
    )


def _argv_has_dev_stack(parts: Sequence[str], *, cwd: Path | None = None) -> bool:
    """Strict successor of the any-element check (SA Low, PAND-163 carry 1)."""
    return _dev_stack_cmdline_problem(parts, cwd=cwd or REPO_ROOT) is None


def _proc_cmdline(pid: int) -> tuple[list[str], Path]:
    """(argv, cwd) for a live pid; ([], REPO_ROOT) when unreadable."""
    cmdline_path = Path(f"/proc/{pid}/cmdline")
    if not cmdline_path.is_file():
        return [], REPO_ROOT
    parts = [
        part for part in cmdline_path.read_bytes().decode("utf-8", "replace").split("\0") if part
    ]
    cwd_path = Path(f"/proc/{pid}/cwd")
    try:
        cwd = cwd_path.resolve()
    except OSError:
        cwd = REPO_ROOT
    return parts, cwd


def _parse_pid_file(pid_file: Path | None) -> int | None:
    """Pid from the pid file, or None when no pid file was supplied/exists."""
    if pid_file is None or not pid_file.is_file():
        return None
    text = pid_file.read_text(encoding="ascii").strip()
    try:
        pid = int(text)
    except ValueError:
        raise ValueError(
            f"pid file {pid_file} does not contain an integer pid; refusing teardown"
        ) from None
    if pid <= 0:
        raise ValueError(f"pid file {pid_file} does not contain a positive pid; refusing teardown")
    return pid


def _require_dev_stack_process(pid: int) -> None:
    """Fail closed unless the pid is exactly the dev_stack process."""
    parts, cwd = _proc_cmdline(pid)
    problem = _dev_stack_cmdline_problem(parts, cwd=cwd)
    if problem:
        raise ValueError(f"pid {pid}: {problem}")


def execute_teardown(
    repo_full_name: str,
    *,
    confirm_disposable: str,
    delete_repo: bool,
    pid_file: Path | None,
    state_dir: Path,
) -> dict[str, Any]:
    """Apply teardown. Destructive steps require the exact confirmation.

    PAND-163 carry 1: when a pid file is supplied, the exact
    interpreter + script identity is validated before ANY teardown
    mutation (a wrong pid leaves repo and stack untouched), and again
    immediately before signalling (pid-reuse guard).
    """
    problem = disposable_repo_problem(repo_full_name)
    if problem:
        raise ValueError(problem)
    if confirm_disposable != repo_full_name:
        raise ValueError(
            "teardown --execute requires --confirm-disposable matching the disposable repo exactly"
        )
    if _in_ci():
        raise ValueError("refusing teardown from CI")
    if shutil.which("gh") is None:
        raise ValueError("gh must be on PATH for teardown --execute")
    stack_pid = _parse_pid_file(pid_file)
    if stack_pid is not None:
        _require_dev_stack_process(stack_pid)
    closed: list[int] = []
    close_failures: list[int] = []
    listing = _run(
        [
            "gh",
            "pr",
            "list",
            "--repo",
            repo_full_name,
            "--state",
            "open",
            "--json",
            "number",
            "--limit",
            "100",
        ]
    )
    if listing.returncode != 0:
        raise ValueError(f"gh pr list failed before teardown: {redact_text(listing.stderr)[:300]}")
    for item in json.loads(listing.stdout or "[]"):
        number = int(item["number"])
        close_run = _run(
            ["gh", "pr", "close", str(number), "--repo", repo_full_name, "--delete-branch"]
        )
        if close_run.returncode == 0:
            closed.append(number)
        else:
            close_failures.append(number)
    if delete_repo:
        run = _run(["gh", "repo", "delete", repo_full_name, "--yes"])
        action = "deleted"
    else:
        run = _run(["gh", "repo", "archive", repo_full_name, "--yes"])
        action = "archived"
    if run.returncode != 0:
        raise ValueError(f"gh repo {action} failed: {redact_text(run.stderr)[:300]}")
    signalled_pid: int | None = None
    if stack_pid is not None:
        _require_dev_stack_process(stack_pid)
        os.kill(stack_pid, 15)
        signalled_pid = stack_pid
    facts: dict[str, Any] = {
        "repo": repo_full_name,
        "closed_prs": closed,
        "close_failures": close_failures,
        "repo_action": action,
        "signalled_stack_pid": signalled_pid,
        "manual_steps_pending": ["uninstall_app_reference", "unset_env", "shred_local_copies"],
    }
    record_step(state_dir, "teardown", facts)
    return facts


def _default_state_dir() -> Path:
    return Path(
        os.environ.get("RED2PR_PRODUCT_E2E_STATE_DIR", "")
        or REPO_ROOT / ".local-data" / "product-e2e"
    )


def _emit(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Disposable-environment automation for the product-E2E run (PAND-158)."
    )
    parser.add_argument("--state-dir", type=Path, default=_default_state_dir())
    sub = parser.add_subparsers(dest="command", required=True)

    plan_parser = sub.add_parser("plan", help="dry-run ordered plan (no network)")
    plan_parser.add_argument("--repo", default=os.environ.get("RED2PR_PRODUCT_E2E_GITHUB_REPO", ""))
    plan_parser.add_argument(
        "--candidate-sha", default=os.environ.get("RED2PR_PRODUCT_E2E_CANDIDATE_SHA", "")
    )
    plan_parser.add_argument(
        "--stack-url",
        default=os.environ.get("RED2PR_PRODUCT_E2E_STACK_URL", "http://127.0.0.1:4280"),
    )

    check_parser = sub.add_parser("check-env", help="names-only env/policy matrix")
    check_parser.add_argument("--expected-candidate-sha", default=None)

    sub.add_parser("validate-scenario", help="local baseline-red proof (no network)")

    secret_parser = sub.add_parser(
        "webhook-secret", help="generate webhook secret file (value never printed)"
    )
    secret_parser.add_argument("--output-file", type=Path, required=True)

    seed_parser = sub.add_parser("seed-repo", help="seed the disposable repo")
    seed_parser.add_argument("--repo", required=True)
    seed_parser.add_argument("--execute", action="store_true")

    stack_parser = sub.add_parser("start-stack", help="dev_stack check + up")
    stack_parser.add_argument("--execute", action="store_true")

    evidence_parser = sub.add_parser("collect-evidence", help="redact + hash evidence")
    evidence_parser.add_argument("--evidence", type=Path, required=True)

    teardown_parser = sub.add_parser("teardown", help="ordered teardown")
    teardown_parser.add_argument("--repo", required=True)
    teardown_parser.add_argument("--confirm-disposable", default="")
    teardown_parser.add_argument("--delete-repo", action="store_true")
    teardown_parser.add_argument("--pid-file", type=Path, default=None)
    teardown_parser.add_argument("--execute", action="store_true")

    args = parser.parse_args(list(argv) if argv is not None else None)
    state_dir: Path = args.state_dir

    try:
        if args.command == "plan":
            result = build_plan(
                repo_full_name=args.repo,
                candidate_sha=args.candidate_sha,
                stack_url=args.stack_url,
                state_dir=state_dir,
            )
            _emit(result)
            return 2 if result["problems"] else 0
        if args.command == "check-env":
            problems = check_env_problems(expected_candidate_sha=args.expected_candidate_sha)
            _emit({"problems": problems, "presence": env_presence(), "ok": not problems})
            return 2 if problems else 0
        if args.command == "validate-scenario":
            facts = validate_scenario(state_dir / "scenario-check", guard_root=state_dir)
            record_step(state_dir, "validate_scenario", facts)
            _emit(facts)
            return 0 if facts["ok"] else 1
        if args.command == "webhook-secret":
            fingerprint = generate_webhook_secret_file(args.output_file)
            record_step(
                state_dir,
                "webhook_secret",
                {"file": str(args.output_file), "sha256_fingerprint_12": fingerprint},
            )
            _emit({"written": str(args.output_file), "mode": "0600", "fingerprint": fingerprint})
            return 0
        if args.command == "seed-repo":
            repo_problem = disposable_repo_problem(args.repo)
            if repo_problem:
                raise ValueError(repo_problem)
            if not args.execute:
                commands = seed_repo_commands(args.repo, state_dir / "seed-repo")
                _emit({"dry_run": True, "commands": [shlex.join(c) for c in commands]})
                return 0
            _emit({"seeded": execute_seed_repo(args.repo, state_dir)})
            return 0
        if args.command == "start-stack":
            commands = [
                ["uv", "run", "python", "scripts/dev_stack.py", "check"],
                ["uv", "run", "python", "scripts/dev_stack.py", "up"],
            ]
            if not args.execute:
                _emit(
                    {
                        "dry_run": True,
                        "commands": [shlex.join(c) for c in commands],
                        "path_c_note": (
                            "for GitHub webhook delivery, terminate HTTPS "
                            "(tunnel/VPS reverse proxy) at the loopback stack and "
                            "export the public https RED2PR_PRODUCT_E2E_STACK_URL"
                        ),
                    }
                )
                return 0
            for cmd_argv in commands:
                run = subprocess.run(list(cmd_argv), cwd=REPO_ROOT, check=False)  # noqa: S603 - fixed argv
                if run.returncode != 0:
                    return run.returncode
            record_step(state_dir, "start_stack", {"mode": "dev_stack up (foreground)"})
            return 0
        if args.command == "collect-evidence":
            manifest = collect_evidence(Path(args.evidence), state_dir)
            record_step(state_dir, "collect_evidence", manifest)
            _emit(manifest)
            return 0
        if args.command == "teardown":
            if not args.execute:
                _emit(
                    {
                        "dry_run": True,
                        "steps": teardown_steps(args.repo, delete_repo=args.delete_repo),
                    }
                )
                return 0
            facts = execute_teardown(
                args.repo,
                confirm_disposable=args.confirm_disposable,
                delete_repo=args.delete_repo,
                pid_file=args.pid_file,
                state_dir=state_dir,
            )
            _emit({"teardown": facts})
            return 0
    except (ValueError, OSError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        _emit({"error": redact_text(str(exc))})
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
