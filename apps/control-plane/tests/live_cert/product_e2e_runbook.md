# Product-E2E operator runbook — disposable environment (PAND-158, I3)

Single ordered procedure for the credentialed execution session that
runs the genuine product-E2E acceptance path (PAND-157:
`product_e2e_orchestrator`, schema `product-e2e-evidence.v1`,
`evidence_level="product_e2e"`). Preparation automation lives in
`product_e2e_env.py` (same directory). The adapter harness
(`cert_orchestrator`, evidence level `adapter`) is separate evidence
and is never relabeled as product E2E.

Boundaries, always: no live provisioning, spending, settings writes,
or Dependabot merges happen during preparation. In the execution
session itself: exactly **one** approved LIVE attempt per approval
(the harness gate refuses CI, missing approval, missing credentials,
implausible cap, and non-HTTPS remote stack URLs before any network
call). Polling inside the harness is read-only and never re-spends
Meta inference; a rerun after a failed attempt is a new attempt under
a new approval, and the per-run spend cap multiplies accordingly —
the Owner approval must state the attempt budget.

Pinned executable candidate (K1/PAND-163, the four-carry corrective
from I4): `6c394616e905fbad458b7d3164009e89ab0805b7` — the K1 merge
commit on `main` (PR #90), successor to the J3 pin
`0f7f9c867e42fa2d61f197d6e8a1997156ac96b2` (PAND-160 merge, PR #86).
Executable/code content stays anchored to this SHA. `main` may carry
this single K1 docs-only record commit on top of it (the K1 entry in
`docs/23_PROGRESS.md` and this pin sync); step 1 below verifies that
ancestor plus docs-only-delta relationship instead of requiring tip
equality. Any non-docs delta past the pin is a stop, not a warning.

## 1. Pin-check the executable candidate (ancestor + docs-only delta)

Pinned executable candidate:
`6c394616e905fbad458b7d3164009e89ab0805b7`. Execute literally:

```bash
PIN=6c394616e905fbad458b7d3164009e89ab0805b7
git ls-remote origin refs/heads/main   # record TIP; do NOT require TIP == PIN
git fetch origin main
git merge-base --is-ancestor $PIN origin/main   # (i) must exit 0
git diff --name-only $PIN..origin/main          # (ii) allowed paths only
git diff --exit-code $PIN origin/main -- . \
  ':(exclude)docs/23_PROGRESS.md' \
  ':(exclude)apps/control-plane/tests/live_cert/product_e2e_runbook.md'  # expect: no output, exit 0
git checkout --detach $PIN
git rev-parse HEAD                     # must equal $PIN
git status --porcelain                 # expect: empty
```

Step 1 passes only when all of the following hold: (i) the pinned
SHA is an ancestor of the current `main` tip; (ii) the delta from
the pin to the tip touches only the named allowed paths —
`docs/23_PROGRESS.md` and this runbook — with zero code or behavior
change (the exclude-scoped diff above must be empty); (iii) the
detached checkout at the pin is clean with `rev-parse HEAD` equal
to the pin. Otherwise STOP and return to Tech Lead for
re-verification; do not substitute another SHA and do not chase the
tip.

Record the pin as `RED2PR_PRODUCT_E2E_CANDIDATE_SHA` (the env check
in step 5 compares it against the same literal pin). The harness
stamps it into evidence; a mismatch is a stop, not a warning.

Freeze rule: after this K1 docs-only record commit lands, Tech
Lead records the exact new `main` tip SHA as the frozen
session-start tip (verified by K2/PAND-165) and confirms it with
the operator at session start. No further merges to `main` are
allowed between that freeze and the credentialed session; if
`ls-remote` shows any other tip, STOP for re-verification.

Pin-checked dispatch follows the same rule: resolve the tip with
`ls-remote` and pass (i)+(ii) first, dispatch with `--ref main`,
then prove post-dispatch that the run's head SHA equals the
resolved tip (for example `gh run view <run-id> --json headSha`).
A head-SHA mismatch, or a tip that moved past the frozen tip, is a
stop, not a warning.

## 2. Provision (Owner checklist, names only)

Owner provisioning (credentials, App installation, spend approval)
is consolidated by I4/PAND-159. This runbook consumes env **names**
only; values arrive via secure channel at execution time and are
never posted to issues, PRs, chat, or logs:

| Name | Purpose |
|---|---|
| `RED2PR_LIVE_CERT_APPROVAL_ID` | live-run approval (gate) |
| `RED2PR_PRODUCT_E2E_STACK_URL` | public stack URL (https; loopback only for local Path B) |
| `RED2PR_PRODUCT_E2E_WORKSPACE` | workspace slug on the deployed stack |
| `RED2PR_PRODUCT_E2E_CANDIDATE_SHA` | pinned executable candidate SHA (step 1) |
| `RED2PR_PRODUCT_E2E_GITHUB_REPO` | disposable repo only (`<owner>/<repo>`, never `nguywnben/red2pr`) |
| `RED2PR_PRODUCT_E2E_GITHUB_APP_ID` / `_INSTALLATION_ID` / `_APP_PEM` | cert GitHub App (install-scoped to the disposable repo) |
| `RED2PR_PRODUCT_E2E_GITHUB_WEBHOOK_SECRET` | must equal the App webhook secret (step 4) |
| `RED2PR_PRODUCT_E2E_META_API_KEY` | workspace model key (sealed in stack vault by the harness) |
| `RED2PR_PRODUCT_E2E_META_SPEND_CAP_USD` | approved cap, `0 < cap <= 1000`; daily workspace cap defaults to this session cap |
| `RED2PR_PRODUCT_E2E_DAILY_WORKSPACE_CAP_USD` (optional opt-in) | explicit daily workspace cap; unset defaults to the session cap above, set values must be positive decimals |
| `RED2PR_PRODUCT_E2E_BOOTSTRAP_TOKEN` **or** `_OWNER_EMAIL` + `_OWNER_PASSWORD` (+ `_OWNER_TOTP_SECRET` when MFA is enrolled) | owner session bootstrap |

Optional: `RED2PR_PRODUCT_E2E_REQUIRED_CHECKS` (default
`cert-ci,cert-unit`), `_DEADLINE_SECONDS` (default 1800),
`_POLL_INTERVAL_SECONDS` (default 30), `_EVIDENCE_PATH`,
`_DAILY_WORKSPACE_CAP_USD` (explicit opt-in only; default is the
approved session cap).

## 3. Local preparation (automation, no credentials needed)

```bash
ENV=apps/control-plane/tests/live_cert/product_e2e_env.py
uv run python $ENV plan --repo <owner>/<disposable-repo> \
  --candidate-sha <pinned-sha> --stack-url <stack-url>
uv run python $ENV validate-scenario        # baseline-red + compile-green proof
uv run python $ENV seed-repo --repo <owner>/<disposable-repo>          # dry-run
uv run python $ENV webhook-secret --output-file <vault-file>           # 0600 file
```

- `validate-scenario` materializes `product_e2e_scenario/` locally:
  `python -m pytest -q` must be red (`assert 0 == 4`) and
  `py_compile src/calc.py` green. No network.
- `webhook-secret` uses the local `secrets` RNG (32 bytes hex, same
  pattern as `dev_stack.py`), writes an owner-only (`0600`) file with
  `O_EXCL` (refuses overwrite/symlinks), and prints only a sha256
  fingerprint. **Generation procedure:** generate on the operator
  host at execution time, deliver the file content over a secure
  channel into (a) the GitHub App webhook settings and (b)
  `RED2PR_PRODUCT_E2E_GITHUB_WEBHOOK_SECRET`, then shred the local
  copy at teardown. Never generate or post a real secret during
  preparation.
- `seed-repo --execute` (execution session only): creates the private
  disposable repo via `gh` (or reuses it), pushes the scenario to
  `main` (broken `src/calc.py`, failing `tests/test_calc.py`,
  workflow jobs `cert-ci`/`cert-unit`, minimal `pyproject.toml`).
  Idempotent via the state dir; refuses the product repo and CI.
  Note the harness re-seeds through the production adapter during
  the run (that push is the one that must trigger webhook ingest);
  environment seeding guarantees the repo, workflow, and App
  installation exist beforehand.
- State (non-secret facts: repo, seed commit, fingerprints, step
  timestamps) accumulates in `--state-dir` (default
  `.local-data/product-e2e/`, gitignored). `plan` marks recorded
  steps `already_done`.

## 4. Stack, ingress, webhook registration, worker

Stack (Path B, local): `uv run python scripts/dev_stack.py check`,
then foreground `uv run python scripts/dev_stack.py up` (loopback
default `http://127.0.0.1:4280`; the automation's `start-stack`
subcommand runs exactly these, dry-run by default). Claim the
one-use bootstrap link from the startup banner (treat as sensitive;
never share logs) or use owner login credentials.

Public ingress (Path C, required for real GitHub webhook delivery):
GitHub cannot reach loopback. Terminate HTTPS in front of the
loopback stack (operator tunnel or VPS reverse proxy with a valid
certificate) and export the public `https://` URL as
`RED2PR_PRODUCT_E2E_STACK_URL`. Plaintext `http://` to a non-loopback
host is refused by both the env tool and the harness gate.

Webhook registration (exact, before the paid attempt):

1. Ensure the stack connection exists ahead of the run so its id is
   known (the harness reuses an existing connection for the same
   workspace/App; connection creation is
   `POST /api/v1/workspaces/{ws}/integrations` with the App id, PEM
   reference, and webhook secret — driven by the harness leg
   `provider_connection`, or created once manually via the same API).
2. Configure the cert GitHub App webhook: URL
   `<public-stack-url>/api/v1/hooks/github/{connection_id}`,
   content type JSON, secret = the generated webhook secret (same
   value as `RED2PR_PRODUCT_E2E_GITHUB_WEBHOOK_SECRET`), events:
   `workflow_run` (completed) at minimum.
3. Verify with a test delivery (`ping` or a push to the disposable
   repo) and confirm the stack records it. Do not start the paid
   attempt until delivery to the public ingress is proven; the
   harness leg `webhook_repair_persisted` bounded-waits on the real
   ingested repair and reports timing BLOCKED (not FAIL) if delivery
   never lands — troubleshooting is ingress/registration, not rerun
   spend.

Worker: start the `red2pr-worker` supervisor on the execution host.
The deployed stack mints the one-use enrollment token during the run
(`POST /api/v1/system/workers/enrollments`, harness leg
`worker_enrollment`); the supervisor presents it over mTLS itself.
Pull the pinned runner image by digest from
`apps/worker-supervisor/profiles/python_pytest_linux/manifest.json`
before the attempt (pinned-digest pullability is execution-host
evidence, not claimed by preparation).

## 5. Env assembly check (fail-closed, names only)

```bash
test -z "$CI"   # LIVE must never run in CI
uv run python $ENV check-env --expected-candidate-sha <pinned-sha>
```

Expect `ok: true`. Any problem is a stop before the attempt. The
check validates presence by name, the https/loopback URL policy,
the disposable-repo guard, cap plausibility, and the SHA pin. It
never prints values.

## 6. Single paid attempt + evidence capture

```bash
RED2PR_PRODUCT_E2E_EVIDENCE_PATH=<evidence-dir>/product-e2e-evidence.json \
uv run pytest apps/control-plane/tests/live_cert/test_live_product_e2e.py -v \
  2>&1 | tee product-e2e-live.log
```

Primary evidence is the full JSON report written to
`RED2PR_PRODUCT_E2E_EVIDENCE_PATH` (schema
`product-e2e-evidence.v1`); the tee'd pytest log is secondary (its
assertion output truncates). Overall product PASS requires LIVE
mode with every product leg PASS (`product_e2e_pass`); pending at
the bounded deadline is timing BLOCKED, distinct from FAIL, and
polling never re-spends inference.

Then collect (redacts credential-shaped keys, hashes, refuses
non-product evidence):

```bash
uv run python $ENV collect-evidence --evidence <evidence-dir>/product-e2e-evidence.json
```

Retained record: redacted evidence + `evidence-manifest.json`
(sha256, candidate SHA, overall) in the state dir. Crosscheck
(PAND-160, completing the CR-4 disposition): the crosscheck now
re-GETs the persisted approval (`GET .../approvals/{id}`) at
crosscheck time and compares its `patch_digest` digest-to-digest
against both the pre-decision recorded digest and the digest sent
as `expected_patch_digest`; a mismatch is a terminal FAIL of the
crosscheck leg. The pre-PAND-160 in-memory-only comparison and its
softened wording are superseded. Adapter reports
(`live-cert-evidence.v1`) stay adapter evidence; never merge the
two levels in reporting. R-02/R-04 ledger restamping remains the
separate gated I4 step.

## 7. Teardown (same session, immediately after capture)

```bash
uv run python $ENV teardown --repo <owner>/<disposable-repo>   # dry-run first
uv run python $ENV teardown --repo <owner>/<disposable-repo> \
  --confirm-disposable <owner>/<disposable-repo> --execute     # archive (default)
# irreversible variant only on explicit Owner instruction:
#   ... --delete-repo
```

Ordered effects: close open PRs on the disposable repo (including
the Draft PR from the run) with branch deletion; archive the repo
(`gh repo archive`) or delete it (`gh repo delete --yes`, only with
`--delete-repo`); print the manual steps the script cannot safely
automate — uninstall/suspend the cert App installation in GitHub
Settings, `unset` all env names (the exact unset line is printed by
the plan), shred the local webhook-secret file and credential
copies; stop the foreground stack (Ctrl+C; with `--pid-file` only a
pid whose `/proc` cmdline is exactly a Python interpreter running
this repo's `scripts/dev_stack.py` — or the exact `uv run` wrapper
form — is SIGTERMed, validated before any teardown step runs).
The stack data dir and the redacted evidence/manifest are the
retained record; disposable-repo content is gone by design.

## 8. Protection activation vs Dependabot PRs (separate session)

Repository-protection activation (H3/PAND-154 procedure, approved
prep only) is a **separate, Owner-authorized session** after the
product-E2E run and its teardown — never in the same session as the
paid attempt. Its H3 precondition "0 open PRs" conflicts with the
19 D6-deferred Dependabot PRs (#48–#66, verified all-authored-by
`app/dependabot` at PAND-158 preparation). **Dependabot PRs are not
merged to satisfy the precondition** (D6 preserved).

**Recommended reconciliation (Owner decision flagged for the I4
checklist): amend the precondition** to:

> 0 open PRs other than the D6-deferred Dependabot set, verified by
> snapshot (number, author `app/dependabot`, head SHA) immediately
> before activation and re-verified identical after; no PR merged
> during the activation window.

Rationale: applying rulesets does not technically require zero open
PRs; the precondition's purpose is the merge freeze during the
window, and Dependabot PRs are already merge-frozen by standing
rule. Closing 19 PRs destroys their CI/review state and Dependabot
may recreate changed equivalents on its next weekly run.

Exact commands for the recommended path (snapshot, hard author
gate, apply, diff-verification):

```bash
# 0. Pre-activation snapshot (save outside the repo):
gh pr list --repo nguywnben/red2pr --state open --limit 100 \
  --json number,title,author,headRefOid,url > dependabot-snapshot.json
# 1. Hard gate: every open PR must be Dependabot-authored (any other
#    author prints a row and the count is non-zero -> STOP):
jq -e '[.[] | select(.author.login != "app/dependabot")] | length == 0' \
  dependabot-snapshot.json
# 2. Apply protection per H3 §3 (three rulesets, read-backs, probes).
# 3. Post-activation snapshot and diff (expect no output):
gh pr list --repo nguywnben/red2pr --state open --limit 100 \
  --json number,author,headRefOid > dependabot-after.json
diff <(jq -c 'map({number, author: .author.login, headRefOid}) | sort_by(.number)' dependabot-snapshot.json) \
     <(jq -c 'map({number, author: .author.login, headRefOid}) | sort_by(.number)' dependabot-after.json)
```

Fallback if the Owner wants the literal zero (exact commands,
ordering matters — all inside the activation window, snapshot
first):

```bash
# 0. Snapshot (save outside the repo):
gh pr list --repo nguywnben/red2pr --state open --limit 100 \
  --json number,title,author,headRefOid,url > dependabot-snapshot.json
# 0b. Hard gate: every entry author == app/dependabot; any other open PR = STOP:
jq -e '[.[] | select(.author.login != "app/dependabot")] | length == 0' \
  dependabot-snapshot.json
# 1. Close as deferred (never merge):
for n in $(jq -r '.[].number' dependabot-snapshot.json); do
  gh pr close "$n" --repo nguywnben/red2pr \
    --comment "Closed pre-activation under D6 deferral (PAND-158); reopen for v1.1.1 triage."
done
gh api repos/nguywnben/red2pr/pulls --jq 'length'   # expect: 0
# 2. Apply protection per H3 §3 (three rulesets, read-backs, probes).
# 3. Reopen and verify the identical set:
for n in $(jq -r '.[].number' dependabot-snapshot.json); do
  gh pr reopen "$n" --repo nguywnben/red2pr
done
gh pr list --repo nguywnben/red2pr --state open --limit 100 \
  --json number,author,headRefOid   # compare against the snapshot
```

Caveats: `gh pr reopen` can fail if a head branch moved or was
deleted; Dependabot may have recreated equivalent PRs meanwhile.
Reconciliation is by recorded snapshot (numbers/titles/head OIDs),
not by count alone; any delta is reported in the activation log,
and v1.1.1 triage reopens what is reopenable and recreates the rest
from the snapshot titles. After activation the main ruleset (1
approval + code-owner review + 20 contexts) structurally keeps
Dependabot PRs unmerged until Owner-directed triage — the intended
D6 end state. Execute nothing from this section during preparation;
the decision (amend vs close-as-deferred) is the Owner's at
activation time.

## 9. What preparation did not claim

No live calls, spending, provisioning, settings writes, App
installation, webhook registration, or Dependabot action occurred
in PAND-158, PAND-160, PAND-162, or PAND-163 (J3 and K1 each landed
one post-merge docs-only pin-sync commit). Locally proven: env-automation
gates/dry-runs, scenario baseline-red, fail-closed env/gate checks,
evidence redaction. PAND-160 additionally hardened and test-pinned:
https-except-loopback stack URL policy (including obfuscated forms),
persisted-approval digest re-read, daily-cap explicit opt-in, URL
path-segment quoting, and exception/stderr secret redaction.
Credential-gated legs for the execution session: public
ingress delivery, Meta spend under cap, supervisor enrollment and
pinned-image execution, Draft PR creation, GitHub remote CI.
