# Repository protection-as-code — NOT_APPLIED

**Status: NOT_APPLIED.** These files are reviewed, version-controlled
desired state only. Nothing in this directory changes live GitHub
settings by itself, and `deploy/security/verify_release_readiness.py`
only reads this directory (its `repository-protection` check reports
`NOT_APPLIED` while the files validate). Applying protection
requires explicit Owner approval — this slice (C7b, PAND-62) does
not apply it, and no repository setting was changed by merging it.

## Why protection does not bind yet

PA Finding 4d (live GitHub API at investigation time): no branch
protection or rulesets on `main`, no CODEOWNERS, no
`dependabot.yml`, no CodeQL, `delete_branch_on_merge=false`, and
squash merging allowed despite the merge-commit policy. Secret
scanning with push protection is already enabled; keep it on.

The squad's `gh` identity is the Owner account (`nguywnben`) with
admin permission, so GitHub cannot distinguish agent merges from
Owner merges: required approvals would be unsatisfiable by the
squad itself, and tag restrictions would not bind it. Before
applying, the Owner must provision a separate least-privilege bot
identity or GitHub App for the squad (external prerequisite 10 in
the PA investigation). Until then these rulesets are protection
intent, enforced today only by process (PR + Code Reviewer APPROVE
+ Security Auditor PASSED + CI).

## Files

| File | Purpose |
|---|---|
| `main-branch.json` | Ruleset for `refs/heads/main`: PR required (1 approval, code-owner review, stale-review dismissal, last-push approval, thread resolution), no deletion, no force-push (`non_fast_forward`), strict required status checks (below). |
| `release-tags.json` | Ruleset for `v*` tags: no deletion, no force-update, creation restricted (`creation` rule). The `repositories` actor list is deliberately empty (fail-closed): populate it with the Owner admin actor before applying, or nobody can create a `v*` tag. |
| `../CODEOWNERS` | Code-owner review for everything, with explicit entries for workflows, rulesets, `deploy/security/`, and the evidence ledger. `@nguywnben` is a placeholder for the future bot/App identity. |
| `../dependabot.yml` | Weekly version updates for GitHub Actions, pip (workspace projects), and npm (`apps/web`, `website`). |
| `../workflows/codeql.yml` | CodeQL advanced setup (Python + JavaScript/TypeScript, `security-extended` queries). Unlike the settings above, a workflow file activates on merge by design. If Default Setup is ever enabled in repository settings, disable one of the two — they conflict. |

## Required status-check contexts (exact)

The branch ruleset requires the 20 contexts expanded from
`.github/workflows/ci.yml` job display names at C7b time
(13 plain jobs + 4 `python-tests` shards + 3 `e2e-a11y` browsers).
The planning note said 17; that count predates the
`published-upgrade-rehearsal` (C2) and `os-cert-lab` (C5) jobs, so
requiring the stale 17 would have left those gates unprotected.
`EXPECTED_REQUIRED_CONTEXTS` in `verify_release_readiness.py` is
the machine-checked copy: rename a CI job and the
`repository-protection` check fails until both files are updated
together. `All CI gates` (`ci-guard`) is included so the aggregate
verdict is required even if individual contexts are later removed.

## Repository settings to change at apply time (Owner)

Rulesets cannot express these repository-level switches; set them
in Settings → General / Advanced Security when applying:

- **Allow squash merging: OFF** (`allow_squash_merge=false`) — the
  documented squash-disabled setting. Policy is merge commits only.
- Allow merge commits: ON. Allow rebase merging: OFF.
- Automatically delete head branches: ON (`delete_branch_on_merge=true`).
- Dependabot alerts and security updates: ON (version updates come
  from `dependabot.yml`).
- Secret scanning and push protection: keep ON (already enabled).
- CodeQL: keep the workflow in `../workflows/codeql.yml`; do not
  also enable Default Setup.

## Apply procedure (Owner, after the bot identity exists)

1. Provision the least-privilege squad identity; update CODEOWNERS
   owners and any `bypass_actors` intent.
2. Populate `release-tags.json` `creation.parameters.repositories`
   with the Owner admin actor (see the fail-closed note above).
3. Create the rulesets from Settings → Rules → Rulesets (import),
   or via the API with these JSON bodies, e.g.
   `gh api -X POST repos/nguywnben/red2pr/rulesets --input main-branch.json`.
4. Apply the repository settings listed above.
5. Verify with `gh api repos/nguywnben/red2pr/rulesets` and a test
   PR. The release auditor stays hermetic by design: it validates
   this directory and reports `NOT_APPLIED` locally regardless of
   live state, so live verification remains an Owner/`gh` read.

## E1 review (PAND-78, 2026-12-13) — verdicts, sequencing, rollback

**Status remains NOT_APPLIED. E1 changed no repository setting.**
Live state re-read read-only on 2026-12-13 (`gh api`): rulesets
list is empty (`[]`), `main` has no classic branch protection
(`404 Branch not protected`), merge commits / squash / rebase are
all allowed, and `delete_branch_on_merge=false`. The CodeQL
workflow above is live by merge and green on the baseline push
(run `49074459858`); rulesets are the only unwired part.

Compatibility verdicts (files unchanged by E1):

- `main-branch.json` — contexts verified exact against
  `.github/workflows/ci.yml` display names (20/20, machine-checked
  by `verify_release_readiness.py --mode ci` →
  `repository-protection: NOT_APPLIED ... valid locally`, exit 0).
  Sequencing warning: the required set includes
  `Python tests shard 0/4 (real Redis 7)` and `All CI gates`, and
  shard 0 is red whenever the dispositioned R-13 criterion
  `test_nfr03_criterion_percentiles` misses its burst
  budget on 4-vCPU runners (E1 baseline evidence, PAND-78). Do
  not apply this ruleset until Tech Lead confirms how required
  shard 0 should behave while R-13 is `FAIL / BLOCKED` on the
  external 8-vCPU prerequisite (docs/33, R-13); applying as-is
  first would make the criterion a merge blocker on this runner
  class. E1 recommends no threshold or context edit.
- `release-tags.json` — fail-closed as designed
  (`creation.parameters.repositories` is `[]`): nobody, including
  the Owner, can create a `v*` tag until the Owner populates the
  Owner admin actor before applying. Confirm the actor shape
  against `GET .../rulesets` / the Settings UI picker at apply
  time; do not guess an actor id.
- `../CODEOWNERS` — placeholder `@nguywnben` only. It cannot bind
  the squad while the squad `gh` identity and the Owner identity
  are the same admin account (bot/GitHub App prerequisite above).
- `../dependabot.yml` — file-active version updates only; alerts
  and security updates are the NOT_APPLIED repository settings
  listed above. Open Dependabot PRs stay unmerged unless the
  Owner directs otherwise (standing rule, unchanged by E1).
- Gate mapping, honestly: GitHub's 1 approval + code-owner review
  do not enforce the squad's Multica Code Reviewer APPROVE +
  Security Auditor PASSED verdicts. Those remain process gates
  after any ruleset apply unless a separate check-run integration
  is built (out of E1 scope; not claimed here).

Exact apply (Owner only, after the bot identity exists and the
shard-0 sequencing question above is answered):

1. Update CODEOWNERS owners to the bot/App identity in a reviewed
   PR; populate `release-tags.json` Owner admin actor.
2. `gh api -X POST repos/nguywnben/red2pr/rulesets --input main-branch.json`
   and the same for `release-tags.json`; record both returned
   ruleset ids.
3. `gh api -X PATCH repos/nguywnben/red2pr -f allow_squash_merge=false -f allow_rebase_merge=false -f allow_merge_commit=true -f delete_branch_on_merge=true`
   (UI equivalents are listed under "Repository settings to
   change at apply time" above). Keep secret scanning and push
   protection ON; do not enable CodeQL Default Setup alongside
   `../workflows/codeql.yml`.
4. Verify: `gh api repos/nguywnben/red2pr/rulesets` lists both
   rulesets `active`; `gh api repos/nguywnben/red2pr/branches/main/protection`
   is not required (rulesets supersede it); open a test PR, confirm
   the 20 contexts appear, confirm a merge-commit merge with
   `--delete-branch` still succeeds on green checks.

Exact rollback (Owner only):

1. `gh api repos/nguywnben/red2pr/rulesets --jq '.[] | "\(.id) \(.name)"'`
   to list ids, then for each applied ruleset:
   `gh api -X DELETE repos/nguywnben/red2pr/rulesets/<id>`
   (or delete in Settings → Rules → Rulesets). Deleting the tag
   ruleset also removes `v*` deletion/force-update protection —
   the immutable `v1.0.0` tag loses that shield, so prefer
   disabling over deleting (`enforcement: evaluate` / UI "Disable")
   unless removal is intended.
2. `gh api -X PATCH repos/nguywnben/red2pr -f allow_squash_merge=true -f allow_rebase_merge=true -f delete_branch_on_merge=false`
   to restore the pre-apply merge settings.
3. Verify `gh api repos/nguywnben/red2pr/rulesets` returns `[]`,
   or the disabled tag ruleset only if you took the disable path
   in step 1, and a test PR merges with
   `gh pr merge --merge --delete-branch`.
4. Rollback does not touch CODEOWNERS, `dependabot.yml`, or
   `codeql.yml` (files, not settings); revert those only via a
   separate reviewed PR if ever needed. The local auditor still
   reports `NOT_APPLIED` after rollback, by design.

## PAND-85 required-checks recommendation (2026-12-13, NOT_APPLIED)

The E1 sequencing warning above is resolved by separation, not by
editing contexts: the R-13 criterion
(`test_nfr03_criterion_percentiles`) no longer runs in any
`python-tests` shard (excluded in `scripts/ci_pytest_shard.py`), so
required context `Python tests shard 0/4 (real Redis 7)` now means
functional regression only and can be required for merges without
making the 4-vCPU runner-class burst miss a merge blocker. The
required set is unchanged — the same 20 contexts, the same
`All CI gates` aggregate — so `EXPECTED_REQUIRED_CONTEXTS` and
`main-branch.json` need no edit. The criterion executes in the
dedicated `perf-certification.yml` workflow (labelled 8-vCPU
reference runner, `workflow_dispatch` + `v*` tag triggers, 3-of-3
loops-enabled samples, unchanged budgets) and continues to gate
Enterprise/PS certification through docs/33 R-13 and
`verify_release_readiness.py --mode rc` at release time; its
context is deliberately NOT added to the main ruleset, because a
required merge check that queues on Owner hardware would block
every merge until that host exists. Apply nothing until the Owner
bot identity exists (above); when applying, keep the 20 contexts
exactly as prepared.
