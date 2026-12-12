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
