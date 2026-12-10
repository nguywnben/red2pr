# Browser E2E & WCAG 2.2 AA certification (PAND-23)

Playwright suites that certify the shipped `apps/web` SPA and the
`website` landing page in a real headless Chromium: zero critical/serious
`axe-core` violations (tags `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`,
`wcag22aa`), zero console/page errors, and zero horizontal overflow, in
Light and Dark themes at desktop (1280x800) and mobile (320x640).

## Suites

| Suite | File | Backend | Proves |
|---|---|---|---|
| Live stack | `live-stack.spec.ts` | Real `scripts/dev_stack.py` (pgserver PostgreSQL 16 + Alembic head + FastAPI serving built `apps/web/dist`) on a free loopback port | Owner claim via `/setup#bootstrap_token=...`, wizard completion, session+CSRF persistence across reload, logout/re-login, workspace overview, system status/doctor |
| Journeys | `journeys-a11y.spec.ts` | Built SPA preview + deterministic network fixtures (`fixtures.ts`) | Auth, workspace overview, repository catalog + policy editor, repair detail (Diagnosis/Diff/Verification V-01..V-08), draft PR explorer, approvals inbox, members, models, workers, queues, system — each in Light/Dark × desktop/320px |
| Website | `website-a11y.spec.ts` | Built website preview (own lockfile, driven from here) | Skip link, theme toggle, release links, mobile drawer Escape, Light/Dark × desktop/320px |

Honesty boundary: the journeys suites intercept `/api/v1/**` with seeded
payloads (shapes harvested from the Vitest suites, which encode the
OpenAPI contracts) to certify *rendering* deterministically in CI. They
do not prove backend behavior. Backend truth is proven by the live-stack
suite (no interception, one-use bootstrap token, real database) and by
the Vitest/pytest suites. Every API request with no fixture-table match
is recorded and fails the test; id-keyed detail reads under
`repositories/`, `repairs/`, `publications/`, and `task-jobs/`
deliberately fall back to the seeded detail fixture (see `fixtures.ts`)
so journeys stay stable across seeded ids.

The live wizard completes onboarding at the `not_ready` certification
because Monitor/Repair certification requires a live GitHub App
connection (`provider_connectivity` prerequisite) — an external account
this environment must not fabricate. The created workspace is then opened
directly through the authenticated session.

## Run

Prerequisites (repo root): Node 22.22.1, pnpm 9.15.9, `uv sync --frozen`
(provides `.venv` for the live stack), web + website production builds,
and the pinned Chromium build:

```bash
pnpm install --frozen-lockfile
pnpm build                                   # ts-client + apps/web
pnpm --dir website install --frozen-lockfile
pnpm --dir website build
pnpm --dir apps/web exec playwright install chromium   # add --with-deps on bare Linux hosts
```

```bash
pnpm --dir apps/web run test:e2e           # all suites (RED2PR_E2E_SUITE=all)
pnpm --dir apps/web run test:e2e:journeys  # journeys + website only
pnpm --dir apps/web run test:e2e:live      # live single-origin stack only
```

Suite selection is via `RED2PR_E2E_SUITE` (`all` | `journeys` | `live`),
read by `playwright.config.ts` so unused web servers never boot. Preview
ports default to 44273 (web) / 44280 (website) and can be overridden with
`RED2PR_E2E_WEB_PORT` / `RED2PR_E2E_WEBSITE_PORT`; workers re-import the
config, so ports must be stable across processes. The live-stack port is
picked freely by the main process and handed to the spec through
`test-results/live-stack-state.json` (gitignored), written by
`live-stack-launcher.mjs`. Set `RED2PR_E2E_KEEP_LIVE_DATA=1` to keep the
ephemeral live data directory for debugging.

CI runs both suites in the mandatory `e2e-a11y` job in
`.github/workflows/ci.yml` on every PR and `main` push.
