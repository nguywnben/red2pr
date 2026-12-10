# syntax=docker/dockerfile:1.7

FROM node:22-bookworm-slim AS web-builder
WORKDIR /workspace
RUN npm install -g pnpm@9.15.9
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc ./
COPY packages/ts-client ./packages/ts-client
COPY apps/web ./apps/web
COPY contracts/openapi ./contracts/openapi
RUN pnpm install --frozen-lockfile && pnpm run quickstart:web

FROM python:3.12-slim-bookworm AS python-builder
WORKDIR /app
# Pinned uv release (matches the toolchain used to produce uv.lock).
COPY --from=ghcr.io/astral-sh/uv:0.13.13 /uv /uvx /bin/
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY packages/py-contracts ./packages/py-contracts
COPY apps/control-plane ./apps/control-plane
COPY apps/worker-supervisor ./apps/worker-supervisor
COPY apps/cli ./apps/cli
# Deterministic install (PAND-9): exact versions and hashes come from the
# committed uv.lock (--frozen --no-dev). Workspace packages are built and
# installed non-editable; there is no pip, no `pip install -e`, and no
# unpinned PyPI resolution at image-build time. The uv cache mount only
# speeds up downloads and cannot change resolution.
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev \
        --package red2pr-control --package red2pr-cli \
        --no-editable

FROM python:3.12-slim-bookworm AS runtime
LABEL org.opencontainers.image.title="Red2PR Control Plane" \
      org.opencontainers.image.description="Red2PR self-hosted FastAPI control plane and Meta Astryx web console (Z1/Z2)" \
      org.opencontainers.image.source="https://github.com/nguywnben/red2pr" \
      org.opencontainers.image.url="https://github.com/nguywnben/red2pr" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN groupadd --gid 10001 red2pr \
    && useradd --uid 10001 --gid 10001 --home-dir /tmp --shell /usr/sbin/nologin --no-create-home red2pr

WORKDIR /app
COPY LICENSE README.md ./
COPY --from=python-builder /app/.venv /app/.venv
COPY --from=web-builder /workspace/apps/web/dist ./apps/web/dist
# The control-plane code resolves its Alembic assets and reviewed worker
# profiles relative to the installed package file (db/engine.py,
# operations/backup_restore.py, orchestrator/reproducer.py). With the
# non-editable site-packages layout those lookups land at
# <venv>/lib/python3.12 (parents[3]) and <venv>/lib (parents[4]), so the
# assets are placed at exactly those locations. The build fails fast below
# if either resolution stops landing on real files.
COPY apps/control-plane/alembic.ini /app/.venv/lib/python3.12/alembic.ini
COPY apps/control-plane/alembic /app/.venv/lib/python3.12/alembic
COPY apps/worker-supervisor/profiles /app/.venv/lib/worker-supervisor/profiles
RUN .venv/bin/python -c "\
import pathlib; \
import red2pr_control.db.engine as engine; \
import red2pr_control.orchestrator.reproducer as reproducer; \
root = pathlib.Path(engine.__file__).resolve().parents[3]; \
assert (root / 'alembic.ini').is_file(), root; \
assert (root / 'alembic').is_dir(), root; \
profiles = pathlib.Path(reproducer.__file__).resolve().parents[4] / 'worker-supervisor' / 'profiles'; \
assert profiles.is_dir(), profiles; \
print(f'asset layout OK: {root}, {profiles}')"

ENV PATH="/app/.venv/bin:${PATH}" \
    HOME="/tmp" \
    RED2PR_DATA_DIR="/tmp/red2pr-data" \
    RED2PR_WEB_DIST_DIR="/app/apps/web/dist" \
    RED2PR_BIND_HOST="0.0.0.0" \
    RED2PR_HTTP_PORT="8080" \
    PYTHONDONTWRITEBYTECODE="1" \
    PYTHONUNBUFFERED="1"

EXPOSE 8080 8443
USER 10001:10001
ENTRYPOINT ["red2pr-control"]
