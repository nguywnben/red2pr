# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS web-builder
WORKDIR /workspace
RUN npm install -g pnpm@9.15.9
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc ./
COPY packages/ts-client ./packages/ts-client
COPY apps/web ./apps/web
COPY contracts/openapi ./contracts/openapi
RUN pnpm install --frozen-lockfile && pnpm run quickstart:web

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS python-builder
WORKDIR /app
# Pinned uv release, digest-pinned (matches the toolchain used for uv.lock).
COPY --from=ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af /uv /uvx /bin/
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY deploy/docker/build-constraints.txt ./build-constraints.txt
COPY packages/py-contracts ./packages/py-contracts
COPY apps/control-plane ./apps/control-plane
COPY apps/cli ./apps/cli
# Only the manifest stub: workspace resolution needs every member's
# pyproject.toml, but the worker wheel is not built here (worker-supervisor
# Dockerfile owns it; reviewed profiles enter the runtime stage below
# straight from the build context).
COPY apps/worker-supervisor/pyproject.toml ./apps/worker-supervisor/pyproject.toml
# Deterministic install (PAND-9), in two hashed phases:
#   1. Build workspace wheels with `uv build --require-hashes` against
#      deploy/docker/build-constraints.txt, so hatchling and all transitive
#      build dependencies must match exact versions and SHA-256 hashes.
#      (`uv sync --no-editable` builds in isolation but ignores build
#      constraints for those builds — verified by probe — so it cannot
#      provide this guarantee; the hashed wheel build fails closed.)
#   2. Install third-party dependencies from the frozen lockfile export
#      (`uv export --frozen --no-dev`, hashes emitted by uv) under
#      `--require-hashes`, then install the first-party wheels built above
#      with `--no-deps` (they are produced in this same layer from the
#      pinned sources, so there is no network fetch to verify).
# There is no pip, no editable install, and no unpinned PyPI resolution.
# The uv cache mount only speeds up downloads (hashes still verified).
RUN --mount=type=cache,target=/root/.cache/uv \
    uv build --build-constraints build-constraints.txt --require-hashes --wheel --package py-contracts --out-dir /tmp/wheels \
    && uv build --build-constraints build-constraints.txt --require-hashes --wheel --package red2pr-control --out-dir /tmp/wheels \
    && uv build --build-constraints build-constraints.txt --require-hashes --wheel --package red2pr-cli --out-dir /tmp/wheels \
    && uv export --frozen --no-dev --package red2pr-control --no-emit-workspace --no-emit-project \
        --output-file /tmp/requirements.txt \
    && uv venv /app/.venv \
    && uv pip install --python /app/.venv/bin/python --require-hashes \
        -r /tmp/requirements.txt \
    && uv pip install --python /app/.venv/bin/python --no-deps /tmp/wheels/*.whl

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS runtime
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
# site-packages layout those lookups land at <venv>/lib/python3.12
# (parents[3]) and <venv>/lib (parents[4]), so the assets are placed at
# exactly those locations. The build fails fast below if either resolution
# stops landing on real files.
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
