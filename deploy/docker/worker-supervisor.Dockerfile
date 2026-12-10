# syntax=docker/dockerfile:1.7

FROM python:3.12-slim-bookworm AS python-builder
WORKDIR /app
# Pinned uv release (matches the toolchain used to produce uv.lock).
COPY --from=ghcr.io/astral-sh/uv:0.13.13 /uv /uvx /bin/
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY packages/py-contracts ./packages/py-contracts
COPY apps/worker-supervisor ./apps/worker-supervisor
COPY apps/cli/pyproject.toml ./apps/cli/pyproject.toml
COPY apps/control-plane/pyproject.toml ./apps/control-plane/pyproject.toml
# Deterministic install (PAND-9): exact versions and hashes come from the
# committed uv.lock (--frozen --no-dev). Workspace packages are built and
# installed non-editable; there is no pip, no `pip install -e`, and no
# unpinned PyPI resolution at image-build time. The uv cache mount only
# speeds up downloads and cannot change resolution. Reviewed profiles ship
# inside the wheel (`red2pr_worker/_bundled_profiles`, hatch force-include).
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --package red2pr-worker --no-editable \
    && .venv/bin/python -c \
        "from red2pr_worker.materializer import resolve_default_profiles_dir; print(resolve_default_profiles_dir())"

FROM python:3.12-slim-bookworm AS runtime
LABEL org.opencontainers.image.title="Red2PR Worker Supervisor" \
      org.opencontainers.image.description="Red2PR isolated Z3 sandbox worker supervisor (zero control-plane imports)" \
      org.opencontainers.image.source="https://github.com/nguywnben/red2pr" \
      org.opencontainers.image.url="https://github.com/nguywnben/red2pr" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN groupadd --gid 10001 red2pr \
    && useradd --uid 10001 --gid 10001 --home-dir /tmp --shell /usr/sbin/nologin --no-create-home red2pr

WORKDIR /app
COPY LICENSE README.md ./
COPY --from=python-builder /app/.venv /app/.venv

ENV PATH="/app/.venv/bin:${PATH}" \
    HOME="/tmp" \
    RED2PR_WORKER_STATE_DIR="/tmp/red2pr-worker/state" \
    RED2PR_WORKER_SCRATCH_DIR="/tmp/red2pr-worker/scratch" \
    PYTHONDONTWRITEBYTECODE="1" \
    PYTHONUNBUFFERED="1"

USER 10001:10001
ENTRYPOINT ["red2pr-worker"]
