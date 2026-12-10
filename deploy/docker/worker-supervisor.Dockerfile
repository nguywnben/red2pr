# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS python-builder
WORKDIR /app
# Pinned uv release, digest-pinned (matches the toolchain used for uv.lock).
COPY --from=ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af /uv /uvx /bin/
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY deploy/docker/build-constraints.txt ./build-constraints.txt
COPY packages/py-contracts ./packages/py-contracts
COPY apps/worker-supervisor ./apps/worker-supervisor
# Manifest stubs only: workspace resolution needs every member's
# pyproject.toml, but the control/cli wheels are not built in this image.
COPY apps/cli/pyproject.toml ./apps/cli/pyproject.toml
COPY apps/control-plane/pyproject.toml ./apps/control-plane/pyproject.toml
# Deterministic install (PAND-9), in two hashed phases (see the
# control-plane Dockerfile for the full rationale):
#   1. Build workspace wheels with `uv build --require-hashes` against
#      deploy/docker/build-constraints.txt (exact hatchling + transitives,
#      SHA-256 verified; fails closed on drift).
#   2. Install third-party dependencies from the frozen lockfile export
#      under `--require-hashes`, then the first-party wheels built above
#      with `--no-deps` (produced in this same layer from pinned sources;
#      no network fetch to verify).
# Reviewed profiles ship inside the wheel (`red2pr_worker/_bundled_profiles`,
# hatch force-include). No pip, no editable installs, no unpinned
# resolution; the uv cache mount only speeds up downloads (hashes still
# verified).
RUN --mount=type=cache,target=/root/.cache/uv \
    uv build --build-constraints build-constraints.txt --require-hashes --wheel --package py-contracts --out-dir /tmp/wheels \
    && uv build --build-constraints build-constraints.txt --require-hashes --wheel --package red2pr-worker --out-dir /tmp/wheels \
    && uv export --frozen --no-dev --package red2pr-worker --no-emit-workspace --no-emit-project \
        --output-file /tmp/requirements.txt \
    && uv venv /app/.venv \
    && uv pip install --python /app/.venv/bin/python --require-hashes \
        -r /tmp/requirements.txt \
    && uv pip install --python /app/.venv/bin/python --no-deps /tmp/wheels/*.whl \
    && .venv/bin/python -c \
        "from red2pr_worker.materializer import resolve_default_profiles_dir; print(resolve_default_profiles_dir())"

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS runtime
LABEL org.opencontainers.image.title="Red2PR Worker Supervisor" \
      org.opencontainers.image.description="Red2PR isolated Z3 sandbox worker supervisor (zero control-plane imports)" \
      org.opencontainers.image.source="https://github.com/nguywnben/red2pr" \
      org.opencontainers.image.url="https://github.com/nguywnben/red2pr" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN groupadd --gid 10001 red2pr \
    && useradd --uid 10001 --gid 10001 --home-dir /tmp --shell /usr/sbin/nologin --no-create-home red2pr \
    && mkdir -p /var/lib/red2pr-worker/state /var/lib/red2pr-worker/scratch \
    && chown -R 10001:10001 /var/lib/red2pr-worker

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
