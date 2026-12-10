# syntax=docker/dockerfile:1.7
# Red2PR custom-linux-declared runner (ADR-057, ADR-018). Digest-pinned
# base. This profile is VM-isolated + admin-opt-in only: the declared
# entrypoints below are the reviewed, immutable commands an operator
# replaces (by rebuilding this image) for a specific declared stack.
# The supervisor pins this image by @sha256 digest from the reviewed
# profile manifest (or the signed release manifest runner_images entry).
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

LABEL org.opencontainers.image.title="Red2PR Runner Custom Linux Declared" \
      org.opencontainers.image.description="Reviewed declared-entrypoint isolated Sandbox A/B runner (VM tier)" \
      org.opencontainers.image.source="https://github.com/nguywnben/red2pr"

ARG PYTEST_VERSION=8.3.5
RUN python3 -m pip install --no-cache-dir --disable-pip-version-check \
        "pytest==${PYTEST_VERSION}" \
    && python3 -c "import pytest; assert pytest.__version__ == '${PYTEST_VERSION}'" \
    && mkdir -p /workspace /output /dep-cache \
    && chown -R 65534:65534 /workspace /output /dep-cache

# Reviewed declared entrypoints (immutable in this image). A deployment
# that needs a different declared stack rebuilds this Dockerfile with
# its own reviewed entrypoint scripts and re-pins the manifest digest.
RUN printf '%s\n' '#!/bin/sh' 'set -eu' 'exec python3 -m pytest -q --tb=short --color=no "$@"' \
        > /usr/local/bin/red2pr-declared-repro \
    && printf '%s\n' '#!/bin/sh' 'set -eu' 'exec python3 -m pytest --tb=short --color=no "$@"' \
        > /usr/local/bin/red2pr-declared-regression \
    && chmod 0555 /usr/local/bin/red2pr-declared-repro /usr/local/bin/red2pr-declared-regression

ENV PYTHONDONTWRITEBYTECODE=1 \
    TZ=UTC

USER 65534:65534
WORKDIR /workspace
CMD ["/usr/local/bin/red2pr-declared-repro"]
