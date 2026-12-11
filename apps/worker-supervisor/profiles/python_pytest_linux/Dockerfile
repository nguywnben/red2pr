# syntax=docker/dockerfile:1.7
# Red2PR python-pytest-linux runner (ADR-057). Digest-pinned base; the
# supervisor pins this image by @sha256 digest from the reviewed profile
# manifest (or the signed release manifest runner_images entry).
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

LABEL org.opencontainers.image.title="Red2PR Runner Python Pytest Linux" \
      org.opencontainers.image.description="Python 3.12 + pytest isolated Sandbox A/B runner" \
      org.opencontainers.image.source="https://github.com/nguywnben/red2pr"

# Pinned test runner only; guest projects bring their own dependencies via
# the read-only /dep-cache wheelhouse (bootstrap-deps runs --no-index).
ARG PYTEST_VERSION=8.3.5
ARG SETUPTOOLS_VERSION=80.9.0
ARG WHEEL_VERSION=0.45.1
RUN python3 -m pip install --no-cache-dir --disable-pip-version-check \
        "pytest==${PYTEST_VERSION}" "setuptools==${SETUPTOOLS_VERSION}" "wheel==${WHEEL_VERSION}" \
    && python3 -c "import pytest; assert pytest.__version__ == '${PYTEST_VERSION}'" \
    && mkdir -p /workspace /output /dep-cache/wheels /dep-cache/uv /dep-cache/pip \
    && chown -R 65534:65534 /workspace /output /dep-cache

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONHASHSEED=0 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_INDEX=1 \
    PIP_FIND_LINKS=/dep-cache/wheels \
    UV_OFFLINE=1 \
    UV_CACHE_DIR=/dep-cache/uv \
    PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
    TZ=UTC

USER 65534:65534
WORKDIR /workspace
CMD ["python3", "-m", "pytest", "-q"]
