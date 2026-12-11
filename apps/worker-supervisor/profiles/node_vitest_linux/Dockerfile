# syntax=docker/dockerfile:1.7
# Red2PR node-vitest-linux runner (ADR-057). Digest-pinned base; the
# supervisor pins this image by @sha256 digest from the reviewed profile
# manifest (or the signed release manifest runner_images entry).
FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070

LABEL org.opencontainers.image.title="Red2PR Runner Node Vitest Linux" \
      org.opencontainers.image.description="Node 22 LTS + Vitest isolated Sandbox A/B runner" \
      org.opencontainers.image.source="https://github.com/nguywnben/red2pr"

# Pinned pnpm (repo packageManager) + a pinned global Vitest fallback.
# Reviewed profile commands use `npx --no-install vitest` so a repo-local
# Vitest from the frozen lockfile always wins when bootstrap-deps ran;
# the global install only guarantees the binary exists for smoke tests.
ARG PNPM_VERSION=9.15.9
ARG VITEST_VERSION=3.2.4
ENV COREPACK_HOME=/usr/local/share/corepack
RUN corepack enable \
    && corepack prepare "pnpm@${PNPM_VERSION}" --activate \
    && chmod -R a+rX "${COREPACK_HOME}" \
    && npm install --global --ignore-scripts "vitest@${VITEST_VERSION}" \
    && vitest --version \
    && mkdir -p /workspace /output /dep-cache/pnpm /dep-cache/npm \
    && chown -R 65534:65534 /workspace /output /dep-cache

ENV NODE_ENV=test \
    PNPM_STORE_DIR=/dep-cache/pnpm \
    npm_config_cache=/dep-cache/npm \
    npm_config_ignore_scripts=true \
    npm_config_offline=true \
    TZ=UTC

USER 65534:65534
WORKDIR /workspace
CMD ["vitest", "run"]
