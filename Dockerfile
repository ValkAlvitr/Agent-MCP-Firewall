FROM python:3.11-slim@sha256:db3ff2e1800a8581e2c48a27c3995339d47bdf046da21c7627accd3d51053a93

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:${PATH}"

WORKDIR /app

COPY pyproject.toml uv.lock README.md ./
COPY traceguard ./traceguard
COPY policies ./policies

RUN python -m pip install --no-cache-dir uv==0.11.7 \
    && uv sync --frozen --no-dev \
    && useradd --create-home --uid 10001 traceguard \
    && mkdir -p /var/lib/traceguard /var/log/traceguard \
    && chown -R traceguard:traceguard /app /var/lib/traceguard /var/log/traceguard

ARG TRACEGUARD_SOURCE_REVISION=unknown
ARG TRACEGUARD_SOURCE_TREE=unknown
ARG TRACEGUARD_APPLICATION_VERSION=unknown
ARG TRACEGUARD_POLICY_SHA256=unknown
ARG TRACEGUARD_POLICY_VERSION=unknown
ARG TRACEGUARD_LOCK_SHA256=unknown
ARG PYTHON_BASE_DIGEST=sha256:db3ff2e1800a8581e2c48a27c3995339d47bdf046da21c7627accd3d51053a93

LABEL org.opencontainers.image.revision="${TRACEGUARD_SOURCE_REVISION}" \
      org.opencontainers.image.version="${TRACEGUARD_APPLICATION_VERSION}" \
      org.opencontainers.image.base.digest="${PYTHON_BASE_DIGEST}" \
      com.traceguard.source-tree="${TRACEGUARD_SOURCE_TREE}" \
      com.traceguard.lock-sha256="${TRACEGUARD_LOCK_SHA256}" \
      org.opencontainers.image.policy-sha256="${TRACEGUARD_POLICY_SHA256}" \
      com.traceguard.policy-version="${TRACEGUARD_POLICY_VERSION}"

USER 10001:10001
ENTRYPOINT ["traceguard"]
