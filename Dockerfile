FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

ARG PIP_INDEX_URL=https://pypi.org/simple
ARG PIP_DEFAULT_TIMEOUT=120
COPY pyproject.toml README.md ./
COPY traceguard ./traceguard
COPY policies ./policies

RUN pip install --no-cache-dir --default-timeout=${PIP_DEFAULT_TIMEOUT} --retries=8 --prefer-binary --index-url ${PIP_INDEX_URL} . \
    && useradd --create-home --uid 10001 traceguard \
    && mkdir -p /var/lib/traceguard /var/log/traceguard \
    && chown -R traceguard:traceguard /app /var/lib/traceguard /var/log/traceguard

USER 10001:10001
ENTRYPOINT ["traceguard"]
