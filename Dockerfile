FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml README.md ./
COPY traceguard ./traceguard
COPY policies ./policies

RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 traceguard \
    && mkdir -p /var/lib/traceguard /var/log/traceguard \
    && chown -R traceguard:traceguard /app /var/lib/traceguard /var/log/traceguard

USER 10001:10001
ENTRYPOINT ["traceguard"]
