from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any, Callable

from traceguard.store import AuditStore


@dataclass(frozen=True)
class DeliveryResponse:
    status_code: int
    body: str = ""


@dataclass(frozen=True)
class DeliveryResult:
    status: str
    attempts: int
    idempotency_key: str
    error: str = ""


def build_delivery_payload(event: dict[str, Any]) -> bytes:
    return json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_payload(payload: bytes, secret: str) -> str:
    if not isinstance(secret, str) or not secret:
        raise ValueError("connector secret must not be empty")
    return "sha256=" + hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def idempotency_key(event: dict[str, Any]) -> str:
    return hashlib.sha256(build_delivery_payload(event)).hexdigest()


def _retryable(status_code: int) -> bool:
    return status_code in {408, 425, 429} or status_code >= 500


def deliver_event(
    *,
    event: dict[str, Any],
    secret: str,
    sender: Callable[[bytes, str, str], DeliveryResponse],
    max_attempts: int = 3,
    sleeper: Callable[[float], None] = time.sleep,
) -> DeliveryResult:
    if max_attempts < 1:
        raise ValueError("max_attempts must be positive")
    payload = build_delivery_payload(event)
    key = idempotency_key(event)
    signature = sign_payload(payload, secret)
    last_error = ""
    for attempt in range(1, max_attempts + 1):
        response = sender(payload, signature, key)
        if response.status_code < 300:
            return DeliveryResult("delivered", attempt, key)
        last_error = f"http_{response.status_code}"
        if not _retryable(response.status_code) or attempt == max_attempts:
            return DeliveryResult("dead_letter", attempt, key, last_error)
        sleeper(0.25 * (2 ** (attempt - 1)))
    raise AssertionError("unreachable")


def deliver_with_ledger(
    *,
    store: AuditStore,
    connector_id: str,
    event: dict[str, Any],
    secret: str,
    sender: Callable[[bytes, str, str], DeliveryResponse],
    max_attempts: int = 3,
    sleeper: Callable[[float], None] = time.sleep,
) -> DeliveryResult:
    key = idempotency_key(event)
    previous = store.get_soc_delivery(connector_id, key)
    if previous and previous["status"] == "delivered":
        return DeliveryResult("duplicate", int(previous["attempts"]), key)
    result = deliver_event(
        event=event,
        secret=secret,
        sender=sender,
        max_attempts=max_attempts,
        sleeper=sleeper,
    )
    store.record_soc_delivery(
        connector_id=connector_id,
        key=key,
        status=result.status,
        attempts=result.attempts,
        error=result.error,
    )
    return result
