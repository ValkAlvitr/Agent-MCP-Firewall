from __future__ import annotations

import copy
import hmac
import json
import threading
from dataclasses import asdict, dataclass
from typing import Any

from traceguard.soc_connector import idempotency_key, sign_payload


@dataclass(frozen=True)
class ReceiverResponse:
    status_code: int
    body: dict[str, Any]


@dataclass(frozen=True)
class _Observation:
    status_code: int
    event_id: str | None = None
    redacted_event: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return copy.deepcopy(asdict(self))


_DEFAULT_REDACT_FIELDS = {"secret", "token", "password", "authorization", "api_key"}


class MockSOCReceiver:
    def __init__(
        self,
        secret: str,
        faults: dict[str, list[int]] | None = None,
        redact_fields: set[str] | list[str] | tuple[str, ...] | None = None,
    ) -> None:
        self._secret = secret
        self._faults = {
            event_id: list(statuses) for event_id, statuses in (faults or {}).items()
        }
        self._redact_fields = {
            field.lower() for field in (_DEFAULT_REDACT_FIELDS | set(redact_fields or ()))
        }
        self._observations: list[_Observation] = []
        self._accepted: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()

    def receive(
        self, payload: bytes, signature: str | None, supplied_key: str | None
    ) -> ReceiverResponse:
        with self._lock:
            event = self._parse_event(payload)
            if event is None:
                return self._record(400)
            if signature is None or not hmac.compare_digest(
                signature, sign_payload(payload, self._secret)
            ):
                return self._record(401, event)
            try:
                expected_key = idempotency_key(event)
            except (TypeError, ValueError):
                return self._record(400, event)
            if not supplied_key or not hmac.compare_digest(supplied_key, expected_key):
                return self._record(400, event)

            event_id = event.get("event_id")
            if expected_key in self._accepted:
                return self._record(200, event, "duplicate")
            status = self._faults.get(event_id, []).pop(0) if (
                isinstance(event_id, str) and self._faults.get(event_id)
            ) else 200
            if status >= 500:
                return self._record(status, event)
            self._accepted[expected_key] = copy.deepcopy(event)
            return self._record(200, event, "accepted")

    def observations(self) -> list[dict[str, Any]]:
        with self._lock:
            return [observation.as_dict() for observation in self._observations]

    def accepted_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(list(self._accepted.values()))

    def reset(self) -> None:
        with self._lock:
            self._observations.clear()
            self._accepted.clear()

    def _parse_event(self, payload: bytes) -> dict[str, Any] | None:
        try:
            event = json.loads(payload)
        except (TypeError, ValueError, UnicodeDecodeError):
            return None
        return event if isinstance(event, dict) else None

    def _record(
        self,
        status_code: int,
        event: dict[str, Any] | None = None,
        status: str | None = None,
    ) -> ReceiverResponse:
        redacted = self._redact(event) if event is not None else None
        observation = _Observation(
            status_code=status_code,
            event_id=event.get("event_id") if event is not None else None,
            redacted_event=redacted,
        )
        self._observations.append(observation)
        body: dict[str, Any] = {"status": status or "rejected"}
        return ReceiverResponse(status_code, body)

    def _redact(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                key: "[REDACTED]" if key.lower() in self._redact_fields else self._redact(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [self._redact(item) for item in value]
        return copy.deepcopy(value)
