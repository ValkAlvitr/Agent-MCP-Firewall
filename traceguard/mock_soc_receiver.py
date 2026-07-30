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
    event_key: str | None
    idempotency_key: str | None
    status: str
    validation_result: str
    attempt_number: int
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
        self._faults: dict[str, list[int]] = {}
        for event_id, statuses in (faults or {}).items():
            for status in statuses:
                if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
                    raise ValueError("fault status codes must be integers from 100 through 599")
            self._faults[event_id] = list(statuses)
        self._redact_fields = {
            field.lower() for field in (_DEFAULT_REDACT_FIELDS | set(redact_fields or ()))
        }
        self._observations: list[_Observation] = []
        self._accepted: dict[str, dict[str, Any]] = {}
        self._attempts: dict[str, int] = {}
        self._lock = threading.RLock()

    def receive(
        self, payload: bytes, signature: str | None, supplied_key: str | None
    ) -> ReceiverResponse:
        with self._lock:
            event = self._parse_event(payload)
            if event is None:
                return self._record(400, validation_result="invalid_json")
            if not isinstance(signature, str) or not hmac.compare_digest(
                signature, sign_payload(payload, self._secret)
            ):
                return self._record(401, event, validation_result="invalid_signature")
            try:
                expected_key = idempotency_key(event)
            except (TypeError, ValueError):
                return self._record(400, event, validation_result="invalid_idempotency_key")
            if not isinstance(supplied_key, str) or not supplied_key or not hmac.compare_digest(
                supplied_key, expected_key
            ):
                return self._record(
                    400, event, idempotency_key=expected_key,
                    validation_result="invalid_idempotency_key",
                )

            event_id = event.get("event_id")
            attempt_number = self._attempts.get(expected_key, 0) + 1
            self._attempts[expected_key] = attempt_number
            if expected_key in self._accepted:
                return self._record(
                    200, event, idempotency_key=expected_key, status="duplicate",
                    validation_result="valid", attempt_number=attempt_number,
                )
            status = self._faults.get(event_id, []).pop(0) if (
                isinstance(event_id, str) and self._faults.get(event_id)
            ) else 200
            if not 200 <= status < 300:
                return self._record(
                    status, event, idempotency_key=expected_key,
                    validation_result="valid", attempt_number=attempt_number,
                )
            self._accepted[expected_key] = self._redact(event)
            return self._record(
                status, event, idempotency_key=expected_key, status="accepted",
                validation_result="valid", attempt_number=attempt_number,
            )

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
            self._attempts.clear()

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
        *,
        idempotency_key: str | None = None,
        validation_result: str = "invalid",
        attempt_number: int = 1,
    ) -> ReceiverResponse:
        redacted = self._redact(event) if event is not None else None
        observation = _Observation(
            event_key=event.get("event_id") if event is not None else None,
            idempotency_key=idempotency_key,
            status=status or "rejected",
            validation_result=validation_result,
            attempt_number=attempt_number,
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
