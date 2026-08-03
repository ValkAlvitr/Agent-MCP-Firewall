"""Signed, environment-safe correlation context transport."""

import base64
import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass


TRACEGUARD_CORRELATION_ENV = "TRACEGUARD_CORRELATION_CONTEXT"

_VERSION = 1
_MAX_PARENT_IDENTIFIER_LENGTH = 128
_MAX_FUTURE_SKEW_SECONDS = 60
_FIELDS_WITHOUT_TAG = frozenset(
    {"version", "trace_id", "parent_run_id", "parent_call_id", "issued_at"}
)
_ALL_FIELDS = _FIELDS_WITHOUT_TAG | {"integrity_tag"}


class TraceGuardCorrelationError(ValueError):
    """Raised when a correlation context cannot be safely used."""


def _invalid_context():
    return TraceGuardCorrelationError("Invalid TraceGuard correlation context.")


def _canonical_json(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )


def _validate_identifier(value):
    if not isinstance(value, str) or not 0 < len(value) <= _MAX_PARENT_IDENTIFIER_LENGTH:
        raise _invalid_context()
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as error:
        raise _invalid_context() from error
    if any(character < 33 or character > 126 for character in encoded):
        raise _invalid_context()


def _validate_trace_id(value):
    if not isinstance(value, str):
        raise _invalid_context()
    try:
        uuid.UUID(value)
    except (AttributeError, ValueError, TypeError) as error:
        raise _invalid_context() from error


def _validate_issued_at(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise _invalid_context()


def _unsigned_payload(trace_id, parent_run_id, parent_call_id, issued_at):
    _validate_trace_id(trace_id)
    _validate_identifier(parent_run_id)
    _validate_identifier(parent_call_id)
    _validate_issued_at(issued_at)
    return {
        "version": _VERSION,
        "trace_id": trace_id,
        "parent_run_id": parent_run_id,
        "parent_call_id": parent_call_id,
        "issued_at": issued_at,
    }


def _integrity_tag(unsigned_payload):
    return hashlib.sha256(_canonical_json(unsigned_payload)).hexdigest()


def _validate_integrity_tag(value):
    if not isinstance(value, str) or len(value) != 64:
        raise _invalid_context()
    if any(character not in "0123456789abcdef" for character in value):
        raise _invalid_context()


def _decode_value(value):
    if not isinstance(value, str):
        raise _invalid_context()
    try:
        encoded = value.encode("ascii")
        padded = encoded + b"=" * (-len(encoded) % 4)
        decoded = base64.b64decode(padded, altchars=b"-_", validate=True)
        payload = json.loads(decoded.decode("utf-8"))
    except (UnicodeError, ValueError, json.JSONDecodeError) as error:
        raise _invalid_context() from error
    if not isinstance(payload, dict) or set(payload) != _ALL_FIELDS:
        raise _invalid_context()
    return payload, decoded


@dataclass(frozen=True)
class TraceGuardCorrelationContext:
    trace_id: str
    parent_run_id: str
    parent_call_id: str
    issued_at: int
    integrity_tag: str

    @classmethod
    def create(cls, *, trace_id, parent_run_id, parent_call_id, issued_at=None):
        if issued_at is None:
            issued_at = int(time.time())
        payload = _unsigned_payload(trace_id, parent_run_id, parent_call_id, issued_at)
        return cls(
            trace_id=trace_id,
            parent_run_id=parent_run_id,
            parent_call_id=parent_call_id,
            issued_at=issued_at,
            integrity_tag=_integrity_tag(payload),
        )

    def to_environment_value(self):
        payload = _unsigned_payload(
            self.trace_id, self.parent_run_id, self.parent_call_id, self.issued_at
        )
        expected_tag = _integrity_tag(payload)
        _validate_integrity_tag(self.integrity_tag)
        if not hmac.compare_digest(self.integrity_tag, expected_tag):
            raise TraceGuardCorrelationError("Correlation context integrity check failed.")
        return base64.urlsafe_b64encode(
            _canonical_json(dict(payload, integrity_tag=self.integrity_tag))
        ).decode("ascii").rstrip("=")

    def to_environment(self, environ):
        environ[TRACEGUARD_CORRELATION_ENV] = self.to_environment_value()

    @classmethod
    def from_environment_value(cls, value, now=None, max_age_seconds=300):
        if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int):
            raise TraceGuardCorrelationError("max_age_seconds must be non-negative.")
        if max_age_seconds < 0:
            raise TraceGuardCorrelationError("max_age_seconds must be non-negative.")
        if now is None:
            now = int(time.time())
        _validate_issued_at(now)

        payload, decoded = _decode_value(value)
        tag = payload["integrity_tag"]
        _validate_integrity_tag(tag)
        unsigned = {key: payload[key] for key in _FIELDS_WITHOUT_TAG}
        expected_tag = _integrity_tag(unsigned)
        if not hmac.compare_digest(tag, expected_tag):
            raise TraceGuardCorrelationError("Correlation context integrity check failed.")
        if decoded != _canonical_json(dict(unsigned, integrity_tag=tag)):
            raise _invalid_context()
        if payload["version"] != _VERSION:
            raise _invalid_context()
        _unsigned_payload(
            payload["trace_id"],
            payload["parent_run_id"],
            payload["parent_call_id"],
            payload["issued_at"],
        )
        if payload["issued_at"] < now - max_age_seconds:
            raise _invalid_context()
        if payload["issued_at"] > now + _MAX_FUTURE_SKEW_SECONDS:
            raise _invalid_context()
        return cls(
            trace_id=payload["trace_id"],
            parent_run_id=payload["parent_run_id"],
            parent_call_id=payload["parent_call_id"],
            issued_at=payload["issued_at"],
            integrity_tag=tag,
        )

    @classmethod
    def from_environment(cls, environ, now=None, max_age_seconds=300):
        if TRACEGUARD_CORRELATION_ENV not in environ:
            return None
        return cls.from_environment_value(
            environ[TRACEGUARD_CORRELATION_ENV], now=now, max_age_seconds=max_age_seconds
        )
