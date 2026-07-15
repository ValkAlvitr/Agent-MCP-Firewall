from __future__ import annotations

import hashlib
import ipaddress
import math
import re
from enum import Enum
from typing import Any, Mapping
from urllib.parse import urlsplit


class DeliveryState(str, Enum):
    NOT_SENT = "not_sent"
    SENT = "sent"
    UNKNOWN = "unknown"


class SessionLifecycle(str, Enum):
    NEW = "new"
    ACTIVE = "active"
    RECOVERING = "recovering"
    CLOSING = "closing"
    CLOSED = "closed"


REPLAY_SAFE_METHODS = frozenset(
    {
        "initialize",
        "ping",
        "tools/list",
        "resources/list",
        "resources/read",
        "prompts/list",
        "prompts/get",
        "completion/complete",
    }
)

_EMPTY_PATH_SHA256 = hashlib.sha256(b"").hexdigest()
_INVALID_ENDPOINT_FINGERPRINT = {
    "origin": "invalid://endpoint",
    "path_sha256": _EMPTY_PATH_SHA256,
}
_SAFE_RESPONSE_HEADER_NAMES = frozenset({"content-type", "retry-after"})
_SAFE_CAUSE_TYPE_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_SENSITIVE_CAUSE_TYPE_PATTERN = re.compile(r"authorization|bearer|cookie|password|secret|token", re.IGNORECASE)
_DISPLAYABLE_REQUEST_ID_PATTERN = re.compile(r"^(?:call|request)-[0-9]{1,12}$")
_HOST_LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DISPLAYABLE_METHODS = REPLAY_SAFE_METHODS | frozenset(
    {"tools/call", "notifications/initialized", "GET", "POST", "DELETE"}
)
_MAX_ATTEMPTS = 1_000_000
_MAX_QUEUE_LIMIT = 1_000_000
_MAX_SAFE_JSON_INTEGER = 2**53 - 1
_INVALID_DIAGNOSTIC_FIELD_MESSAGE = "invalid MCP HTTP diagnostic field"
_INVALID_REQUEST_ID_MARKER = "<redacted-invalid-id>"


def is_replay_safe(request: Mapping[str, Any]) -> bool:
    method = request.get("method")
    return (
        _is_valid_json_rpc_id(request.get("id"))
        and type(method) is str
        and method in REPLAY_SAFE_METHODS
    )


def safe_endpoint_fingerprint(endpoint: str) -> dict[str, str]:
    if type(endpoint) is not str:
        return dict(_INVALID_ENDPOINT_FINGERPRINT)
    try:
        parsed = urlsplit(endpoint)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        parsed.port  # Validate malformed and out-of-range ports without retaining them.
        if scheme not in {"http", "https"} or not hostname or "%" in hostname:
            return dict(_INVALID_ENDPOINT_FINGERPRINT)
        safe_hostname, is_ipv6 = _safe_hostname(hostname)
        origin_host = f"[{safe_hostname}]" if is_ipv6 else safe_hostname
        path_sha256 = hashlib.sha256(parsed.path.encode("utf-8")).hexdigest()
        return {"origin": f"{scheme}://{origin_host}", "path_sha256": path_sha256}
    except (TypeError, ValueError, UnicodeError):
        return dict(_INVALID_ENDPOINT_FINGERPRINT)


class MCPHTTPError(RuntimeError):
    """Base error carrying structured context with a redacted display message."""

    def __init__(
        self,
        *,
        method: str | None = None,
        request_id: Any = None,
        endpoint: str | None = None,
        status: int | None = None,
        attempts: int | None = None,
        delivery_state: DeliveryState | None = None,
        session_id: str | None = None,
        last_event_id: str | None = None,
        cause: BaseException | type[BaseException] | None = None,
        response_body: str | bytes | None = None,
        response_headers: Mapping[str, str] | None = None,
        tool_args: Mapping[str, Any] | None = None,
        queue_limit: int | None = None,
    ) -> None:
        _validate_diagnostic_fields(status, attempts, queue_limit, delivery_state)
        self.method = _safe_method(method)
        self.request_id = _safe_request_id(request_id)
        self.status = status
        self.attempts = attempts
        self.delivery_state = delivery_state
        self.has_session_id = session_id is not None
        self.has_last_event_id = last_event_id is not None
        self.endpoint_fingerprint = safe_endpoint_fingerprint(endpoint) if endpoint is not None else None
        self.endpoint = self.endpoint_fingerprint
        self.cause_type = _cause_type_name(cause)
        self.has_response_body = response_body is not None
        self.has_response_headers = response_headers is not None
        self.response_header_names = _safe_response_header_names(response_headers)
        self.has_tool_args = tool_args is not None
        self.queue_limit = queue_limit
        super().__init__(self._safe_message())

    def _safe_message(self) -> str:
        fields: list[str] = []
        if self.method is not None:
            fields.append(f"method={self.method}")
        if self.request_id is not None:
            fields.append(f"request_id={self.request_id}")
        if self.status is not None:
            fields.append(f"status={self.status}")
        if self.attempts is not None:
            fields.append(f"attempts={self.attempts}")
        if self.delivery_state is not None:
            fields.append(f"delivery_state={self.delivery_state.value}")
        if self.endpoint_fingerprint is not None:
            fields.append(f"endpoint_origin={self.endpoint_fingerprint['origin']}")
            fields.append(f"endpoint_path_sha256={self.endpoint_fingerprint['path_sha256']}")
        context = " ".join(fields)
        return f"{type(self).__name__}: {context}" if context else type(self).__name__


class AdapterRequestError(MCPHTTPError):
    pass


class BackendClosedError(MCPHTTPError):
    pass


class MCPHTTPProtocolError(MCPHTTPError):
    pass


class EventQueueOverflow(MCPHTTPError):
    pass


class SessionExpiredError(MCPHTTPError):
    pass


class RetryBudgetExceeded(MCPHTTPError):
    pass


class AmbiguousToolCallError(MCPHTTPError):
    pass


def _cause_type_name(cause: BaseException | type[BaseException] | None) -> str | None:
    if cause is None:
        return None
    cause_class = cause if isinstance(cause, type) else type(cause)
    name = cause_class.__name__
    if _SAFE_CAUSE_TYPE_PATTERN.fullmatch(name) and not _SENSITIVE_CAUSE_TYPE_PATTERN.search(name):
        return name
    return f"RedactedErrorType-sha256:{_sha256_text(name)}"


def _is_valid_json_rpc_id(request_id: Any) -> bool:
    if type(request_id) is str:
        return True
    if type(request_id) is int:
        return -_MAX_SAFE_JSON_INTEGER <= request_id <= _MAX_SAFE_JSON_INTEGER
    if type(request_id) is float:
        return math.isfinite(request_id) and abs(request_id) <= _MAX_SAFE_JSON_INTEGER
    return False


def _safe_method(value: str | None) -> str | None:
    if value is None:
        return None
    if type(value) is str and value in _DISPLAYABLE_METHODS:
        return value
    return _redacted_value(value)


def _safe_request_id(request_id: Any) -> Any:
    if request_id is None:
        return None
    if not _is_valid_json_rpc_id(request_id):
        return _INVALID_REQUEST_ID_MARKER
    if type(request_id) is str:
        if _DISPLAYABLE_REQUEST_ID_PATTERN.fullmatch(request_id):
            return request_id
        return _redacted_value(request_id)
    return request_id


def _redacted_value(value: Any) -> str:
    value_type = type(value).__name__ if type(value).__name__.isascii() else "value"
    safe_type = value_type if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,31}", value_type) else "value"
    return f"redacted-sha256:{safe_type}:{_safe_value_hash(value)}"


def _safe_value_hash(value: Any) -> str:
    if type(value) is str:
        material = value
    elif isinstance(value, (bool, int, float, type(None))):
        material = f"{type(value).__name__}:{value}"
    else:
        material = f"type:{type(value).__module__}.{type(value).__qualname__}"
    return _sha256_text(material)


def _safe_response_header_names(headers: Mapping[str, str] | None) -> tuple[str, ...]:
    if headers is None:
        return ()
    names: set[str] = set()
    for name, value in headers.items():
        if type(name) is not str or type(value) is not str:
            continue
        normalized_name = name.lower()
        if normalized_name in _SAFE_RESPONSE_HEADER_NAMES:
            names.add(normalized_name)
    return tuple(sorted(names))


def _validate_diagnostic_fields(
    status: Any,
    attempts: Any,
    queue_limit: Any,
    delivery_state: Any,
) -> None:
    valid_status = status is None or type(status) is int and 100 <= status <= 599
    valid_attempts = attempts is None or type(attempts) is int and 0 <= attempts <= _MAX_ATTEMPTS
    valid_queue_limit = (
        queue_limit is None or type(queue_limit) is int and 1 <= queue_limit <= _MAX_QUEUE_LIMIT
    )
    valid_delivery_state = delivery_state is None or isinstance(delivery_state, DeliveryState)
    if not all((valid_status, valid_attempts, valid_queue_limit, valid_delivery_state)):
        raise ValueError(_INVALID_DIAGNOSTIC_FIELD_MESSAGE)


def _safe_hostname(hostname: str) -> tuple[str, bool]:
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        ascii_hostname = hostname.encode("idna").decode("ascii").lower()
        if len(ascii_hostname) > 253:
            raise ValueError("invalid endpoint hostname")
        labels = ascii_hostname.removesuffix(".").split(".")
        if not labels or any(not _HOST_LABEL_PATTERN.fullmatch(label) for label in labels):
            raise ValueError("invalid endpoint hostname")
        return ascii_hostname, False
    return address.compressed, address.version == 6


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()
