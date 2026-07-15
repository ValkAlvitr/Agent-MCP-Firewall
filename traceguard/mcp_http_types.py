from __future__ import annotations

import hashlib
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


def is_replay_safe(request: Mapping[str, Any]) -> bool:
    return "id" in request and request.get("method") in REPLAY_SAFE_METHODS


def safe_endpoint_fingerprint(endpoint: str) -> dict[str, str]:
    parsed = urlsplit(endpoint)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    origin = f"{scheme}://{hostname}"
    path_sha256 = hashlib.sha256(parsed.path.encode("utf-8")).hexdigest()
    return {"origin": origin, "path_sha256": path_sha256}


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
        cause_type: str | None = None,
        response_body: str | bytes | None = None,
        response_headers: Mapping[str, str] | None = None,
        tool_args: Mapping[str, Any] | None = None,
        queue_limit: int | None = None,
    ) -> None:
        self.method = method
        self.request_id = request_id
        self.status = status
        self.attempts = attempts
        self.delivery_state = delivery_state
        self.session_id = session_id
        self.last_event_id = last_event_id
        self.endpoint_fingerprint = safe_endpoint_fingerprint(endpoint) if endpoint is not None else None
        self.endpoint = self.endpoint_fingerprint
        self.cause_type = cause_type or _cause_type_name(cause)
        self.response_body = response_body
        self.response_headers = dict(response_headers) if response_headers is not None else None
        self.tool_args = dict(tool_args) if tool_args is not None else None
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
    return cause_class.__name__
