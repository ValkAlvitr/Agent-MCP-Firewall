"""Content-free model exception evidence; never stringify provider errors."""

from __future__ import annotations

import re

_TYPES = frozenset({
    "TimeoutError", "ReadTimeout", "WriteTimeout", "ConnectTimeout", "PoolTimeout",
    "APITimeoutError", "APIConnectionError", "ConnectError", "ReadError", "WriteError",
    "ConnectionError", "APIStatusError", "BadRequestError", "AuthenticationError",
    "PermissionDeniedError", "NotFoundError", "ConflictError", "UnprocessableEntityError",
    "RateLimitError", "InternalServerError", "APIError", "ValueError", "TypeError",
    "RuntimeError", "ValidationError",
})
_TIMEOUTS = frozenset({"TimeoutError", "ReadTimeout", "WriteTimeout", "ConnectTimeout",
                       "PoolTimeout", "APITimeoutError"})
_CONNECTIONS = frozenset({"APIConnectionError", "ConnectError", "ReadError", "WriteError",
                          "ConnectionError"})
_REQUEST_ID = re.compile(r"(?:req[_-][A-Za-z0-9_-]{1,96}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})\Z")


def model_error_evidence(error: BaseException) -> dict:
    """Project only fixed type/category, HTTP status and a constrained opaque ID."""
    name = type(error).__name__
    name = name if name in _TYPES else "Exception"
    try:
        status = getattr(error, "status_code", None)
    except Exception:
        status = None
    status = status if type(status) is int and 100 <= status <= 599 else None
    try:
        request_id = getattr(error, "request_id", None)
    except Exception:
        request_id = None
    request_id = (request_id if isinstance(request_id, str)
                  and _REQUEST_ID.fullmatch(request_id) else None)
    category = ("timeout" if name in _TIMEOUTS else
                "connection" if name in _CONNECTIONS else
                "http_status" if status is not None else "unknown")
    return {"exception_type": name, "category": category,
            "http_status": status, "provider_request_id": request_id}
