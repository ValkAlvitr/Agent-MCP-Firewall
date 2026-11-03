"""Content-free model exception evidence; never stringify provider errors."""

from __future__ import annotations

import re

_TYPES = frozenset({
    "TimeoutError", "ReadTimeout", "WriteTimeout", "ConnectTimeout", "PoolTimeout",
    "APITimeoutError", "APIConnectionError", "ConnectError", "ReadError", "WriteError",
    "ConnectionError", "APIStatusError", "BadRequestError", "AuthenticationError",
    "PermissionDeniedError", "NotFoundError", "ConflictError", "UnprocessableEntityError",
    "RateLimitError", "InternalServerError", "APIError", "OSError", "ValueError", "TypeError",
    "RuntimeError", "ValidationError",
})
_TIMEOUTS = frozenset({"TimeoutError", "ReadTimeout", "WriteTimeout", "ConnectTimeout",
                       "PoolTimeout", "APITimeoutError"})
_CONNECTIONS = frozenset({"APIConnectionError", "ConnectError", "ReadError", "WriteError",
                          "ConnectionError"})
_REQUEST_ID = re.compile(r"(?:req[_-][A-Za-z0-9_-]{1,96}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})\Z")


def model_error_evidence(error: BaseException) -> dict:
    """Project bounded exception types, numeric errno, and safe provider metadata."""
    current = error
    seen = set()
    fallback = error
    selected = None
    cause_chain = []
    os_errno = None
    for _ in range(8):
        if id(current) in seen:
            break
        seen.add(id(current))
        actual_name = type(current).__name__
        name = actual_name if actual_name in _TYPES else "Exception"
        cause_chain.append(name)
        if os_errno is None and isinstance(current, OSError):
            try:
                candidate_errno = current.errno
            except Exception:
                candidate_errno = None
            if type(candidate_errno) is int:
                os_errno = candidate_errno
        try:
            status = getattr(current, "status_code", None)
        except Exception:
            status = None
        status = status if type(status) is int and 100 <= status <= 599 else None
        try:
            request_id = getattr(current, "request_id", None)
        except Exception:
            request_id = None
        request_id = (request_id if isinstance(request_id, str)
                      and _REQUEST_ID.fullmatch(request_id) else None)
        category = ("timeout" if name in _TIMEOUTS else
                    "connection" if name in _CONNECTIONS else
                    "http_status" if status is not None else "unknown")
        if selected is None and category != "unknown":
            selected = {"exception_type": name, "category": category,
                        "http_status": status, "provider_request_id": request_id}
        fallback = {"exception_type": name, "category": category,
                    "http_status": status, "provider_request_id": request_id}
        cause = getattr(current, "__cause__", None)
        context = (None if getattr(current, "__suppress_context__", False)
                   else getattr(current, "__context__", None))
        current = cause or context
        if current is None:
            break
    result = selected or fallback
    return {**result, "cause_chain": cause_chain, "os_errno": os_errno}
