"""Content-free MCP call error projection; never consume error prose."""

SCHEMA = "traceguard_mcp_call_error.v1"
_CATEGORIES = frozenset({"transport_error", "mcp_tool_error", "jsonrpc_error",
                         "invalid_response", "invalid_result"})
_TYPES = frozenset({"Exception", "TimeoutError", "ConnectionError", "OSError",
                   "RuntimeError", "ValueError", "TypeError", "HTTPError",
                   "URLError", "SSLError", "SSLCertVerificationError",
                   "RemoteDisconnected", "IncompleteRead", "ReadTimeout",
                   "ConnectTimeout", "ConnectError", "ReadError", "MCPHTTPError",
                   "AdapterRequestError", "BackendClosedError", "MCPHTTPProtocolError",
                   "EventQueueOverflow", "SessionExpiredError", "RetryBudgetExceeded",
                   "AmbiguousToolCallError"})
_CODES = frozenset({-32700, -32600, -32601, -32602, -32603})
_ERROR_KINDS = frozenset({"not_found", "permission_denied", "path_rejected", "unknown"})
_FIELDS = frozenset({"schema_version", "category", "http_status", "jsonrpc_code",
                     "exception_type"})


def mcp_error_evidence(category: str, *, error=None, code=None,
                       error_kind=None) -> dict:
    """Return enums and bounded integers; never access messages or error data."""
    status, name = None, None
    if category == "transport_error":
        name = type(error).__name__
        name = name if name in _TYPES else "Exception"
        try:
            status = getattr(error, "status", None)
        except Exception:
            status = None
        status = status if type(status) is int and 100 <= status <= 599 else None
    evidence = {
        "schema_version": SCHEMA, "category": category,
        "http_status": status, "exception_type": name,
        "jsonrpc_code": (code if category == "jsonrpc_error"
                         and type(code) is int and code in _CODES else None),
    }
    if category == "mcp_tool_error" and error_kind is not None:
        evidence["error_kind"] = (error_kind if isinstance(error_kind, str)
                                  and error_kind in _ERROR_KINDS else "unknown")
    return validate_mcp_error_evidence(evidence)


def validate_mcp_error_evidence(evidence) -> dict:
    """Validate the complete whitelist before copying into a host journal."""
    if (not isinstance(evidence, dict)
            or not isinstance(evidence.get("category"), str)
            or evidence["category"] not in _CATEGORIES):
        raise ValueError("mcp_error_evidence_invalid")
    category = evidence["category"]
    fields = set(evidence)
    if (fields != _FIELDS
            and not (category == "mcp_tool_error"
                     and fields == _FIELDS | {"error_kind"})):
        raise ValueError("mcp_error_evidence_invalid")
    if evidence["schema_version"] != SCHEMA:
        raise ValueError("mcp_error_evidence_invalid")
    status, code, name = (evidence[k] for k in
                          ("http_status", "jsonrpc_code", "exception_type"))
    if category == "mcp_tool_error":
        if (("error_kind" in evidence
             and (not isinstance(evidence["error_kind"], str)
                  or evidence["error_kind"] not in _ERROR_KINDS))
                or status is not None or code is not None or name is not None):
            raise ValueError("mcp_error_evidence_invalid")
    elif category == "transport_error":
        if (not isinstance(name, str) or name not in _TYPES or code is not None
                or status is not None and (type(status) is not int or not 100 <= status <= 599)):
            raise ValueError("mcp_error_evidence_invalid")
    elif (status is not None or name is not None
          or code is not None and (category != "jsonrpc_error"
                                    or type(code) is not int or code not in _CODES)):
        raise ValueError("mcp_error_evidence_invalid")
    return dict(evidence)
