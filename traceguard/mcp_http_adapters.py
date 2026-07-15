from __future__ import annotations

import importlib
import math
import string
import threading
from collections.abc import Iterator, Mapping
from http.client import IncompleteRead
from typing import Protocol
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from traceguard.mcp_http_types import AdapterRequestError, DeliveryState


_CHUNK_BYTES = 65_536
_SAFE_RESPONSE_HEADERS = frozenset(
    {"content-type", "mcp-session-id", "retry-after", "server"}
)
_SUPPORTED_METHODS = frozenset({"GET", "POST", "DELETE"})
_HEADER_NAME_CHARACTERS = frozenset(
    string.ascii_letters + string.digits + "!#$%&'*+-.^_`|~"
)


class HTTPExchange(Protocol):
    status: int
    headers: Mapping[str, str]
    delivery_state: DeliveryState

    def iter_bytes(self) -> Iterator[bytes]: ...

    def close(self) -> None: ...


class HTTPTransportAdapter(Protocol):
    name: str

    def open(
        self,
        method: str,
        endpoint: str,
        *,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HTTPExchange: ...

    def close(self) -> None: ...


def build_http_adapter(name: str = "auto") -> HTTPTransportAdapter:
    if type(name) is not str or name not in {"auto", "httpx", "urllib"}:
        raise ValueError("unknown HTTP adapter")
    if name == "urllib":
        return UrllibTransportAdapter()
    httpx_unavailable = False
    try:
        importlib.import_module("httpx")
    except ModuleNotFoundError as exc:
        if name == "auto" and exc.name == "httpx":
            return UrllibTransportAdapter()
        httpx_unavailable = True
    if httpx_unavailable:
        raise RuntimeError(
            "httpx adapter is unavailable; reinstall the project HTTP dependencies"
        ) from None
    return HttpxTransportAdapter()


class HttpxTransportAdapter:
    name = "httpx"

    def __init__(self) -> None:
        httpx = importlib.import_module("httpx")
        self._client = httpx.Client(
            follow_redirects=False,
            trust_env=False,
            limits=httpx.Limits(
                max_connections=20,
                max_keepalive_connections=5,
                keepalive_expiry=30.0,
            ),
        )
        self._lock = threading.Lock()
        self._closed = False

    def open(
        self,
        method: str,
        endpoint: str,
        *,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HTTPExchange:
        safe_method, safe_endpoint, safe_headers, safe_body, safe_timeout = _validate_request(
            method, endpoint, headers, body, timeout
        )
        with self._lock:
            if self._closed:
                _raise_not_sent(safe_method, safe_endpoint, RuntimeError)
        try:
            request = self._client.build_request(
                safe_method,
                safe_endpoint,
                headers=safe_headers,
                content=safe_body,
                timeout=safe_timeout,
            )
            response = self._client.send(request, stream=True)
        except Exception as exc:
            _raise_unknown(safe_method, safe_endpoint, type(exc))
        return _HttpxExchange(response, safe_method, safe_endpoint)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._client.close()


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class UrllibTransportAdapter:
    name = "urllib"

    def __init__(self) -> None:
        self._opener = build_opener(ProxyHandler({}), _NoRedirectHandler())
        self._lock = threading.Lock()
        self._closed = False

    def open(
        self,
        method: str,
        endpoint: str,
        *,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HTTPExchange:
        safe_method, safe_endpoint, safe_headers, safe_body, safe_timeout = _validate_request(
            method, endpoint, headers, body, timeout
        )
        with self._lock:
            if self._closed:
                _raise_not_sent(safe_method, safe_endpoint, RuntimeError)
        try:
            request = Request(
                safe_endpoint,
                data=safe_body,
                headers=safe_headers,
                method=safe_method,
            )
            try:
                response = self._opener.open(request, timeout=safe_timeout)
            except HTTPError as http_response:
                response = http_response
        except Exception as exc:
            _raise_unknown(safe_method, safe_endpoint, type(exc))
        return _UrllibExchange(response, safe_method, safe_endpoint)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            close = getattr(self._opener, "close", None)
            if close is not None:
                close()


class _HttpxExchange:
    delivery_state = DeliveryState.SENT

    def __init__(self, response, method: str, endpoint: str) -> None:
        self.status = response.status_code
        self.headers = _safe_headers(response.headers.items())
        self._response = response
        self._method = method
        self._endpoint = endpoint
        self._lock = threading.Lock()
        self._closed = False

    def iter_bytes(self) -> Iterator[bytes]:
        with self._lock:
            if self._closed:
                return
        try:
            for chunk in self._response.iter_bytes(chunk_size=_CHUNK_BYTES):
                with self._lock:
                    if self._closed:
                        return
                if chunk:
                    yield bytes(chunk)
        except Exception as exc:
            _raise_unknown(self._method, self._endpoint, type(exc))

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._response.close()


class _UrllibExchange:
    delivery_state = DeliveryState.SENT

    def __init__(self, response, method: str, endpoint: str) -> None:
        status = getattr(response, "status", None)
        self.status = response.code if status is None else status
        self.headers = _safe_headers(response.headers.items())
        self._response = response
        self._method = method
        self._endpoint = endpoint
        self._expected_bytes = _content_length(response.headers)
        self._received_bytes = 0
        self._lock = threading.Lock()
        self._closed = False

    def iter_bytes(self) -> Iterator[bytes]:
        while True:
            with self._lock:
                if self._closed:
                    return
            try:
                chunk = self._response.read(_CHUNK_BYTES)
            except Exception as exc:
                _raise_unknown(self._method, self._endpoint, type(exc))
            if not chunk:
                if (
                    self._expected_bytes is not None
                    and self._received_bytes < self._expected_bytes
                ):
                    _raise_unknown(self._method, self._endpoint, IncompleteRead)
                return
            self._received_bytes += len(chunk)
            yield bytes(chunk)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._response.close()


def _validate_request(
    method: object,
    endpoint: object,
    headers: object,
    body: object,
    timeout: object,
) -> tuple[str, str, dict[str, str], bytes | None, float]:
    diagnostic_endpoint: str | None = None
    try:
        if type(method) is not str or method not in _SUPPORTED_METHODS:
            raise ValueError
        if type(endpoint) is not str:
            raise TypeError
        if any(not "!" <= character <= "~" for character in endpoint):
            raise ValueError
        parsed_endpoint = urlsplit(endpoint)
        parsed_endpoint.port
        if (
            parsed_endpoint.scheme not in {"http", "https"}
            or parsed_endpoint.hostname is None
        ):
            raise ValueError
        diagnostic_endpoint = endpoint
        if not isinstance(headers, Mapping):
            raise TypeError
        safe_headers: dict[str, str] = {}
        for key, value in headers.items():
            if type(key) is not str or type(value) is not str:
                raise TypeError
            if not key or any(character not in _HEADER_NAME_CHARACTERS for character in key):
                raise ValueError
            if any(
                character != "\t" and not " " <= character <= "~"
                for character in value
            ):
                raise ValueError
            if value and (value[0] in " \t" or value[-1] in " \t"):
                raise ValueError
            safe_headers[key] = value
        if type(body) is bytes:
            safe_body = body
        elif type(body) is bytearray:
            safe_body = bytes(body)
        elif body is None:
            safe_body = None
        else:
            raise TypeError
        if type(timeout) not in {int, float} or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError
    except Exception as exc:
        safe_method = method if type(method) is str else None
        _raise_not_sent(safe_method, diagnostic_endpoint, type(exc))
    return method, endpoint, safe_headers, safe_body, float(timeout)


def _safe_headers(items) -> dict[str, str]:
    safe: dict[str, str] = {}
    for name, value in items:
        if type(name) is not str or type(value) is not str:
            continue
        normalized = name.lower()
        if normalized in _SAFE_RESPONSE_HEADERS:
            safe[normalized] = value
    return safe


def _content_length(headers) -> int | None:
    value = headers.get("Content-Length")
    if type(value) is not str or not value.isascii() or not value.isdecimal():
        return None
    try:
        length = int(value)
    except (ValueError, OverflowError):
        return None
    return length if 0 <= length <= 2**63 - 1 else None


def _raise_not_sent(method: str | None, endpoint: str | None, cause: type[BaseException]) -> None:
    raise AdapterRequestError(
        method=method,
        endpoint=endpoint,
        delivery_state=DeliveryState.NOT_SENT,
        cause=cause,
    ) from None


def _raise_unknown(method: str, endpoint: str, cause: type[BaseException]) -> None:
    raise AdapterRequestError(
        method=method,
        endpoint=endpoint,
        delivery_state=DeliveryState.UNKNOWN,
        cause=cause,
    ) from None
