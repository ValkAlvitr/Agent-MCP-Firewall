from __future__ import annotations

import importlib
import math
import socket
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
_READER_FINISH_GRACE_SECONDS = 0.02
_SAFE_RESPONSE_HEADERS = frozenset(
    {"content-type", "mcp-session-id", "retry-after", "server"}
)
_SUPPORTED_METHODS = frozenset({"GET", "POST", "DELETE"})
_HEADER_NAME_CHARACTERS = frozenset(
    string.ascii_letters + string.digits + "!#$%&'*+-.^_`|~"
)
_HTTPX_IMPORT_ERROR = (
    "httpx adapter is unavailable; reinstall the project HTTP dependencies"
)


class _ResponseValidationError(RuntimeError):
    pass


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
    httpx = _import_httpx(allow_top_level_missing=name == "auto")
    if httpx is None:
        return UrllibTransportAdapter()
    return HttpxTransportAdapter(_httpx=httpx)


class HttpxTransportAdapter:
    name = "httpx"

    def __init__(self, *, _httpx=None) -> None:
        httpx = _httpx if _httpx is not None else _import_httpx(allow_top_level_missing=False)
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
        self._network_lock = threading.Lock()
        self._closed = False
        self._exchanges: set[_HttpxExchange] = set()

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
        except Exception as exc:
            _raise_not_sent(safe_method, safe_endpoint, type(exc))
        try:
            with self._network_lock:
                response = self._client.send(request, stream=True)
        except Exception as exc:
            _raise_unknown(safe_method, safe_endpoint, type(exc))
        try:
            exchange = _HttpxExchange(
                response,
                safe_method,
                safe_endpoint,
                self._forget_exchange,
                self._network_lock,
            )
        except Exception as exc:
            _discard_httpx_response(response)
            _raise_sent(safe_method, safe_endpoint, type(exc))
        with self._lock:
            if self._closed:
                close_exchange = True
            else:
                self._exchanges.add(exchange)
                close_exchange = False
        if close_exchange:
            exchange.close()
            _raise_sent(safe_method, safe_endpoint, RuntimeError)
        return exchange

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            exchanges = tuple(self._exchanges)
            self._exchanges.clear()
        for exchange in exchanges:
            exchange.close()
        with self._network_lock:
            self._client.close()

    def _forget_exchange(self, exchange: _HttpxExchange) -> None:
        with self._lock:
            self._exchanges.discard(exchange)


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class UrllibTransportAdapter:
    name = "urllib"

    def __init__(self) -> None:
        self._opener = build_opener(ProxyHandler({}), _NoRedirectHandler())
        self._lock = threading.Lock()
        self._closed = False
        self._exchanges: set[_UrllibExchange] = set()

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
        except Exception as exc:
            _raise_not_sent(safe_method, safe_endpoint, type(exc))
        try:
            try:
                response = self._opener.open(request, timeout=safe_timeout)
            except HTTPError as http_response:
                response = http_response
        except Exception as exc:
            _raise_unknown(safe_method, safe_endpoint, type(exc))
        try:
            exchange = _UrllibExchange(
                response,
                safe_method,
                safe_endpoint,
                self._forget_exchange,
            )
        except Exception as exc:
            _discard_urllib_response(response)
            _raise_sent(safe_method, safe_endpoint, type(exc))
        with self._lock:
            if self._closed:
                close_exchange = True
            else:
                self._exchanges.add(exchange)
                close_exchange = False
        if close_exchange:
            exchange.close()
            _raise_sent(safe_method, safe_endpoint, RuntimeError)
        return exchange

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            exchanges = tuple(self._exchanges)
            self._exchanges.clear()
            close = getattr(self._opener, "close", None)
        for exchange in exchanges:
            exchange.close()
        if close is not None:
            close()

    def _forget_exchange(self, exchange: _UrllibExchange) -> None:
        with self._lock:
            self._exchanges.discard(exchange)


class _HttpxExchange:
    delivery_state = DeliveryState.SENT

    def __init__(
        self,
        response,
        method: str,
        endpoint: str,
        on_close,
        network_lock,
    ) -> None:
        self.status = response.status_code
        self.headers = _validated_response_headers(response.headers.multi_items())
        self._response = response
        self._method = method
        self._endpoint = endpoint
        self._on_close = on_close
        self._network_lock = network_lock
        self._lock = threading.Lock()
        self._closed = False
        self._iterator_started = False
        self._reader_active = False
        self._reader_finished = threading.Event()

    def iter_bytes(self) -> Iterator[bytes]:
        with self._lock:
            if self._closed:
                return iter(())
            if self._iterator_started:
                _raise_sent(self._method, self._endpoint, RuntimeError)
            self._iterator_started = True
        return self._iterate_bytes()

    def _iterate_bytes(self) -> Iterator[bytes]:
        with self._lock:
            if self._closed:
                return
            self._reader_active = True
            self._reader_finished.clear()
        try:
            for chunk in self._response.iter_bytes(chunk_size=_CHUNK_BYTES):
                with self._lock:
                    if self._closed:
                        return
                if chunk:
                    yield bytes(chunk)
        except Exception as exc:
            with self._lock:
                if self._closed:
                    return
            _raise_unknown(self._method, self._endpoint, type(exc))
        finally:
            with self._lock:
                self._reader_active = False
                self._reader_finished.set()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            reader_active = self._reader_active
        if reader_active:
            with self._network_lock:
                response_closed = _httpx_response_is_closed(self._response)
                if not response_closed:
                    reader_finished = self._reader_finished.wait(
                        timeout=_READER_FINISH_GRACE_SECONDS
                    )
                    with self._lock:
                        reader_active = self._reader_active
                    response_closed = _httpx_response_is_closed(self._response)
                else:
                    reader_finished = False
                if not reader_finished and reader_active and not response_closed:
                    _discard_httpx_response(self._response)
                else:
                    _close_httpx_response(self._response)
        else:
            _close_httpx_response(self._response)
        self._on_close(self)


class _UrllibExchange:
    delivery_state = DeliveryState.SENT

    def __init__(self, response, method: str, endpoint: str, on_close) -> None:
        status = getattr(response, "status", None)
        self.status = response.code if status is None else status
        self.headers = _validated_response_headers(_urllib_header_items(response.headers))
        self._response = response
        self._method = method
        self._endpoint = endpoint
        self._on_close = on_close
        self._expected_bytes = _content_length(response.headers)
        self._received_bytes = 0
        self._lock = threading.Lock()
        self._closed = False
        self._iterator_started = False

    def iter_bytes(self) -> Iterator[bytes]:
        with self._lock:
            if self._closed:
                return iter(())
            if self._iterator_started:
                _raise_sent(self._method, self._endpoint, RuntimeError)
            self._iterator_started = True
        return self._iterate_bytes()

    def _iterate_bytes(self) -> Iterator[bytes]:
        while True:
            with self._lock:
                if self._closed:
                    return
            try:
                chunk = self._response.read(_CHUNK_BYTES)
            except Exception as exc:
                with self._lock:
                    if self._closed:
                        return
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
        _discard_urllib_response(self._response)
        self._on_close(self)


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
        has_accept_encoding = False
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
            if key.lower() == "accept-encoding":
                if has_accept_encoding or value.lower() != "identity":
                    raise ValueError
                has_accept_encoding = True
            else:
                safe_headers[key] = value
        safe_headers["Accept-Encoding"] = "identity"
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


def _validated_response_headers(items) -> dict[str, str]:
    safe: dict[str, str] = {}
    content_encodings: list[str] = []
    for name, value in items:
        if type(name) is not str or type(value) is not str:
            continue
        normalized = name.lower()
        if normalized in _SAFE_RESPONSE_HEADERS:
            if normalized in safe:
                raise _ResponseValidationError
            safe[normalized] = value
        elif normalized == "content-encoding":
            content_encodings.append(value)
    if content_encodings and (
        len(content_encodings) != 1
        or content_encodings[0].strip().lower() != "identity"
    ):
        raise _ResponseValidationError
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


def _urllib_header_items(headers):
    raw_items = getattr(headers, "raw_items", None)
    if callable(raw_items):
        return raw_items()
    return headers.items()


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


def _raise_sent(method: str, endpoint: str, cause: type[BaseException]) -> None:
    raise AdapterRequestError(
        method=method,
        endpoint=endpoint,
        delivery_state=DeliveryState.SENT,
        cause=cause,
    ) from None


def _import_httpx(*, allow_top_level_missing: bool):
    imported = None
    failed = False
    try:
        imported = importlib.import_module("httpx")
    except Exception as exc:
        if (
            allow_top_level_missing
            and isinstance(exc, ModuleNotFoundError)
            and exc.name == "httpx"
        ):
            return None
        failed = True
    if failed:
        raise RuntimeError(_HTTPX_IMPORT_ERROR) from None
    return imported


def _discard_httpx_response(response) -> None:
    try:
        stream = response.extensions.get("network_stream")
    except Exception:
        stream = None
    _shutdown_socket(_network_stream_socket(stream))
    _close_httpx_response(response)


def _close_httpx_response(response) -> None:
    try:
        response.close()
    except Exception:
        return


def _httpx_response_is_closed(response) -> bool:
    try:
        return response.is_closed is True
    except Exception:
        return False


def _discard_urllib_response(response) -> None:
    fp = getattr(response, "fp", None)
    raw = getattr(fp, "raw", None)
    sock = getattr(raw, "_sock", None)
    if sock is None:
        sock = getattr(fp, "_sock", None)
    _shutdown_socket(sock)
    try:
        response.close()
    except Exception:
        return


def _network_stream_socket(stream):
    get_extra_info = getattr(stream, "get_extra_info", None)
    if callable(get_extra_info):
        try:
            sock = get_extra_info("socket")
        except Exception:
            sock = None
        if sock is not None:
            return sock
    return getattr(stream, "_sock", None)


def _shutdown_socket(sock) -> None:
    if not isinstance(sock, socket.socket):
        return
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        return
