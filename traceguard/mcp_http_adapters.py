from __future__ import annotations

import importlib
import http.client
import ipaddress
import math
import socket
import ssl
import string
import threading
import time
from collections.abc import Iterator, Mapping
from http.client import IncompleteRead
from typing import Protocol
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from traceguard.mcp_http_types import AdapterRequestError, DeliveryState


_CHUNK_BYTES = 65_536
# Established SSE streams outlive the bounded request/header exchange.
# The supported SDK emits keep-alive comments every 15 seconds.
_SSE_READ_IDLE_SECONDS = 60.0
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
    peer_address: tuple[str, int] | None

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

    def open_control(
        self,
        method: str,
        endpoint: str,
        *,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
        cancel_event: threading.Event,
        absolute_deadline: float,
        resolved_address: tuple[str, int] | None,
    ) -> HTTPExchange: ...


def build_http_adapter(name: str = "auto", *, ca_file: str | None = None) -> HTTPTransportAdapter:
    if type(name) is not str or name not in {"auto", "httpx", "urllib"}:
        raise ValueError("unknown HTTP adapter")
    if ca_file is not None and (not isinstance(ca_file, str) or not ca_file):
        raise ValueError("ca_file must be a non-empty path or None")
    if name == "urllib":
        return UrllibTransportAdapter(ca_file=ca_file)
    httpx = _import_httpx(allow_top_level_missing=name == "auto")
    if httpx is None:
        return UrllibTransportAdapter(ca_file=ca_file)
    return HttpxTransportAdapter(_httpx=httpx, ca_file=ca_file)


class HttpxTransportAdapter:
    name = "httpx"

    def __init__(self, *, _httpx=None, ca_file: str | None = None) -> None:
        httpx = _httpx if _httpx is not None else _import_httpx(allow_top_level_missing=False)
        self._client = httpx.Client(
            follow_redirects=False,
            trust_env=False,
            verify=ca_file if ca_file else True,
            limits=httpx.Limits(
                max_connections=20,
                max_keepalive_connections=0,
                keepalive_expiry=30.0,
            ),
        )
        self._lock = threading.Lock()
        self._closed = False
        self._exchanges: set[_HttpxExchange] = set()
        self._control_cancels: set[threading.Event] = set()

    def open_control(
        self,
        method: str,
        endpoint: str,
        *,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
        cancel_event: threading.Event,
        absolute_deadline: float,
        resolved_address: tuple[str, int] | None = None,
    ) -> HTTPExchange:
        return self._open_control(
            method,
            endpoint,
            headers=headers,
            body=body,
            timeout=timeout,
            cancel_event=cancel_event,
            absolute_deadline=absolute_deadline,
            resolved_address=resolved_address,
        )

    def _open_control(self, method, endpoint, **kwargs) -> HTTPExchange:
        safe_method, safe_endpoint, safe_headers, safe_body, safe_timeout = _validate_request(
            method, endpoint, kwargs["headers"], kwargs["body"], kwargs["timeout"]
        )
        resolved_address = _validate_control_options(
            safe_method,
            safe_endpoint,
            kwargs["cancel_event"],
            kwargs["absolute_deadline"],
            kwargs["resolved_address"],
        )
        with self._lock:
            if self._closed:
                _raise_not_sent(safe_method, safe_endpoint, RuntimeError)
            self._control_cancels.add(kwargs["cancel_event"])
        try:
            exchange = _open_control_exchange(
                safe_method,
                safe_endpoint,
                safe_headers,
                safe_body,
                safe_timeout,
                kwargs["cancel_event"],
                float(kwargs["absolute_deadline"]),
                resolved_address,
                self._forget_exchange,
            )
        finally:
            with self._lock:
                self._control_cancels.discard(kwargs["cancel_event"])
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
            response = self._client.send(request, stream=True)
        except Exception as exc:
            _raise_unknown(safe_method, safe_endpoint, type(exc))
        try:
            exchange = _HttpxExchange(
                response,
                safe_method,
                safe_endpoint,
                self._forget_exchange,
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
            control_cancels = tuple(self._control_cancels)
            self._control_cancels.clear()
        for cancel_event in control_cancels:
            cancel_event.set()
        for exchange in exchanges:
            exchange.close()
        self._client.close()

    def _forget_exchange(self, exchange: _HttpxExchange) -> None:
        with self._lock:
            self._exchanges.discard(exchange)


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class UrllibTransportAdapter:
    name = "urllib"

    def __init__(self, *, ca_file: str | None = None) -> None:
        handlers: list[Any] = [ProxyHandler({}), _NoRedirectHandler()]
        self._ssl_context = (
            ssl.create_default_context(cafile=ca_file) if ca_file else None
        )
        if self._ssl_context is not None:
            handlers.append(HTTPSHandler(context=self._ssl_context))
        self._opener = build_opener(*handlers)
        self._lock = threading.Lock()
        self._closed = False
        self._exchanges: set[_UrllibExchange] = set()
        self._control_cancels: set[threading.Event] = set()

    def open_control(
        self,
        method: str,
        endpoint: str,
        *,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
        cancel_event: threading.Event,
        absolute_deadline: float,
        resolved_address: tuple[str, int] | None = None,
    ) -> HTTPExchange:
        safe_method, safe_endpoint, safe_headers, safe_body, safe_timeout = _validate_request(
            method, endpoint, headers, body, timeout
        )
        resolved_address = _validate_control_options(
            safe_method,
            safe_endpoint,
            cancel_event,
            absolute_deadline,
            resolved_address,
        )
        with self._lock:
            if self._closed:
                _raise_not_sent(safe_method, safe_endpoint, RuntimeError)
            self._control_cancels.add(cancel_event)
        try:
            exchange = _open_control_exchange(
                safe_method,
                safe_endpoint,
                safe_headers,
                safe_body,
                safe_timeout,
                cancel_event,
                float(absolute_deadline),
                resolved_address,
                self._forget_exchange,
                ssl_context=self._ssl_context,
            )
        finally:
            with self._lock:
                self._control_cancels.discard(cancel_event)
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
            control_cancels = tuple(self._control_cancels)
            self._control_cancels.clear()
            close = getattr(self._opener, "close", None)
        for cancel_event in control_cancels:
            cancel_event.set()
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
    ) -> None:
        self.status = response.status_code
        self.headers = _validated_response_headers(response.headers.multi_items())
        self._peer_address = _peer_from_socket(
            _network_stream_socket(response.extensions.get("network_stream"))
        )
        self._response = response
        self._method = method
        self._endpoint = endpoint
        self._on_close = on_close
        self._lock = threading.Lock()
        self._closed = False
        self._iterator_started = False
        self._reader_active = False

    @property
    def peer_address(self) -> tuple[str, int] | None:
        return self._peer_address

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

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            reader_active = self._reader_active
        if reader_active and not _httpx_response_is_closed(self._response):
            _discard_httpx_response(self._response)
        else:
            _close_httpx_response(self._response)
        self._on_close(self)


class _UrllibExchange:
    delivery_state = DeliveryState.SENT

    def __init__(self, response, method: str, endpoint: str, on_close) -> None:
        status = getattr(response, "status", None)
        self.status = response.code if status is None else status
        self.headers = _validated_response_headers(_urllib_header_items(response.headers))
        self._peer_address = _peer_from_socket(_urllib_response_socket(response))
        self._response = response
        self._method = method
        self._endpoint = endpoint
        self._on_close = on_close
        self._expected_bytes = _content_length(response.headers)
        self._received_bytes = 0
        self._lock = threading.Lock()
        self._closed = False
        self._iterator_started = False

    @property
    def peer_address(self) -> tuple[str, int] | None:
        return self._peer_address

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


class _ControlExchange:
    delivery_state = DeliveryState.SENT

    def __init__(self, response, connection, method: str, endpoint: str, on_close) -> None:
        self.status = int(response.status)
        self.headers = _validated_response_headers(response.headers.raw_items())
        self._peer_address = _peer_from_socket(getattr(connection, "sock", None))
        self._response = response
        self._connection = connection
        self._method = method
        self._endpoint = endpoint
        self._on_close = on_close
        self._lock = threading.Lock()
        self._closed = False
        self._iterator_started = False

    @property
    def peer_address(self) -> tuple[str, int] | None:
        return self._peer_address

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
                reader = (self._response.read1 if self._method == 'GET'
                          and self.headers.get('content-type', '').split(';', 1)[0].strip().lower()
                              == 'text/event-stream' else self._response.read)
                chunk = reader(_CHUNK_BYTES)
            except Exception as exc:
                with self._lock:
                    if self._closed:
                        return
                _raise_unknown(self._method, self._endpoint, type(exc))
            if not chunk:
                return
            yield bytes(chunk)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        _cancel_connection(self._connection)
        try:
            self._response.close()
        except Exception:
            pass
        self._on_close(self)


class _PinnedConnectionMixin:
    def _init_control(self, cancel_event, absolute_deadline, resolved_address) -> None:
        self._cancel_event = cancel_event if cancel_event is not None else threading.Event()
        self._absolute_deadline = absolute_deadline
        self._resolved_address = resolved_address
        self._socket_lock = threading.RLock()
        self._control_cancelled = False

    def cancel(self) -> None:
        with self._socket_lock:
            self._control_cancelled = True
            sock = self.sock
            self.sock = None
        _shutdown_socket(sock)
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    def _raise_if_cancelled(self) -> None:
        if (
            self._control_cancelled
            or self._cancel_event.is_set()
            or time.monotonic() >= self._absolute_deadline
        ):
            raise TimeoutError

    def _connect_raw(self) -> socket.socket:
        address, port = self._resolved_address
        parsed = ipaddress.ip_address(address)
        family = socket.AF_INET6 if parsed.version == 6 else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        remaining = max(0.001, self._absolute_deadline - time.monotonic())
        sock.settimeout(min(self.timeout, remaining))
        try:
            with self._socket_lock:
                self._raise_if_cancelled()
                self.sock = sock
            target = (address, port, 0, 0) if parsed.version == 6 else (address, port)
            sock.connect(target)
            with self._socket_lock:
                self._raise_if_cancelled()
                if self.sock is not sock:
                    raise TimeoutError
            return sock
        except Exception:
            with self._socket_lock:
                if self.sock is sock:
                    self.sock = None
            _shutdown_socket(sock)
            sock.close()
            raise

    def send(self, data) -> None:
        if self.sock is None:
            self.connect()
        with self._socket_lock:
            self._raise_if_cancelled()
            super().send(data)


class _PinnedHTTPConnection(_PinnedConnectionMixin, http.client.HTTPConnection):
    def __init__(
        self,
        host,
        port=None,
        *,
        timeout,
        resolved_address,
        cancel_event=None,
        absolute_deadline=math.inf,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self._init_control(cancel_event, absolute_deadline, resolved_address)

    def connect(self) -> None:
        self._connect_raw()


class _PinnedHTTPSConnection(_PinnedConnectionMixin, http.client.HTTPSConnection):
    def __init__(
        self,
        host,
        port=None,
        *,
        timeout,
        context,
        resolved_address,
        cancel_event=None,
        absolute_deadline=math.inf,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._init_control(cancel_event, absolute_deadline, resolved_address)

    def connect(self) -> None:
        raw_socket = self._connect_raw()
        try:
            with self._socket_lock:
                self._raise_if_cancelled()
                if self.sock is not raw_socket:
                    raise TimeoutError
                wrapped_socket = self._context.wrap_socket(
                    raw_socket,
                    server_hostname=self.host,
                    do_handshake_on_connect=False,
                )
                self.sock = wrapped_socket
                self._raise_if_cancelled()
            wrapped_socket.do_handshake()
            with self._socket_lock:
                self._raise_if_cancelled()
                if self.sock is not wrapped_socket:
                    raise TimeoutError
        except Exception:
            self.cancel()
            raise


def _peer_from_socket(sock) -> tuple[str, int] | None:
    if not isinstance(sock, socket.socket):
        return None
    try:
        peer = sock.getpeername()
        if type(peer) is not tuple or len(peer) < 2:
            return None
        address, port = peer[0], peer[1]
        if type(address) is not str or type(port) is not int or not 1 <= port <= 65_535:
            return None
        if "%" in address:
            return None
        return ipaddress.ip_address(address).compressed, port
    except (OSError, TypeError, ValueError):
        return None


def _validate_control_options(
    method: str,
    endpoint: str,
    cancel_event: object,
    absolute_deadline: object,
    resolved_address: object,
) -> tuple[str, int]:
    if (
        not isinstance(cancel_event, threading.Event)
        or type(absolute_deadline) not in {int, float}
        or not math.isfinite(absolute_deadline)
    ):
        _raise_not_sent(method, endpoint, ValueError)
    try:
        if type(resolved_address) is not tuple or len(resolved_address) != 2:
            raise ValueError
        address, port = resolved_address
        if type(address) is not str or type(port) is not int or not 1 <= port <= 65_535:
            raise ValueError
        if "%" in address:
            raise ValueError
        normalized = ipaddress.ip_address(address).compressed
    except (TypeError, ValueError):
        _raise_not_sent(method, endpoint, ValueError)
    return normalized, port


def _open_control_exchange(
    method: str,
    endpoint: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
    cancel_event: threading.Event,
    absolute_deadline: float,
    resolved_address: tuple[str, int],
    on_close,
    ssl_context: ssl.SSLContext | None = None,
) -> HTTPExchange:
    parsed = urlsplit(endpoint)
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        _raise_not_sent(method, endpoint, ValueError)
    if cancel_event.is_set() or absolute_deadline <= time.monotonic():
        _raise_not_sent(method, endpoint, TimeoutError)
    host = parsed.hostname
    if host is None:
        _raise_not_sent(method, endpoint, ValueError)
    port = parsed.port
    remaining = max(0.001, absolute_deadline - time.monotonic())
    connection_timeout = min(timeout, remaining)
    if parsed.scheme == "https":
        connection = _PinnedHTTPSConnection(
            host,
            port=port,
            timeout=connection_timeout,
            context=ssl_context or ssl.create_default_context(),
            resolved_address=resolved_address,
            cancel_event=cancel_event,
            absolute_deadline=absolute_deadline,
        )
    else:
        connection = _PinnedHTTPConnection(
            host,
            port=port,
            timeout=connection_timeout,
            resolved_address=resolved_address,
            cancel_event=cancel_event,
            absolute_deadline=absolute_deadline,
        )
    finished = threading.Event()
    cancelled = threading.Event()

    def watch_control() -> None:
        while not finished.is_set():
            remaining_seconds = absolute_deadline - time.monotonic()
            if cancel_event.is_set() or remaining_seconds <= 0:
                cancelled.set()
                _cancel_connection(connection)
                return
            finished.wait(min(0.01, remaining_seconds))

    watcher = threading.Thread(
        target=watch_control,
        name="traceguard-mcp-http-control-cancel",
        daemon=False,
    )
    watcher.start()
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
    except Exception as exc:
        _cancel_connection(connection)
        finished.set()
        watcher.join()
        _raise_unknown(method, endpoint, type(exc))
    finished.set()
    watcher.join()
    if cancelled.is_set() or cancel_event.is_set() or time.monotonic() > absolute_deadline:
        try:
            response.close()
        except Exception:
            pass
        _cancel_connection(connection)
        _raise_unknown(method, endpoint, TimeoutError)
    try:
        if (method == 'GET' and 200 <= response.status < 300
                and response.headers.get('content-type', '').split(';', 1)[0].strip().lower()
                    == 'text/event-stream'):
            # Header/connect deadlines have completed. Heartbeats must reset an
            # idle read budget rather than inherit the short tool-call timeout.
            stream_socket = connection.sock or _urllib_response_socket(response)
            if stream_socket is not None:
                stream_socket.settimeout(max(timeout, _SSE_READ_IDLE_SECONDS))
        return _ControlExchange(response, connection, method, endpoint, on_close)
    except Exception as exc:
        try:
            response.close()
        except Exception:
            pass
        _cancel_connection(connection)
        _raise_sent(method, endpoint, type(exc))


def _cancel_connection(connection) -> None:
    cancel = getattr(connection, "cancel", None)
    if callable(cancel):
        try:
            cancel()
        except Exception:
            pass
        return
    sock = getattr(connection, "sock", None)
    _shutdown_socket(sock)
    try:
        connection.close()
    except Exception:
        return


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
    sock = _urllib_response_socket(response)
    _shutdown_socket(sock)
    try:
        response.close()
    except Exception:
        return


def _urllib_response_socket(response):
    fp = getattr(response, "fp", None)
    raw = getattr(fp, "raw", None)
    sock = getattr(raw, "_sock", None)
    if sock is None:
        sock = getattr(fp, "_sock", None)
    return sock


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
