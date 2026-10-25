from __future__ import annotations

from collections import deque
from collections.abc import Mapping
from email.utils import parsedate_to_datetime
import ipaddress
import json
import math
import threading
import time
from typing import Any, Callable
import weakref

from traceguard.mcp_http_adapters import HTTPExchange, build_http_adapter
from traceguard.mcp_http_sse import (
    IncrementalSSEParser,
    SSEEvent,
    is_keepalive,
    json_rpc_from_event,
)
from traceguard.mcp_http_types import (
    AdapterRequestError,
    AmbiguousToolCallError,
    BackendClosedError,
    DeliveryState,
    EventQueueOverflow,
    MCPHTTPError,
    MCPHTTPProtocolError,
    RetryBudgetExceeded,
    SessionExpiredError,
    SessionLifecycle,
    is_replay_safe,
)
from traceguard.mcp_stdio import BackendTransport, MCPStdioProxy
from traceguard.mcp_proxy import MCPGuardProxy


DEFAULT_MCP_PROTOCOL_VERSION = "2025-06-18"
_PROTOCOL_RESPONSE_HEADERS = frozenset({"content-type", "mcp-session-id", "retry-after", "server"})
_MAX_SAFE_JSON_INTEGER = 2**53 - 1
_RETRYABLE_HTTP_STATUSES = frozenset({408, 425, 429, 502, 503, 504})
_MAX_RETRY_DELAY_SECONDS = 30.0


class _ListenerSessionExpired(Exception):
    def __init__(self, status: int) -> None:
        self.status = status


class StreamableHTTPBackend(BackendTransport):
    """Synchronous MCP Streamable HTTP transport with one session listener."""

    def __init__(
        self,
        endpoint: str,
        *,
        protocol_version: str = DEFAULT_MCP_PROTOCOL_VERSION,
        timeout: float = 10.0,
        max_retries: int = 1,
        retry_backoff_seconds: float = 0.1,
        adapter_name: str = "auto",
        event_queue_capacity: int = 128,
        event_enqueue_timeout: float = 0.05,
        max_event_bytes: int = 1_048_576,
        listener_join_timeout: float = 1.0,
        close_timeout: float = 1.0,
        sleeper: Callable[[float], None] = time.sleep,
        monotonic_clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        jitter: Callable[..., float] | None = None,
        bearer_token_provider: Callable[[], str] | None = None,
        ca_file: str | None = None,
    ) -> None:
        if type(endpoint) is not str or not endpoint:
            raise ValueError("endpoint must be a non-empty string")
        if type(protocol_version) is not str or not protocol_version:
            raise ValueError("protocol_version must be a non-empty string")
        self.timeout = _positive_number("timeout", timeout)
        self.max_retries = _bounded_int("max_retries", max_retries, minimum=0, maximum=100)
        self.retry_backoff_seconds = _nonnegative_number(
            "retry_backoff_seconds", retry_backoff_seconds
        )
        self.event_queue_capacity = _bounded_int(
            "event_queue_capacity", event_queue_capacity, minimum=1, maximum=1_000_000
        )
        self.event_enqueue_timeout = _positive_number(
            "event_enqueue_timeout", event_enqueue_timeout
        )
        self.max_event_bytes = _positive_int("max_event_bytes", max_event_bytes)
        self.listener_join_timeout = _positive_number(
            "listener_join_timeout", listener_join_timeout
        )
        self.close_timeout = _positive_number("close_timeout", close_timeout)
        for name, value in (
            ("sleeper", sleeper),
            ("monotonic_clock", monotonic_clock),
            ("wall_clock", wall_clock),
        ):
            if not callable(value):
                raise TypeError(f"{name} must be callable")
        if jitter is not None and not callable(jitter):
            raise TypeError("jitter must be callable or None")
        if bearer_token_provider is not None and not callable(bearer_token_provider):
            raise TypeError("bearer_token_provider must be callable or None")
        if ca_file is not None and (not isinstance(ca_file, str) or not ca_file):
            raise ValueError("ca_file must be a non-empty path or None")

        self.endpoint = endpoint
        self.protocol_version = protocol_version
        self._adapter = build_http_adapter(adapter_name, ca_file=ca_file)
        self._sleeper = sleeper
        self._monotonic = monotonic_clock
        self._wall_clock = wall_clock
        self._jitter = jitter
        self._bearer_token_provider = bearer_token_provider
        self._request_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._condition = threading.Condition(self._state_lock)
        self._closing_event = threading.Event()
        self._state = SessionLifecycle.NEW
        self._session_id: str | None = None
        self._session_peer_address: tuple[str, int] | None = None
        self._last_response_headers: dict[str, str] = {}
        self._last_request_headers: dict[str, str] = {}
        self._listener_generation = 0
        self._listener_stop: threading.Event | None = None
        self._listener_thread: threading.Thread | None = None
        self._listener_exchange: HTTPExchange | None = None
        self._listener_status = "idle"
        self._terminal_error: MCPHTTPError | None = None
        self._event_queue: deque[
            tuple[int, tuple[str, object] | None, dict[str, Any]]
        ] = deque()
        self._pending_ids: set[tuple[str, object]] = set()
        self._dropped_keepalives = 0
        self._business_overflows = 0
        self._initialize_template: dict[str, Any] | None = None
        self._initialized_notification_sent = False
        self._recovery_needed_status: int | None = None
        self._sse_retry_seconds: float | None = None
        self._last_event_id: str | None = None
        self._last_dispatched_event_id: str | None = None
        self._delete_started = False
        self._close_errors: set[str] = set()
        self._close_statuses: dict[str, int] = {}
        self._listener_alive_after_close = False
        self._close_deadline: float | None = None
        self._cleanup_workers: set[threading.Thread] = set()
        self._owned_threads: weakref.WeakSet[threading.Thread] = weakref.WeakSet()
        self._retired_listeners: list[
            tuple[threading.Thread | None, HTTPExchange | None, threading.Event | None]
        ] = []
        self._response_modes_seen: set[str] = set()
        self._session_header_observed = False
        self._retry_count = 0
        self._recovery_count = 0
        self._listener_started = False
        self._close_completed = False
        self._session_delete_attempted = False
        self._session_delete_completed = False

    @property
    def session_id(self) -> str | None:
        with self._state_lock:
            return self._session_id

    @property
    def last_response_headers(self) -> dict[str, str]:
        with self._state_lock:
            return dict(self._last_response_headers)

    @property
    def last_request_headers(self) -> dict[str, str]:
        with self._state_lock:
            return dict(self._last_request_headers)

    @property
    def listener_status(self) -> str:
        with self._state_lock:
            return self._listener_status

    @property
    def terminal_error(self) -> MCPHTTPError | None:
        with self._state_lock:
            return self._terminal_error

    @property
    def listener_alive(self) -> bool:
        with self._state_lock:
            threads = [self._listener_thread]
            threads.extend(thread for thread, _exchange, _stop in self._retired_listeners)
            return (
                any(thread is not None and thread.is_alive() for thread in threads)
                or self._listener_alive_after_close
            )

    @property
    def diagnostics(self) -> dict[str, Any]:
        with self._state_lock:
            listener_count = sum(
                thread is not None and thread.is_alive()
                for thread in [
                    self._listener_thread,
                    *(thread for thread, _exchange, _stop in self._retired_listeners),
                ]
            )
            return {
                "state": self._state.value,
                "adapter": self._adapter.name,
                "session_id_present": self._session_id is not None,
                "listener_status": self._listener_status,
                "listener_generation": self._listener_generation,
                "listener_alive": self.listener_alive,
                "pending_count": len(self._pending_ids),
                "mailbox_count": len(self._event_queue),
                "queue_depth": len(self._event_queue),
                "queue_capacity": self.event_queue_capacity,
                "dropped_keepalives": self._dropped_keepalives,
                "business_overflows": self._business_overflows,
                "listener_count": listener_count,
                "retired_listener_count": len(self._retired_listeners),
                "cleanup_worker_count": sum(
                    worker.is_alive() for worker in self._cleanup_workers
                ),
                "initialized_notification_sent": self._initialized_notification_sent,
                "terminal_error": (
                    type(self._terminal_error).__name__ if self._terminal_error is not None else None
                ),
                "close_errors": tuple(sorted(self._close_errors)),
                "close_statuses": dict(self._close_statuses),
                "delete_worker_alive": any(
                    worker.name == "traceguard-mcp-http-delete" and worker.is_alive()
                    for worker in self._cleanup_workers
                ),
            }

    def evidence_snapshot(self) -> dict[str, Any]:
        with self._state_lock:
            modes = set(self._response_modes_seen)
            response_mode = "mixed" if len(modes) > 1 else next(iter(modes), "none")
            return {
                "response_mode": response_mode,
                "session_header_observed": self._session_header_observed,
                "session_mode": (
                    "stateful" if self._session_header_observed else "stateless"
                ),
                "retry_count": self._retry_count,
                "recovery_count": self._recovery_count,
                "listener_started": self._listener_started,
                "close_completed": self._close_completed,
                "session_delete_attempted": self._session_delete_attempted,
                "session_delete_completed": self._session_delete_completed,
            }

    def transport_evidence_snapshot(self) -> dict[str, Any]:
        """Return transport evidence with only a boolean auth presence marker."""
        snapshot = self.evidence_snapshot()
        snapshot["auth_configured"] = self._bearer_token_provider is not None
        return snapshot

    def _owned_threads_snapshot(self) -> tuple[threading.Thread, ...]:
        with self._state_lock:
            return tuple(thread for thread in self._owned_threads if thread.is_alive())

    def request(self, request: Mapping[str, Any]) -> dict[str, Any] | None:
        safe_request, body, method, request_id, has_id = _prepare_json_rpc_request(request)
        deadline = self._clock_now() + self.timeout
        with self._request_lock:
            recovered = False
            with self._state_lock:
                self._raise_if_unavailable(method, request_id)
                recovery_needed = self._recovery_needed_status is not None
            if recovery_needed:
                self._recover_session(deadline, method, request_id)
                recovered = True
            with self._state_lock:
                self._raise_if_unavailable(method, request_id)
                session_id = self._session_id
                request_key = _request_id_key(request_id) if has_id else None
                if request_key is not None and session_id is not None:
                    self._pending_ids.add(request_key)
            try:
                attempts = 0
                delivery_confirmed = False
                while True:
                    attempts += 1
                    try:
                        status, response_headers, response_peer_address, raw = self._post_once(
                            body, session_id, deadline, method, request_id
                        )
                    except AdapterRequestError as exc:
                        if method == "tools/call" and exc.delivery_state in {
                            DeliveryState.SENT,
                            DeliveryState.UNKNOWN,
                        }:
                            raise AmbiguousToolCallError(
                                method=method,
                                request_id=request_id,
                                endpoint=self.endpoint,
                                attempts=attempts,
                                delivery_state=exc.delivery_state,
                                cause=type(exc),
                            ) from None
                        retryable = exc.delivery_state is DeliveryState.NOT_SENT or (
                            exc.delivery_state in {DeliveryState.SENT, DeliveryState.UNKNOWN}
                            and is_replay_safe(safe_request)
                        )
                        if not retryable:
                            raise
                        self._retry_or_raise(
                            deadline,
                            attempts,
                            method,
                            request_id,
                            delivery_state=exc.delivery_state,
                            cause=type(exc),
                        )
                        continue

                    if status < 200 or status >= 300:
                        if status in {404, 410} and session_id is not None:
                            if method == "initialize" or recovered:
                                error = SessionExpiredError(
                                    method=method,
                                    request_id=request_id,
                                    endpoint=self.endpoint,
                                    status=status,
                                    attempts=attempts,
                                )
                                self._set_recovery_terminal(error)
                                raise error
                            self._recover_session(deadline, method, request_id)
                            session_id = self.session_id
                            recovered = True
                            continue
                        if status in _RETRYABLE_HTTP_STATUSES:
                            if method == "tools/call":
                                raise AmbiguousToolCallError(
                                    method=method,
                                    request_id=request_id,
                                    endpoint=self.endpoint,
                                    status=status,
                                    attempts=attempts,
                                    delivery_state=DeliveryState.SENT,
                                )
                            if is_replay_safe(safe_request):
                                self._retry_or_raise(
                                    deadline,
                                    attempts,
                                    method,
                                    request_id,
                                    status=status,
                                    response_headers=response_headers,
                                    retry_after=response_headers.get("retry-after"),
                                )
                                continue
                        raise MCPHTTPError(
                            method=method,
                            request_id=request_id,
                            endpoint=self.endpoint,
                            status=status,
                            response_body=raw,
                            response_headers=response_headers,
                        )
                    delivery_confirmed = True
                    break
                content_type = response_headers.get("content-type", "")
                response_media_type = _media_type(content_type)
                if raw and response_media_type not in {
                    "application/json",
                    "text/event-stream",
                }:
                    raise MCPHTTPProtocolError(
                        method=method,
                        request_id=request_id,
                        endpoint=self.endpoint,
                    )
                if raw:
                    with self._state_lock:
                        self._response_modes_seen.add(
                            "json" if response_media_type == "application/json" else "sse"
                        )
                response = (
                    None
                    if not raw
                    else _parse_http_mcp_payload(
                        raw, content_type, max_event_bytes=self.max_event_bytes
                    )
                )
                if response is not None:
                    _validate_response_object(response)
                    if has_id and _request_id_key(response.get("id")) != request_key:
                        raise MCPHTTPProtocolError(method=method, request_id=request_id)

                new_session = response_headers.get("mcp-session-id")
                if method == "initialize" and response is not None and "result" in response:
                    if new_session:
                        self._replace_session(
                            new_session,
                            initialize_template=json.loads(body.decode("utf-8")),
                            peer_address=response_peer_address,
                            method=method,
                            request_id=request_id,
                            deadline=deadline,
                        )
                    else:
                        with self._condition:
                            self._raise_if_unavailable(method, request_id)
                            self._initialize_template = json.loads(body.decode("utf-8"))
                            self._state = SessionLifecycle.ACTIVE
                else:
                    with self._state_lock:
                        self._raise_if_closed(method, request_id)
                        accepts_rotation = (
                            self._state is SessionLifecycle.ACTIVE
                            and bool(new_session)
                            and new_session != session_id
                        )
                        if not accepts_rotation and self._terminal_error is not None:
                            raise self._terminal_error
                    if accepts_rotation and new_session:
                        self._replace_session(
                            new_session,
                            peer_address=response_peer_address,
                            method=method,
                            request_id=request_id,
                            deadline=deadline,
                        )

                if method == "notifications/initialized" and status in {200, 202, 204}:
                    with self._state_lock:
                        self._initialized_notification_sent = True
                if response is not None:
                    return response
                if not has_id:
                    return None
                try:
                    return self._wait_for_response(request_key, deadline, method, request_id)
                except _ListenerSessionExpired as expiry:
                    if method == "tools/call":
                        raise AmbiguousToolCallError(
                            method=method,
                            request_id=request_id,
                            endpoint=self.endpoint,
                            status=expiry.status,
                            attempts=attempts,
                            delivery_state=DeliveryState.SENT,
                        ) from None
                    if recovered or not is_replay_safe(safe_request):
                        error = SessionExpiredError(
                            method=method,
                            request_id=request_id,
                            endpoint=self.endpoint,
                            status=expiry.status,
                            attempts=attempts,
                        )
                        self._set_recovery_terminal(error)
                        raise error
                    self._recover_session(deadline, method, request_id)
                    return self._replay_after_listener_recovery(
                        body,
                        deadline,
                        method,
                        request_id,
                        request_key,
                        attempts + 1,
                    )
            except AmbiguousToolCallError:
                raise
            except Exception as exc:
                with self._state_lock:
                    listener_protocol_terminal = (
                        isinstance(exc, MCPHTTPProtocolError)
                        and exc is self._terminal_error
                    )
                if listener_protocol_terminal:
                    raise
                if method == "tools/call" and delivery_confirmed:
                    raise AmbiguousToolCallError(
                        method=method,
                        request_id=request_id,
                        endpoint=self.endpoint,
                        attempts=attempts,
                        delivery_state=DeliveryState.SENT,
                        cause=type(exc),
                    ) from None
                raise
            finally:
                if request_key is not None:
                    with self._condition:
                        self._pending_ids.discard(request_key)
                        self._condition.notify_all()

    def _post_once(
        self,
        body: bytes,
        session_id: str | None,
        deadline: float,
        method: str,
        request_id: Any,
        *,
        peer_address_override: tuple[str, int] | None = None,
    ) -> tuple[int, dict[str, str], tuple[str, int] | None, bytes]:
        status: int | None = None
        exchange = self._adapter.open(
            "POST",
            self.endpoint,
            headers=self._post_headers(session_id),
            body=body,
            timeout=self._remaining(deadline, method, request_id),
        )
        try:
            response_headers = _safe_headers(exchange.headers)
            status = int(exchange.status)
            with self._state_lock:
                self._last_response_headers = response_headers
            response_peer_address = getattr(exchange, "peer_address", None)
            if response_peer_address is None:
                response_peer_address = peer_address_override
            raw = (
                _read_exchange(exchange, self.max_event_bytes)
                if 200 <= status < 300
                else b""
            )
            return status, response_headers, response_peer_address, raw
        except AmbiguousToolCallError:
            raise
        except Exception as exc:
            if method == "tools/call" and status is not None and 200 <= status < 300:
                raise AmbiguousToolCallError(
                    method=method,
                    request_id=request_id,
                    endpoint=self.endpoint,
                    delivery_state=DeliveryState.SENT,
                    cause=type(exc),
                ) from None
            raise
        finally:
            try:
                exchange.close()
            except Exception:
                self._record_close_error("post_exchange")

    def _replay_after_listener_recovery(
        self,
        body: bytes,
        deadline: float,
        method: str,
        request_id: Any,
        request_key: tuple[str, object],
        attempts: int,
    ) -> dict[str, Any]:
        session_id = self.session_id
        while True:
            try:
                status, headers, peer_address, raw = self._post_once(
                    body, session_id, deadline, method, request_id
                )
            except AdapterRequestError as exc:
                if exc.delivery_state not in {
                    DeliveryState.NOT_SENT,
                    DeliveryState.SENT,
                    DeliveryState.UNKNOWN,
                }:
                    raise
                self._retry_or_raise(
                    deadline,
                    attempts,
                    method,
                    request_id,
                    delivery_state=exc.delivery_state,
                    cause=type(exc),
                )
                attempts += 1
                continue
            if status in {404, 410}:
                error = SessionExpiredError(
                    method=method,
                    request_id=request_id,
                    endpoint=self.endpoint,
                    status=status,
                    attempts=attempts,
                )
                self._set_recovery_terminal(error)
                raise error
            if status in _RETRYABLE_HTTP_STATUSES:
                self._retry_or_raise(
                    deadline,
                    attempts,
                    method,
                    request_id,
                    status=status,
                    response_headers=headers,
                    retry_after=headers.get("retry-after"),
                )
                attempts += 1
                continue
            if status < 200 or status >= 300:
                raise MCPHTTPError(
                    method=method,
                    request_id=request_id,
                    endpoint=self.endpoint,
                    status=status,
                    response_body=raw,
                    response_headers=headers,
                )
            content_type = headers.get("content-type", "")
            response_media_type = _media_type(content_type)
            if raw and response_media_type not in {
                "application/json",
                "text/event-stream",
            }:
                raise MCPHTTPProtocolError(
                    method=method, request_id=request_id, endpoint=self.endpoint
                )
            if raw:
                with self._state_lock:
                    self._response_modes_seen.add(
                        "json" if response_media_type == "application/json" else "sse"
                    )
            response = (
                None
                if not raw
                else _parse_http_mcp_payload(
                    raw, content_type, max_event_bytes=self.max_event_bytes
                )
            )
            if response is not None:
                _validate_response_object(response)
                if _request_id_key(response.get("id")) != request_key:
                    raise MCPHTTPProtocolError(method=method, request_id=request_id)
            new_session = headers.get("mcp-session-id")
            if new_session and new_session != session_id:
                self._replace_session(
                    new_session,
                    peer_address=peer_address,
                    method=method,
                    request_id=request_id,
                    deadline=deadline,
                )
            if response is not None:
                return response
            try:
                return self._wait_for_response(request_key, deadline, method, request_id)
            except _ListenerSessionExpired as expiry:
                error = SessionExpiredError(
                    method=method,
                    request_id=request_id,
                    endpoint=self.endpoint,
                    status=expiry.status,
                    attempts=attempts,
                )
                self._set_recovery_terminal(error)
                raise error

    def _retry_or_raise(
        self,
        deadline: float,
        attempts: int,
        method: str,
        request_id: Any,
        *,
        status: int | None = None,
        delivery_state: DeliveryState | None = None,
        cause: type[BaseException] | None = None,
        response_headers: Mapping[str, str] | None = None,
        retry_after: str | None = None,
    ) -> None:
        error = RetryBudgetExceeded(
            method=method,
            request_id=request_id,
            endpoint=self.endpoint,
            status=status,
            attempts=attempts,
            delivery_state=delivery_state,
            cause=cause,
            response_headers=response_headers,
        )
        if attempts > self.max_retries:
            raise error
        delay = self._retry_delay(attempts, retry_after)
        try:
            remaining = deadline - self._clock_now()
        except (Exception, OverflowError):
            raise error from None
        if remaining <= 0 or delay >= remaining:
            raise error
        if delay:
            if self._sleeper is time.sleep:
                self._closing_event.wait(delay)
            else:
                try:
                    self._sleeper(delay)
                except Exception:
                    raise error from None
        with self._state_lock:
            self._raise_if_closed(method, request_id)
        try:
            if self._clock_now() >= deadline:
                raise error
        except Exception:
            raise error from None
        with self._state_lock:
            self._retry_count += 1

    def _retry_delay(self, attempts: int, retry_after: str | None = None) -> float:
        try:
            wall_now = float(self._wall_clock())
        except (Exception, OverflowError):
            wall_now = math.nan
        delay = _parse_retry_after(retry_after, wall_now)
        if delay is None:
            delay = self._sse_retry_seconds
        if type(delay) not in {int, float} or not math.isfinite(float(delay)):
            try:
                delay = self.retry_backoff_seconds * (2 ** max(0, attempts - 1))
            except (OverflowError, ValueError):
                delay = _MAX_RETRY_DELAY_SECONDS
        try:
            delay = min(_MAX_RETRY_DELAY_SECONDS, max(0.0, float(delay)))
        except (OverflowError, TypeError, ValueError):
            delay = _MAX_RETRY_DELAY_SECONDS
        if self._jitter is not None:
            try:
                jittered = self._jitter(delay)
            except TypeError:
                try:
                    jittered = self._jitter(delay, attempts)
                except Exception:
                    jittered = None
            except Exception:
                jittered = None
            if type(jittered) in {int, float}:
                try:
                    normalized = float(jittered)
                except (OverflowError, ValueError):
                    normalized = math.nan
                if math.isfinite(normalized):
                    delay = min(_MAX_RETRY_DELAY_SECONDS, max(0.0, normalized))
        return delay

    def _recover_session(self, deadline: float, method: str, request_id: Any) -> None:
        retired_listener = None
        with self._condition:
            self._raise_if_closed(method, request_id)
            self._raise_if_queue_cannot_rotate()
            template = self._initialize_template
            restore_initialized = self._initialized_notification_sent
            if template is None:
                error = SessionExpiredError(
                    method=method, request_id=request_id, endpoint=self.endpoint
                )
                self._set_recovery_terminal(error)
                raise error
            self._recovery_count += 1
            old_stop = self._listener_stop
            old_exchange = self._listener_exchange
            old_thread = self._listener_thread
            self._state = SessionLifecycle.RECOVERING
            self._listener_generation += 1
            recovery_generation = self._listener_generation
            if old_stop is not None:
                old_stop.set()
            self._session_id = None
            self._session_peer_address = None
            self._listener_stop = None
            self._listener_exchange = None
            self._listener_thread = None
            self._listener_status = "recovering"
            self._terminal_error = None
            self._recovery_needed_status = None
            if old_thread is not None or old_exchange is not None or old_stop is not None:
                retired_listener = (old_thread, old_exchange, old_stop)
                self._retired_listeners.append(retired_listener)
            self._condition.notify_all()
        close_completed = threading.Event()
        join_completed = threading.Event()
        if old_exchange is None:
            close_completed.set()
        if old_exchange is not None:
            def close_retired_exchange() -> None:
                old_exchange.close()
                close_completed.set()
                if retired_listener is not None:
                    self._prune_released_retired_listener(
                        retired_listener, close_completed, join_completed
                    )

            self._start_cleanup_worker(
                "recovery-listener-close",
                close_retired_exchange,
                error_stage="listener_cleanup",
            )
        if old_thread is not None and old_thread is not threading.current_thread():
            old_thread.join(
                min(
                    self.listener_join_timeout,
                    max(0.0, deadline - self._clock_now()),
                )
            )
            join_completed.set()
            if old_thread.is_alive():
                error = SessionExpiredError(
                    method=method,
                    request_id=request_id,
                    endpoint=self.endpoint,
                    cause=TimeoutError,
                )
                self._set_recovery_terminal(error)
                raise error
        elif old_thread is None:
            join_completed.set()
        if retired_listener is not None:
            self._prune_released_retired_listener(
                retired_listener, close_completed, join_completed
            )
        candidate_session: str | None = None
        candidate_peer: tuple[str, int] | None = None
        committed = False
        try:
            init_body = json.dumps(
                template, ensure_ascii=False, allow_nan=False, separators=(",", ":")
            ).encode("utf-8")
            init_id = template.get("id")
            status, headers, peer_address, raw = self._post_once(
                init_body, None, deadline, "initialize", init_id
            )
            if status < 200 or status >= 300:
                raise SessionExpiredError(
                    method=method,
                    request_id=request_id,
                    endpoint=self.endpoint,
                    status=status,
                )
            content_type = headers.get("content-type", "")
            response_media_type = _media_type(content_type)
            if raw and response_media_type in {"application/json", "text/event-stream"}:
                with self._state_lock:
                    self._response_modes_seen.add(
                        "json" if response_media_type == "application/json" else "sse"
                    )
            response = _parse_http_mcp_payload(
                raw, content_type, max_event_bytes=self.max_event_bytes
            )
            if response is None:
                raise MCPHTTPProtocolError(method="initialize")
            _validate_response_object(response)
            if _request_id_key(response.get("id")) != _request_id_key(init_id):
                raise MCPHTTPProtocolError(method="initialize", request_id=init_id)
            new_session = headers.get("mcp-session-id")
            if "result" not in response or not new_session:
                raise MCPHTTPProtocolError(method="initialize", request_id=init_id)
            candidate_session = new_session
            candidate_peer = peer_address
            if restore_initialized:
                notification = b'{"jsonrpc":"2.0","method":"notifications/initialized"}'
                notify_status, _headers, _peer, _raw = self._post_once(
                    notification,
                    new_session,
                    deadline,
                    "notifications/initialized",
                    None,
                    peer_address_override=peer_address,
                )
                if notify_status < 200 or notify_status >= 300:
                    raise SessionExpiredError(
                        method=method,
                        request_id=request_id,
                        endpoint=self.endpoint,
                        status=notify_status,
                    )
                with self._state_lock:
                    self._initialized_notification_sent = True
            self._commit_recovered_session(
                new_session,
                peer_address,
                template,
                recovery_generation,
                method,
                request_id,
            )
            committed = True
            self._wait_listener_ready(deadline, method, request_id)
        except BackendClosedError:
            raise
        except SessionExpiredError as error:
            self._set_recovery_terminal(error)
            raise
        except Exception as exc:
            with self._state_lock:
                self._raise_if_closed(method, request_id)
            error = SessionExpiredError(
                method=method,
                request_id=request_id,
                endpoint=self.endpoint,
                cause=type(exc),
            )
            self._set_recovery_terminal(error)
            raise error from None
        finally:
            if candidate_session is not None and not committed:
                self._run_bounded_candidate_delete(candidate_session, candidate_peer)

    def _set_recovery_terminal(self, error: SessionExpiredError) -> None:
        with self._condition:
            if self._state in {SessionLifecycle.CLOSING, SessionLifecycle.CLOSED}:
                return
            self._terminal_error = error
            self._recovery_needed_status = None
            self._listener_status = "terminal"
            self._condition.notify_all()

    def _mark_recovery_needed(
        self,
        generation: int,
        stop: threading.Event,
        status: int,
    ) -> None:
        with self._condition:
            if not self._is_current_listener(generation, stop):
                return
            self._state = SessionLifecycle.RECOVERING
            self._recovery_needed_status = status
            self._terminal_error = None
            self._listener_status = "recovery-needed"
            stop.set()
            self._condition.notify_all()

    def _wait_listener_ready(self, deadline: float, method: str, request_id: Any) -> None:
        with self._condition:
            while self._listener_status in {"starting", "reconnecting"}:
                self._raise_if_closed(method, request_id)
                remaining = deadline - self._clock_now()
                if remaining <= 0:
                    raise TimeoutError
                self._condition.wait(remaining)
            if self._terminal_error is not None:
                raise self._terminal_error

    def close(self) -> None:
        close_started = time.monotonic()
        with self._condition:
            if self._state is SessionLifecycle.CLOSED:
                return
            if self._state is SessionLifecycle.CLOSING:
                deadline = self._close_deadline or (
                    close_started + self.listener_join_timeout + self.close_timeout
                )
                while self._state is not SessionLifecycle.CLOSED:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return
                    self._condition.wait(remaining)
                return
            self._state = SessionLifecycle.CLOSING
            self._close_deadline = (
                close_started + self.close_timeout + self.listener_join_timeout
            )
            final_deadline = self._close_deadline
            self._closing_event.set()
            self._listener_generation += 1
            listeners = [
                (self._listener_thread, self._listener_exchange, self._listener_stop),
                *self._retired_listeners,
            ]
            session_id = self._session_id
            session_peer_address = self._session_peer_address
            self._listener_status = "stopping"
            should_delete = session_id is not None and not self._delete_started
            self._delete_started = self._delete_started or should_delete
            for _thread, _exchange, stop in listeners:
                if stop is not None:
                    stop.set()
            self._condition.notify_all()
        try:
            closed_exchanges: set[int] = set()
            for _thread, exchange, _stop in listeners:
                if exchange is None or id(exchange) in closed_exchanges:
                    continue
                closed_exchanges.add(id(exchange))
                self._start_cleanup_worker(
                    "listener-close",
                    exchange.close,
                    error_stage="listener_exchange",
                )
            if should_delete:
                self._run_bounded_delete(
                    session_id,
                    session_peer_address,
                    absolute_deadline=min(
                        final_deadline, close_started + self.close_timeout
                    ),
                )
            adapter_worker = self._start_cleanup_worker(
                "adapter-close",
                self._adapter.close,
                error_stage="adapter",
            )
            joined_threads: set[int] = set()
            for thread, _exchange, _stop in listeners:
                if (
                    thread is None
                    or thread is threading.current_thread()
                    or id(thread) in joined_threads
                ):
                    continue
                joined_threads.add(id(thread))
                try:
                    thread.join(max(0.0, final_deadline - time.monotonic()))
                except Exception:
                    self._record_close_error("listener_join")
            with self._state_lock:
                cleanup_workers = list(self._cleanup_workers)
            if adapter_worker not in cleanup_workers:
                cleanup_workers.append(adapter_worker)
            for worker in cleanup_workers:
                if worker is threading.current_thread() or worker.ident is None:
                    continue
                try:
                    worker.join(max(0.0, final_deadline - time.monotonic()))
                except Exception:
                    self._record_close_error("cleanup_join")
        finally:
            listener_alive = any(
                thread is not None and thread.is_alive()
                for thread, _exchange, _stop in listeners
            )
            if listener_alive:
                self._record_close_error("listener_join_timeout")
            with self._condition:
                self._listener_alive_after_close = listener_alive
                self._session_id = None
                self._session_peer_address = None
                self._event_queue.clear()
                self._pending_ids.clear()
                self._terminal_error = None
                self._recovery_needed_status = None
                self._last_event_id = None
                self._last_dispatched_event_id = None
                self._sse_retry_seconds = None
                self._initialize_template = None
                self._initialized_notification_sent = False
                self._listener_exchange = None
                self._listener_thread = None
                self._listener_stop = None
                self._retired_listeners.clear()
                self._listener_status = "closed"
                self._state = SessionLifecycle.CLOSED
                self._close_completed = True
                self._condition.notify_all()

    def _start_cleanup_worker(
        self,
        label: str,
        operation: Callable[[], None],
        *,
        error_stage: str,
    ) -> threading.Thread:
        def run() -> None:
            try:
                operation()
            except Exception:
                self._record_close_error(error_stage)
            finally:
                with self._state_lock:
                    self._cleanup_workers.discard(threading.current_thread())

        worker = threading.Thread(
            target=run,
            name=f"traceguard-mcp-http-{label}",
            daemon=True,
        )
        with self._state_lock:
            self._cleanup_workers.add(worker)
            self._owned_threads.add(worker)
        try:
            worker.start()
        except Exception:
            with self._state_lock:
                self._cleanup_workers.discard(worker)
            worker._target = None
            worker._args = ()
            worker._kwargs = {}
            self._record_close_error(error_stage)
        return worker

    def _prune_released_retired_listener(
        self,
        retired: tuple[
            threading.Thread | None,
            HTTPExchange | None,
            threading.Event | None,
        ],
        close_completed: threading.Event,
        join_completed: threading.Event,
    ) -> None:
        if not close_completed.is_set() or not join_completed.is_set():
            return
        thread = retired[0]
        if thread is not None and thread.is_alive():
            return
        with self._condition:
            for index, candidate in enumerate(self._retired_listeners):
                if candidate is retired:
                    del self._retired_listeners[index]
                    self._condition.notify_all()
                    return

    def _post_headers(self, session_id: str | None) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": self.protocol_version,
        }
        if session_id is not None:
            headers["Mcp-Session-Id"] = session_id
        headers = self._authenticated_headers(headers, method="POST")
        with self._state_lock:
            self._last_request_headers = {
                key.lower(): value
                for key, value in headers.items()
                if key.lower() != "authorization"
            }
        return headers

    def _authenticated_headers(
        self,
        headers: Mapping[str, str],
        *,
        method: str,
        request_id: Any = None,
    ) -> dict[str, str]:
        result = dict(headers)
        provider = self._bearer_token_provider
        if provider is None:
            return result
        try:
            token = provider()
            if (
                type(token) is not str
                or not token
                or token != token.strip()
                or any(char in token for char in "\r\n\x00")
            ):
                raise ValueError("invalid bearer token")
        except Exception as exc:
            raise MCPHTTPProtocolError(
                method=method,
                request_id=request_id,
                endpoint=self.endpoint,
                cause=type(exc),
            ) from None
        result["Authorization"] = f"Bearer {token}"
        return result

    def _replace_session(
        self,
        new_session: str,
        *,
        initialize_template: dict[str, Any] | None = None,
        peer_address: tuple[str, int] | None = None,
        method: str = "POST",
        request_id: Any = None,
        deadline: float | None = None,
    ) -> None:
        retired_listener = None
        if type(new_session) is not str or not new_session:
            raise MCPHTTPProtocolError()
        if (
            type(peer_address) is not tuple
            or len(peer_address) != 2
            or type(peer_address[0]) is not str
            or type(peer_address[1]) is not int
            or not 1 <= peer_address[1] <= 65_535
        ):
            raise MCPHTTPProtocolError(method=method, request_id=request_id)
        try:
            peer_address = (ipaddress.ip_address(peer_address[0]).compressed, peer_address[1])
        except ValueError:
            raise MCPHTTPProtocolError(method=method, request_id=request_id) from None
        with self._condition:
            self._raise_if_closed(method, request_id)
            if self._session_id == new_session and self._listener_thread is not None:
                self._session_header_observed = True
                if initialize_template is not None:
                    self._initialize_template = initialize_template
                    self._state = SessionLifecycle.ACTIVE
                return
            self._raise_if_queue_cannot_rotate()
            old_stop = self._listener_stop
            old_exchange = self._listener_exchange
            old_thread = self._listener_thread
            self._listener_generation += 1
            generation = self._listener_generation
            self._terminal_error = None
            self._recovery_needed_status = None
            self._last_event_id = None
            self._last_dispatched_event_id = None
            self._sse_retry_seconds = None
            if old_stop is not None:
                old_stop.set()
            if old_thread is not None or old_exchange is not None or old_stop is not None:
                retired_listener = (old_thread, old_exchange, old_stop)
                self._retired_listeners.append(retired_listener)
            self._condition.notify_all()
        cleanup_deadline = (
            deadline if deadline is not None else self._clock_now() + self.listener_join_timeout
        )
        close_completed = threading.Event()
        join_completed = threading.Event()
        if old_exchange is None:
            close_completed.set()
        if old_exchange is not None:
            def close_retired_exchange() -> None:
                old_exchange.close()
                close_completed.set()
                if retired_listener is not None:
                    self._prune_released_retired_listener(
                        retired_listener, close_completed, join_completed
                    )

            self._start_cleanup_worker(
                "rotation-listener-close",
                close_retired_exchange,
                error_stage="listener_cleanup",
            )
        if old_thread is not None and old_thread is not threading.current_thread():
            try:
                old_thread.join(
                    min(
                        self.listener_join_timeout,
                        max(0.0, cleanup_deadline - self._clock_now()),
                    )
                )
                join_completed.set()
            except Exception:
                self._record_close_error("listener_cleanup")
            if old_thread.is_alive():
                with self._condition:
                    self._raise_if_closed(method, request_id)
                    error = MCPHTTPProtocolError(
                        method="GET",
                        endpoint=self.endpoint,
                        cause=TimeoutError,
                    )
                    self._terminal_error = error
                    self._listener_status = "terminal"
                    self._condition.notify_all()
                raise error
        elif old_thread is None:
            join_completed.set()
        if retired_listener is not None:
            self._prune_released_retired_listener(
                retired_listener, close_completed, join_completed
            )
        if self._clock_now() >= cleanup_deadline:
            with self._condition:
                error = MCPHTTPProtocolError(
                    method="GET", endpoint=self.endpoint, cause=TimeoutError
                )
                self._terminal_error = error
                self._listener_status = "terminal"
                self._condition.notify_all()
            raise error
        stop = threading.Event()
        thread = threading.Thread(
            target=self._listen,
            args=(generation, new_session, peer_address, stop),
            name=f"traceguard-mcp-http-{generation}",
            daemon=True,
        )
        with self._condition:
            self._raise_if_closed(method, request_id)
            self._owned_threads.add(thread)
            self._session_id = new_session
            self._session_peer_address = peer_address
            if initialize_template is not None:
                self._initialize_template = initialize_template
                self._state = SessionLifecycle.ACTIVE
            self._listener_stop = stop
            self._listener_thread = thread
            self._listener_exchange = None
            self._listener_status = "starting"
            self._listener_alive_after_close = False
            try:
                thread.start()
            except Exception as exc:
                stop.set()
                self._listener_thread = thread if thread.is_alive() else None
                error = MCPHTTPProtocolError(
                    method="GET",
                    endpoint=self.endpoint,
                    cause=type(exc),
                )
                self._terminal_error = error
                self._listener_status = "terminal"
                self._condition.notify_all()
                raise error
            self._listener_started = True
            self._session_header_observed = True

    def _commit_recovered_session(
        self,
        new_session: str,
        peer_address: tuple[str, int] | None,
        initialize_template: dict[str, Any],
        recovery_generation: int,
        method: str,
        request_id: Any,
    ) -> None:
        if type(new_session) is not str or not new_session:
            raise MCPHTTPProtocolError(method=method, request_id=request_id)
        if (
            type(peer_address) is not tuple
            or len(peer_address) != 2
            or type(peer_address[0]) is not str
            or type(peer_address[1]) is not int
            or not 1 <= peer_address[1] <= 65_535
        ):
            raise MCPHTTPProtocolError(method=method, request_id=request_id)
        try:
            peer_address = (ipaddress.ip_address(peer_address[0]).compressed, peer_address[1])
        except ValueError:
            raise MCPHTTPProtocolError(method=method, request_id=request_id) from None
        generation = recovery_generation + 1
        stop = threading.Event()
        thread = threading.Thread(
            target=self._listen,
            args=(generation, new_session, peer_address, stop),
            name=f"traceguard-mcp-http-{generation}",
            daemon=True,
        )
        with self._condition:
            self._raise_if_closed(method, request_id)
            self._raise_if_queue_cannot_rotate()
            if (
                self._state is not SessionLifecycle.RECOVERING
                or self._listener_generation != recovery_generation
                or self._session_id is not None
                or self._listener_thread is not None
            ):
                raise MCPHTTPProtocolError(method=method, request_id=request_id)
            self._owned_threads.add(thread)
            self._listener_generation = generation
            self._terminal_error = None
            self._recovery_needed_status = None
            self._last_event_id = None
            self._last_dispatched_event_id = None
            self._sse_retry_seconds = None
            self._session_id = new_session
            self._session_peer_address = peer_address
            self._initialize_template = initialize_template
            self._state = SessionLifecycle.ACTIVE
            self._listener_stop = stop
            self._listener_thread = thread
            self._listener_exchange = None
            self._listener_status = "starting"
            self._listener_alive_after_close = False
            try:
                thread.start()
            except Exception as exc:
                stop.set()
                self._session_id = None
                self._session_peer_address = None
                self._state = SessionLifecycle.RECOVERING
                self._listener_stop = None
                self._listener_thread = thread if thread.is_alive() else None
                error = MCPHTTPProtocolError(
                    method="GET", endpoint=self.endpoint, cause=type(exc)
                )
                self._terminal_error = error
                self._listener_status = "terminal"
                self._condition.notify_all()
                raise error
            self._listener_started = True
            self._session_header_observed = True
            self._condition.notify_all()

    def _listen(
        self,
        generation: int,
        session_id: str,
        peer_address: tuple[str, int],
        stop: threading.Event,
    ) -> None:
        attempts = 0
        while not stop.is_set():
            if attempts:
                with self._state_lock:
                    if not self._is_current_listener(generation, stop):
                        return
                    self._retry_count += 1
            attempts += 1
            exchange: HTTPExchange | None = None
            retry_after: str | None = None
            retry_error: MCPHTTPError | None = None
            try:
                headers = {
                    "Accept": "text/event-stream",
                    "MCP-Protocol-Version": self.protocol_version,
                    "Mcp-Session-Id": session_id,
                }
                with self._state_lock:
                    if self._last_event_id is not None:
                        headers["Last-Event-ID"] = self._last_event_id
                exchange = self._open_control(
                    "GET",
                    headers=headers,
                    body=None,
                    timeout=self.timeout,
                    cancel_event=stop,
                    absolute_deadline=time.monotonic() + self.timeout,
                    resolved_address=peer_address,
                )
                response_headers = _safe_headers(exchange.headers)
                retry_after = response_headers.get("retry-after")
                with self._state_lock:
                    if not self._is_current_listener(generation, stop):
                        exchange.close()
                        return
                    self._listener_exchange = exchange
                    self._listener_status = "listening"
                    self._condition.notify_all()
                status = int(exchange.status)
                if status in {405, 501}:
                    with self._condition:
                        if self._is_current_listener(generation, stop):
                            self._listener_status = "unsupported"
                            self._condition.notify_all()
                    return
                if status in {404, 410}:
                    self._mark_recovery_needed(generation, stop, status)
                    return
                if status < 200 or status >= 300:
                    error = MCPHTTPError(method="GET", endpoint=self.endpoint, status=status)
                    if status not in _RETRYABLE_HTTP_STATUSES:
                        raise error
                    retry_error = error
                else:
                    if _media_type(exchange.headers.get("content-type", "")) != "text/event-stream":
                        raise MCPHTTPProtocolError(method="GET", endpoint=self.endpoint)
                    parser = IncrementalSSEParser(max_event_bytes=self.max_event_bytes)
                    for chunk in exchange.iter_bytes():
                        if stop.is_set():
                            return
                        for event in parser.feed(chunk):
                            self._publish_event(generation, stop, event)
                    for event in parser.finalize():
                        self._publish_event(generation, stop, event)
                    if not stop.is_set():
                        retry_error = MCPHTTPProtocolError(method="GET", endpoint=self.endpoint)
            except AdapterRequestError as exc:
                retry_error = exc
            except MCPHTTPError as exc:
                self._set_terminal(generation, stop, exc)
                return
            except Exception as exc:
                retry_error = MCPHTTPProtocolError(
                    method="GET", endpoint=self.endpoint, cause=type(exc)
                )
            finally:
                if exchange is not None:
                    try:
                        exchange.close()
                    except Exception as exc:
                        self._record_close_error("listener_cleanup")
                        if retry_error is None and not stop.is_set():
                            retry_error = MCPHTTPProtocolError(
                                method="GET", endpoint=self.endpoint, cause=type(exc)
                            )
                with self._condition:
                    if self._is_current_listener(generation, stop):
                        self._listener_exchange = None
                        self._condition.notify_all()
            if stop.is_set():
                break
            if attempts > self.max_retries:
                self._set_terminal(
                    generation,
                    stop,
                    RetryBudgetExceeded(
                        method="GET",
                        endpoint=self.endpoint,
                        attempts=attempts,
                        status=retry_error.status if retry_error is not None else None,
                    ),
                )
                return
            try:
                delay = self._retry_delay(attempts, retry_after)
                with self._condition:
                    if self._is_current_listener(generation, stop):
                        self._listener_status = "reconnecting"
                        self._condition.notify_all()
                if delay:
                    if self._sleeper is time.sleep:
                        stop.wait(delay)
                    else:
                        self._sleeper(delay)
            except Exception as exc:
                self._set_terminal(
                    generation,
                    stop,
                    RetryBudgetExceeded(
                        method="GET",
                        endpoint=self.endpoint,
                        attempts=attempts,
                        cause=type(exc),
                    ),
                )
                return
        with self._condition:
            if self._is_current_listener(generation, stop):
                self._listener_exchange = None
                if self._listener_status not in {"closed", "terminal", "unsupported"}:
                    self._listener_status = "stopped"
                self._condition.notify_all()

    def _publish_event(
        self,
        generation: int,
        stop: threading.Event,
        event: SSEEvent,
    ) -> None:
        with self._condition:
            if not self._is_current_listener(generation, stop):
                return
            if event.retry_ms is not None:
                self._sse_retry_seconds = min(
                    _MAX_RETRY_DELAY_SECONDS, max(0.0, event.retry_ms / 1000.0)
                )
        if is_keepalive(event):
            with self._condition:
                if not self._is_current_listener(generation, stop) or stop.is_set():
                    return
                if len(self._event_queue) >= self.event_queue_capacity:
                    self._dropped_keepalives += 1
                if event.id is not None:
                    self._last_event_id = event.id or None
                    if event.id == "":
                        self._last_dispatched_event_id = None
            return
        with self._condition:
            if event.id is not None and event.id == self._last_dispatched_event_id:
                return
        payload = json_rpc_from_event(event)
        key = _stream_response_key(payload)
        enqueue_deadline = time.monotonic() + self.event_enqueue_timeout
        with self._condition:
            if key is not None and key not in self._pending_ids:
                error = MCPHTTPProtocolError(method="GET", endpoint=self.endpoint)
                self._terminal_error = error
                self._listener_status = "terminal"
                exchange = self._listener_exchange
                if exchange is not None:
                    self._start_cleanup_worker(
                        "unknown-response-listener-close",
                        exchange.close,
                        error_stage="listener_exchange",
                    )
                stop.set()
                self._condition.notify_all()
                return
            while len(self._event_queue) >= self.event_queue_capacity:
                if not self._is_current_listener(generation, stop) or stop.is_set():
                    return
                remaining = enqueue_deadline - time.monotonic()
                if remaining <= 0:
                    if not isinstance(self._terminal_error, EventQueueOverflow):
                        self._business_overflows += 1
                        self._terminal_error = EventQueueOverflow(
                            method="GET",
                            endpoint=self.endpoint,
                            queue_limit=self.event_queue_capacity,
                        )
                        self._listener_status = "terminal"
                        exchange = self._listener_exchange
                        if exchange is not None:
                            self._start_cleanup_worker(
                                "overflow-listener-close",
                                exchange.close,
                                error_stage="listener_exchange",
                            )
                    stop.set()
                    self._condition.notify_all()
                    return
                self._condition.wait(remaining)
            if not self._is_current_listener(generation, stop) or stop.is_set():
                return
            self._response_modes_seen.add("sse")
            self._event_queue.append((generation, key, payload))
            if event.id is not None:
                self._last_dispatched_event_id = event.id
                self._last_event_id = event.id or None
            self._condition.notify_all()

    def _wait_for_response(
        self,
        key: tuple[str, object],
        deadline: float,
        method: str,
        request_id: Any,
    ) -> dict[str, Any]:
        with self._condition:
            while True:
                self._raise_if_closed(method, request_id)
                if self._terminal_error is not None:
                    raise self._terminal_error
                for index, (generation, response_key, response) in enumerate(self._event_queue):
                    if generation == self._listener_generation and response_key == key:
                        del self._event_queue[index]
                        self._condition.notify_all()
                        return response
                if self._recovery_needed_status is not None:
                    raise _ListenerSessionExpired(self._recovery_needed_status)
                remaining = deadline - self._clock_now()
                if remaining <= 0:
                    raise TimeoutError("timed out waiting for MCP HTTP response")
                self._condition.wait(remaining)

    def _set_terminal(
        self,
        generation: int,
        stop: threading.Event,
        error: MCPHTTPError,
    ) -> None:
        with self._condition:
            if not self._is_current_listener(generation, stop):
                return
            self._terminal_error = error
            self._listener_status = "terminal"
            self._condition.notify_all()

    def _raise_if_unavailable(self, method: str, request_id: Any) -> None:
        self._raise_if_closed(method, request_id)
        if self._terminal_error is not None:
            raise self._terminal_error

    def _raise_if_queue_cannot_rotate(self) -> None:
        if isinstance(self._terminal_error, EventQueueOverflow):
            raise self._terminal_error
        if not self._event_queue:
            return
        error = EventQueueOverflow(
            method="GET",
            endpoint=self.endpoint,
            queue_limit=self.event_queue_capacity,
        )
        self._business_overflows += 1
        self._terminal_error = error
        self._listener_status = "terminal"
        if self._listener_stop is not None:
            self._listener_stop.set()
        if self._listener_exchange is not None:
            self._start_cleanup_worker(
                "overflow-listener-close",
                self._listener_exchange.close,
                error_stage="listener_exchange",
            )
        self._condition.notify_all()
        raise error

    def _raise_if_closed(self, method: str, request_id: Any) -> None:
        if self._state in {SessionLifecycle.CLOSING, SessionLifecycle.CLOSED}:
            raise BackendClosedError(method=method, request_id=request_id, endpoint=self.endpoint)

    def _is_current_listener(self, generation: int, stop: threading.Event) -> bool:
        return generation == self._listener_generation and stop is self._listener_stop

    def _record_close_error(self, stage: str, *, status: int | None = None) -> None:
        with self._state_lock:
            self._close_errors.add(stage)
            if status is not None:
                self._close_statuses[stage] = status

    def _record_session_delete_evidence(
        self, *, attempted: bool = False, completed: bool = False
    ) -> None:
        with self._state_lock:
            self._session_delete_attempted = self._session_delete_attempted or attempted
            self._session_delete_completed = self._session_delete_completed or completed

    def _clock_now(self) -> float:
        try:
            value = float(self._monotonic())
        except Exception:
            return time.monotonic()
        return value if math.isfinite(value) else time.monotonic()

    def _remaining(self, deadline: float, method: str, request_id: Any) -> float:
        remaining = deadline - self._clock_now()
        if remaining <= 0:
            raise TimeoutError(f"timed out before {method or 'request'}")
        return remaining

    def _delete_session(
        self,
        session_id: str,
        cancel_event: threading.Event,
        absolute_deadline: float,
        peer_address: tuple[str, int] | None,
    ) -> None:
        self._record_session_delete_evidence(attempted=True)
        exchange = self._open_control(
            "DELETE",
            headers={
                "MCP-Protocol-Version": self.protocol_version,
                "Mcp-Session-Id": session_id,
            },
            body=None,
            timeout=self.close_timeout,
            cancel_event=cancel_event,
            absolute_deadline=absolute_deadline,
            resolved_address=peer_address,
        )
        error: Exception | None = None
        try:
            status = int(exchange.status)
            if status < 200 or status >= 300:
                error = MCPHTTPError(
                    method="DELETE",
                    endpoint=self.endpoint,
                    status=status,
                )
        except Exception as exc:
            error = exc
        try:
            exchange.close()
        except Exception as exc:
            if error is None:
                error = exc
        if error is not None:
            raise error

    def _run_bounded_delete(
        self,
        session_id: str,
        peer_address: tuple[str, int] | None,
        *,
        absolute_deadline: float | None = None,
    ) -> None:
        cancel_event = threading.Event()
        deadline = absolute_deadline or (time.monotonic() + self.close_timeout)
        delete_succeeded_at: list[float] = []

        def delete() -> None:
            try:
                self._delete_session(
                    session_id,
                    cancel_event,
                    deadline,
                    peer_address,
                )
            except MCPHTTPError as error:
                if time.monotonic() >= deadline and error.status is None:
                    self._record_close_error("delete_timeout")
                else:
                    self._record_close_error("delete", status=error.status)
            except Exception:
                self._record_close_error("delete")
            else:
                delete_succeeded_at.append(time.monotonic())

        worker = self._start_cleanup_worker(
            "delete",
            delete,
            error_stage="delete",
        )
        if worker.ident is not None:
            worker.join(max(0.0, deadline - time.monotonic()))
        if worker.is_alive():
            cancel_event.set()
            self._record_close_error("delete_timeout")
            return
        if delete_succeeded_at and delete_succeeded_at[0] < deadline:
            self._record_session_delete_evidence(completed=True)

    def _run_bounded_candidate_delete(
        self,
        session_id: str,
        peer_address: tuple[str, int] | None,
    ) -> None:
        with self._state_lock:
            closed = self._state in {SessionLifecycle.CLOSING, SessionLifecycle.CLOSED}
            adapter_name = self._adapter.name
        if not closed:
            self._run_bounded_delete(session_id, peer_address)
            return
        adapter = None
        exchange = None
        cancel_event = threading.Event()
        absolute_deadline = time.monotonic() + self.close_timeout
        delete_succeeded = False
        delete_failed = False
        self._record_session_delete_evidence(attempted=True)
        try:
            adapter = build_http_adapter(adapter_name)
            exchange = adapter.open_control(
                "DELETE",
                self.endpoint,
                headers=self._authenticated_headers(
                    {
                        "MCP-Protocol-Version": self.protocol_version,
                        "Mcp-Session-Id": session_id,
                    },
                    method="DELETE",
                ),
                body=None,
                timeout=self.close_timeout,
                cancel_event=cancel_event,
                absolute_deadline=absolute_deadline,
                resolved_address=peer_address,
            )
            status = int(exchange.status)
            if not 200 <= status < 300:
                delete_failed = True
                self._record_close_error("delete", status=status)
            else:
                delete_succeeded = True
        except Exception:
            delete_failed = True
            self._record_close_error("delete")
        finally:
            if exchange is not None:
                try:
                    exchange.close()
                except Exception:
                    delete_failed = True
                    self._record_close_error("delete")
            if adapter is not None:
                try:
                    adapter.close()
                except Exception:
                    delete_failed = True
                    self._record_close_error("delete")
        if delete_succeeded and not delete_failed:
            if time.monotonic() < absolute_deadline:
                self._record_session_delete_evidence(completed=True)
            else:
                self._record_close_error("delete_timeout")

    def _open_control(
        self,
        method: str,
        *,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
        cancel_event: threading.Event,
        absolute_deadline: float,
        resolved_address: tuple[str, int] | None,
    ) -> HTTPExchange:
        if (
            type(resolved_address) is not tuple
            or len(resolved_address) != 2
            or type(resolved_address[0]) is not str
            or type(resolved_address[1]) is not int
        ):
            raise MCPHTTPProtocolError(method=method, endpoint=self.endpoint)
        authenticated_headers = self._authenticated_headers(headers, method=method)
        open_control = getattr(self._adapter, "open_control", None)
        if callable(open_control):
            return open_control(
                method,
                self.endpoint,
                headers=authenticated_headers,
                body=body,
                timeout=timeout,
                cancel_event=cancel_event,
                absolute_deadline=absolute_deadline,
                resolved_address=resolved_address,
            )
        return self._adapter.open(
            method,
            self.endpoint,
            headers=authenticated_headers,
            body=body,
            timeout=timeout,
        )


def build_http_proxy(
    *,
    endpoint: str,
    guard: MCPGuardProxy,
    user_request: str,
    mcp_server: str,
    timeout: float = 10.0,
) -> MCPStdioProxy:
    return MCPStdioProxy(
        guard=guard,
        backend=StreamableHTTPBackend(endpoint, timeout=timeout),
        user_request=user_request,
        mcp_server=mcp_server,
    )


def _parse_http_mcp_payload(
    raw: bytes,
    content_type: str,
    *,
    max_event_bytes: int = 1_048_576,
) -> dict[str, Any] | None:
    if "text/event-stream" in content_type.lower():
        payloads = _sse_json_payloads_bytes(raw, max_event_bytes=max_event_bytes)
        if not payloads:
            return None
        payload = _select_json_rpc_payload(payloads)
    else:
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise MCPHTTPProtocolError(cause=type(exc)) from None
        payload = json_rpc_from_event(SSEEvent(data=text))
    if not isinstance(payload, dict):
        raise MCPHTTPProtocolError()
    return payload


def _first_sse_json_payload(text: str) -> str | None:
    payloads = _sse_json_payloads(text)
    return payloads[0] if payloads else None


def _sse_json_payloads(text: str) -> list[str]:
    if type(text) is not str:
        raise TypeError("text must be a string")
    try:
        raw = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise MCPHTTPProtocolError(cause=type(exc)) from None
    return _sse_json_payloads_bytes(raw)


def _sse_json_payloads_bytes(
    raw: bytes,
    *,
    dispatch_trailing: bool = True,
    max_event_bytes: int = 1_048_576,
) -> list[str]:
    parser = IncrementalSSEParser(max_event_bytes=max_event_bytes)
    events = parser.feed(raw)
    if dispatch_trailing:
        events.extend(parser.feed(b"\n\n"))
    events.extend(parser.finalize())
    return [event.data for event in events if not is_keepalive(event)]


def _select_json_rpc_payload(payloads: list[str]) -> dict[str, Any]:
    first_payload: dict[str, Any] | None = None
    for raw_payload in payloads:
        payload = json_rpc_from_event(SSEEvent(data=raw_payload))
        first_payload = first_payload or payload
        if payload.get("jsonrpc") == "2.0" or "result" in payload or "error" in payload:
            return payload
    if first_payload is None:
        raise MCPHTTPProtocolError()
    return first_payload


def _prepare_json_rpc_request(
    request: Mapping[str, Any],
) -> tuple[dict[str, Any], bytes, str, Any, bool]:
    if not isinstance(request, Mapping) or isinstance(request, (str, bytes, bytearray)):
        raise TypeError("request must be a mapping")
    safe_request = dict(request)
    if safe_request.get("jsonrpc") != "2.0":
        raise MCPHTTPProtocolError()
    method = safe_request.get("method")
    if type(method) is not str or not method:
        raise MCPHTTPProtocolError()
    has_id = "id" in safe_request
    request_id = safe_request.get("id")
    if has_id and not _valid_json_rpc_id(request_id):
        raise MCPHTTPProtocolError(method=method)
    params = safe_request.get("params")
    if "params" in safe_request and not isinstance(params, (Mapping, list)):
        raise MCPHTTPProtocolError(method=method, request_id=request_id)
    try:
        body = json.dumps(
            safe_request,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise MCPHTTPProtocolError(method=method, request_id=request_id, cause=type(exc)) from None
    return safe_request, body, method, request_id, has_id


def _validate_response_object(payload: dict[str, Any]) -> None:
    if payload.get("jsonrpc") != "2.0" or "method" in payload:
        raise MCPHTTPProtocolError()
    if "id" not in payload or not _valid_json_rpc_id(payload.get("id")):
        raise MCPHTTPProtocolError()
    if ("result" in payload) == ("error" in payload):
        raise MCPHTTPProtocolError(request_id=payload.get("id"))


def _stream_response_key(payload: dict[str, Any]) -> tuple[str, object] | None:
    """Validate a stream event and return its response owner, if it has one."""
    if not payload or payload.get("jsonrpc") != "2.0":
        return None
    if "method" in payload:
        method = payload.get("method")
        if type(method) is not str or not method:
            raise MCPHTTPProtocolError(method="GET")
        if "id" in payload and not _valid_json_rpc_id(payload.get("id")):
            raise MCPHTTPProtocolError(method="GET")
        params = payload.get("params")
        if "params" in payload and not isinstance(params, (Mapping, list)):
            raise MCPHTTPProtocolError(method="GET")
        return None
    if any(field in payload for field in ("id", "result", "error")):
        _validate_response_object(payload)
        return _request_id_key(payload["id"])
    return None


def _valid_json_rpc_id(value: Any) -> bool:
    if type(value) is str:
        return True
    if type(value) is int:
        return -_MAX_SAFE_JSON_INTEGER <= value <= _MAX_SAFE_JSON_INTEGER
    if type(value) is float:
        return math.isfinite(value) and abs(value) <= _MAX_SAFE_JSON_INTEGER
    return False


def _request_id_key(value: Any) -> tuple[str, object]:
    if not _valid_json_rpc_id(value):
        raise MCPHTTPProtocolError()
    return (type(value).__name__, value)


def _read_exchange(exchange: HTTPExchange, limit: int) -> bytes:
    chunks: list[bytes] = []
    size = 0
    for chunk in exchange.iter_bytes():
        size += len(chunk)
        if size > limit:
            raise MCPHTTPProtocolError()
        chunks.append(chunk)
    return b"".join(chunks)


def _safe_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {
        str(key).lower(): str(value)
        for key, value in headers.items()
        if str(key).lower() in _PROTOCOL_RESPONSE_HEADERS
    }


def _media_type(content_type: str) -> str:
    if type(content_type) is not str:
        return ""
    return content_type.partition(";")[0].strip().lower()


def _positive_int(name: str, value: Any) -> int:
    if type(value) is not int:
        raise TypeError(f"{name} must be an integer")
    if value <= 0:
        raise ValueError(f"{name} must be positive")
    return value


def _bounded_int(name: str, value: Any, *, minimum: int, maximum: int) -> int:
    if type(value) is not int:
        raise TypeError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} is outside the supported range")
    return value


def _positive_number(name: str, value: Any) -> float:
    if type(value) not in {int, float}:
        raise TypeError(f"{name} must be a number")
    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise ValueError(f"{name} must be positive and finite")
    return result


def _nonnegative_number(name: str, value: Any) -> float:
    if type(value) not in {int, float}:
        raise TypeError(f"{name} must be a number")
    result = float(value)
    if not math.isfinite(result) or result < 0:
        raise ValueError(f"{name} must be nonnegative and finite")
    return result


def _parse_retry_after(value: str | None, wall_now: float) -> float | None:
    if type(value) is not str or not value.strip():
        return None
    stripped = value.strip()
    try:
        numeric = float(stripped)
    except (ValueError, OverflowError):
        numeric = None
    if numeric is not None:
        if not math.isfinite(numeric) or numeric < 0:
            return None
        return min(numeric, _MAX_RETRY_DELAY_SECONDS)
    try:
        parsed = parsedate_to_datetime(stripped)
        offset = parsed.utcoffset()
        if parsed.tzinfo is None or offset is None or offset.total_seconds() != 0:
            return None
        timestamp = parsed.timestamp()
    except (TypeError, ValueError, OverflowError, OSError):
        return None
    if not math.isfinite(timestamp) or not math.isfinite(wall_now):
        return None
    return min(_MAX_RETRY_DELAY_SECONDS, max(0.0, timestamp - wall_now))
