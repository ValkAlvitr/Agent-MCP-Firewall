from __future__ import annotations

import gc
import json
import os
import threading
import time
import unittest
import weakref
from unittest.mock import patch

from demo.mock_resilient_http_mcp_server import ResilientHTTPTestServer
from traceguard.mcp_http import StreamableHTTPBackend, _parse_http_mcp_payload, _parse_retry_after
from traceguard.mcp_http_sse import SSEEvent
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
)


class _FakeExchange:
    delivery_state = None

    def __init__(
        self,
        status: int,
        headers: dict[str, str],
        chunks: list[bytes] | None = None,
        *,
        block: bool = False,
        close_error: bool = False,
        read_error: bool = False,
        peer_address: tuple[str, int] | None = ("127.0.0.1", 1),
    ) -> None:
        self.status = status
        self.headers = headers
        self._chunks = chunks or []
        self._block = block
        self._close_error = close_error
        self._read_error = read_error
        self._closed = threading.Event()
        self.read_count = 0
        self.peer_address = peer_address

    def iter_bytes(self):
        self.read_count += 1
        if self._block:
            self._closed.wait(2)
            return
        if self._read_error:
            raise RuntimeError("sensitive delete body")
        yield from self._chunks

    def close(self) -> None:
        self._closed.set()
        if self._close_error:
            raise RuntimeError("sensitive exchange close")


class _ScriptedRetryAdapter:
    name = "fake"

    def __init__(self, outcomes) -> None:
        self.outcomes = list(outcomes)
        self.open_calls = []

    def open(self, method, _endpoint, *, headers, body, timeout):
        self.open_calls.append((method, dict(headers), body, timeout))
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def close(self) -> None:
        return


class _StallingCleanupAdapter(_ScriptedRetryAdapter):
    def __init__(self) -> None:
        super().__init__([])
        self.delete_started = threading.Event()
        self.close_started = threading.Event()
        self.release = threading.Event()
        self.delete_calls = 0
        self.close_calls = 0

    def open_control(self, method, _endpoint, **_kwargs):
        if method == "DELETE":
            self.delete_calls += 1
            self.delete_started.set()
            self.release.wait(2)
            return _FakeExchange(204, {})
        raise AssertionError(method)

    def close(self) -> None:
        self.close_calls += 1
        self.close_started.set()
        self.release.wait(2)


class _BlockingRecoveryAdapter:
    name = "fake"

    def __init__(self) -> None:
        self.post_calls = 0
        self.recovery_started = threading.Event()
        self.closed = threading.Event()

    def open(self, method, _endpoint, *, headers, body, timeout):
        del headers, body, timeout
        if method == "GET":
            return _FakeExchange(405, {})
        self.post_calls += 1
        if self.post_calls == 1:
            return _FakeExchange(
                200,
                {"content-type": "application/json", "mcp-session-id": "session-old"},
                [b'{"jsonrpc":"2.0","id":1,"result":{}}'],
            )
        if self.post_calls == 2:
            return _FakeExchange(410, {})
        self.recovery_started.set()
        self.closed.wait(2)
        raise AdapterRequestError(
            method="POST",
            endpoint="http://safe.invalid/mcp",
            delivery_state=DeliveryState.UNKNOWN,
            cause=ConnectionResetError,
        )

    def close(self) -> None:
        self.closed.set()


class _RecoveryCleanupAdapter:
    name = "fake"

    def __init__(self, *, stubborn: bool = False) -> None:
        self.post_calls = 0
        self.listener = _FakeExchange(200, {"content-type": "text/event-stream"}, block=True)
        if stubborn:
            self.listener.close = lambda: (_ for _ in ()).throw(RuntimeError("sensitive close"))

    def open(self, method, _endpoint, *, headers, body, timeout):
        del body, timeout
        if method == "GET":
            if headers.get("Mcp-Session-Id") == "session-old":
                return self.listener
            return _FakeExchange(405, {})
        if method == "DELETE":
            return _FakeExchange(204, {})
        self.post_calls += 1
        if self.post_calls == 1:
            return _FakeExchange(
                200,
                {"content-type": "application/json", "mcp-session-id": "session-old"},
                [b'{"jsonrpc":"2.0","id":1,"result":{}}'],
            )
        if self.post_calls == 2:
            return _FakeExchange(410, {})
        if self.post_calls == 3:
            return _FakeExchange(
                200,
                {"content-type": "application/json", "mcp-session-id": "session-new"},
                [b'{"jsonrpc":"2.0","id":1,"result":{}}'],
            )
        return _FakeExchange(
            200,
            {"content-type": "application/json", "mcp-session-id": "session-new"},
            [b'{"jsonrpc":"2.0","id":2,"result":{}}'],
        )

    def close(self) -> None:
        self.listener._closed.set()


class _FakeClock:
    def __init__(self, now: float = 0.0) -> None:
        self.now = now
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, delay: float) -> None:
        self.sleeps.append(delay)
        self.now += delay


class _FailingCloseAdapter:
    name = "fake"

    def __init__(self) -> None:
        self.close_calls = 0
        self.delete_calls = 0
        self.post_calls = 0
        self.listener = _FakeExchange(
            200,
            {"content-type": "text/event-stream"},
            block=True,
            close_error=True,
        )

    def open(self, method, _endpoint, *, headers, body, timeout):
        del body, timeout
        if method == "GET":
            return self.listener
        if method == "DELETE":
            self.delete_calls += 1
            return _FakeExchange(204, {}, close_error=True, read_error=True)
        self.post_calls += 1
        payload = b'{"jsonrpc":"2.0","id":1,"result":{}}' if self.post_calls == 1 else b""
        return _FakeExchange(
            200 if self.post_calls == 1 else 202,
            {"content-type": "application/json", "mcp-session-id": "fake-session"},
            [payload],
        )

    def close(self) -> None:
        self.close_calls += 1
        raise RuntimeError("sensitive adapter close")


class _BarrierBodyExchange(_FakeExchange):
    def __init__(self, body: bytes, headers: dict[str, str]) -> None:
        super().__init__(200, headers)
        self.read_started = threading.Event()
        self.release_body = threading.Event()
        self._body = body

    def iter_bytes(self):
        self.read_started.set()
        self.release_body.wait(2)
        yield self._body


class _InitializeCloseRaceAdapter:
    name = "fake"

    def __init__(self) -> None:
        self.response = _BarrierBodyExchange(
            b'{"jsonrpc":"2.0","id":1,"result":{}}',
            {"content-type": "application/json", "mcp-session-id": "late-session"},
        )
        self.listener = _FakeExchange(200, {"content-type": "text/event-stream"}, block=True)
        self.closed = False

    def open(self, method, _endpoint, *, headers, body, timeout):
        del headers, body, timeout
        if method == "POST":
            return self.response
        if method == "GET":
            return self.listener
        return _FakeExchange(204, {})

    def close(self) -> None:
        self.closed = True
        self.listener.close()


class _SlowDeleteExchange(_FakeExchange):
    def __init__(self, status: int, *, close_error: bool = False) -> None:
        super().__init__(status, {}, close_error=close_error)
        self.iterated = False

    def iter_bytes(self):
        self.iterated = True
        deadline = time.monotonic() + 0.6
        while time.monotonic() < deadline:
            yield b"delete-body-secret"
            time.sleep(0.005)


class _DeleteAdapter:
    name = "fake"

    def __init__(self, delete_status: int, *, delete_close_error: bool = False) -> None:
        self.post_calls = 0
        self.delete = _SlowDeleteExchange(delete_status, close_error=delete_close_error)
        self.closed = False

    def open(self, method, _endpoint, *, headers, body, timeout):
        del headers, body, timeout
        if method == "GET":
            return _FakeExchange(405, {})
        if method == "DELETE":
            return self.delete
        self.post_calls += 1
        return _FakeExchange(
            200,
            {"content-type": "application/json", "mcp-session-id": "delete-session"},
            [b'{"jsonrpc":"2.0","id":1,"result":{}}'],
        )

    def close(self) -> None:
        self.closed = True


class _RotationAdapter:
    name = "fake"

    def __init__(self, *, old_close_error: bool = False) -> None:
        self.post_calls = 0
        self.get_sessions: list[str] = []
        self.old_listener = _FakeExchange(
            200,
            {"content-type": "text/event-stream"},
            block=True,
            close_error=old_close_error,
        )
        self.old_listener._closed = threading.Event()
        self.new_listener = _FakeExchange(200, {"content-type": "text/event-stream"}, block=True)
        self.rotation_response = _BarrierBodyExchange(
            b'{"jsonrpc":"2.0","id":2,"result":{}}',
            {"content-type": "application/json", "mcp-session-id": "session-new"},
        )

    def open(self, method, _endpoint, *, headers, body, timeout):
        del body, timeout
        if method == "GET":
            self.get_sessions.append(headers.get("Mcp-Session-Id", ""))
            return self.old_listener if headers.get("Mcp-Session-Id") == "session-old" else self.new_listener
        if method == "DELETE":
            return _FakeExchange(204, {})
        self.post_calls += 1
        if self.post_calls == 1:
            return _FakeExchange(
                200,
                {"content-type": "application/json", "mcp-session-id": "session-old"},
                [b'{"jsonrpc":"2.0","id":1,"result":{}}'],
            )
        if self.post_calls == 2:
            return self.rotation_response
        return _FakeExchange(
            200,
            {"content-type": "application/json", "mcp-session-id": "session-new"},
            [b'{"jsonrpc":"2.0","id":3,"result":{}}'],
        )

    def close(self) -> None:
        try:
            self.old_listener.close()
        except RuntimeError:
            pass
        self.new_listener.close()


class _StubbornExchange(_FakeExchange):
    def __init__(self) -> None:
        super().__init__(200, {"content-type": "text/event-stream"})
        self.release = threading.Event()

    def iter_bytes(self):
        self.release.wait(2)
        return
        yield b""

    def close(self) -> None:
        return


class _SlowCloseExchange(_FakeExchange):
    def __init__(self, delay: float = 0.15) -> None:
        super().__init__(200, {"content-type": "text/event-stream"}, block=True)
        self.delay = delay
        self.close_finished = threading.Event()

    def close(self) -> None:
        time.sleep(self.delay)
        super().close()
        self.close_finished.set()


class _DeadlineRecoveryAdapter(_RecoveryCleanupAdapter):
    def __init__(self) -> None:
        super().__init__()
        self.listener = _SlowCloseExchange()


class _DeadlineRotationAdapter(_RotationAdapter):
    def __init__(self) -> None:
        super().__init__()
        self.old_listener = _SlowCloseExchange()


class _StubbornRotationAdapter(_RotationAdapter):
    def __init__(self) -> None:
        super().__init__()
        self.old_listener = _StubbornExchange()

    def close(self) -> None:
        self.old_listener.release.set()
        self.new_listener.close()


class _PinnedControlAdapter:
    name = "fake-pinned"

    def __init__(self, peer_address: tuple[str, int], adapter_name: str) -> None:
        from traceguard.mcp_http_adapters import build_http_adapter

        self._control = build_http_adapter(adapter_name)
        self._peer_address = peer_address
        self.resolved_addresses: list[tuple[str, int] | None] = []

    def open(self, method, _endpoint, *, headers, body, timeout):
        del method, headers, body, timeout
        return _FakeExchange(
            200,
            {"content-type": "application/json", "mcp-session-id": "pinned-session"},
            [b'{"jsonrpc":"2.0","id":1,"result":{}}'],
            peer_address=self._peer_address,
        )

    def open_control(self, method, endpoint, **kwargs):
        self.resolved_addresses.append(kwargs.get("resolved_address"))
        return self._control.open_control(method, endpoint, **kwargs)

    def close(self) -> None:
        self._control.close()


class _PeerRotationAdapter:
    name = "fake-peer-rotation"

    def __init__(self) -> None:
        self.post_calls = 0
        self.control_calls: list[tuple[str, tuple[str, int] | None]] = []

    def open(self, method, _endpoint, *, headers, body, timeout):
        del method, headers, body, timeout
        self.post_calls += 1
        request_id = self.post_calls
        session = "peer-session-1" if self.post_calls == 1 else "peer-session-2"
        peer = ("127.0.0.1", 11_111 if self.post_calls == 1 else 22_222)
        return _FakeExchange(
            200,
            {"content-type": "application/json", "mcp-session-id": session},
            [f'{{"jsonrpc":"2.0","id":{request_id},"result":{{}}}}'.encode()],
            peer_address=peer,
        )

    def open_control(self, method, _endpoint, **kwargs):
        self.control_calls.append((method, kwargs.get("resolved_address")))
        return _FakeExchange(405 if method == "GET" else 204, {})

    def close(self) -> None:
        return


def _initialize(backend: StreamableHTTPBackend, request_id: int = 1):
    return backend.request(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "tests", "version": "1"},
            },
        }
    )


class StreamableHTTPResilienceTests(unittest.TestCase):
    def _armed_backend(self, *, capacity: int = 1, enqueue_timeout: float = 0.05):
        adapter = _ScriptedRetryAdapter([])
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                event_queue_capacity=capacity,
                event_enqueue_timeout=enqueue_timeout,
            )
        stop = threading.Event()
        with backend._condition:
            backend._listener_generation = 1
            backend._listener_stop = stop
        return backend, stop

    def test_event_queue_retains_early_response_and_releases_slot_on_consume(self) -> None:
        backend, stop = self._armed_backend()
        first = '{"jsonrpc":"2.0","id":"call-1","result":{"secret":"first"}}'
        second = '{"jsonrpc":"2.0","id":"call-2","result":{}}'
        try:
            with backend._condition:
                backend._pending_ids.update({("str", "call-1"), ("str", "call-2")})
            backend._publish_event(1, stop, SSEEvent(data=first, id="event-1"))
            self.assertEqual(backend.diagnostics["queue_depth"], 1)
            response = backend._wait_for_response(
                ("str", "call-1"), time.monotonic() + 1, "tools/list", "call-1"
            )
            self.assertEqual(response["id"], "call-1")
            self.assertEqual(backend.diagnostics["queue_depth"], 0)
            backend._publish_event(1, stop, SSEEvent(data=second, id="event-2"))
            self.assertEqual(backend.diagnostics["queue_depth"], 1)
        finally:
            backend.close()

    def test_full_event_queue_drops_keepalives_without_terminal(self) -> None:
        backend, stop = self._armed_backend()
        payload = '{"jsonrpc":"2.0","method":"notifications/progress"}'
        try:
            backend._publish_event(1, stop, SSEEvent(data=payload, id="business-1"))
            for index in range(5):
                backend._publish_event(
                    1, stop, SSEEvent(data="", id=f"keepalive-{index}", comment=True)
                )
            diagnostics = backend.diagnostics
            self.assertEqual(diagnostics["queue_depth"], 1)
            self.assertEqual(diagnostics["dropped_keepalives"], 5)
            self.assertEqual(diagnostics["business_overflows"], 0)
            self.assertIsNone(backend.terminal_error)
            self.assertEqual(backend._last_event_id, "keepalive-4")
        finally:
            backend.close()

    def test_second_business_event_times_out_to_single_overflow_terminal(self) -> None:
        backend, stop = self._armed_backend(enqueue_timeout=0.03)
        listener_exchange = _FakeExchange(
            200, {"content-type": "text/event-stream"}, block=True
        )
        with backend._condition:
            backend._listener_exchange = listener_exchange
        first = '{"jsonrpc":"2.0","method":"notifications/progress","params":{"step":1}}'
        notification = (
            '{"jsonrpc":"2.0","method":"notifications/progress",'
            '"params":{"secret":"never-diagnose"}}'
        )
        try:
            backend._publish_event(1, stop, SSEEvent(data=first, id="business-1"))
            started = time.monotonic()
            backend._publish_event(1, stop, SSEEvent(data=notification, id="business-2"))
            elapsed = time.monotonic() - started
            self.assertGreaterEqual(elapsed, 0.02)
            self.assertLess(elapsed, 0.2)
            self.assertIsInstance(backend.terminal_error, EventQueueOverflow)
            self.assertTrue(stop.is_set())
            self.assertTrue(listener_exchange._closed.wait(0.2))
            self.assertEqual(backend._last_event_id, "business-1")
            self.assertEqual(backend.diagnostics["business_overflows"], 1)
            self.assertNotIn("never-diagnose", repr(backend.diagnostics))
            with self.assertRaises(EventQueueOverflow):
                backend._raise_if_unavailable("tools/list", "call-2")
        finally:
            backend.close()

    def test_overflow_preempts_matching_response_waiting_in_queue(self) -> None:
        backend, stop = self._armed_backend(enqueue_timeout=0.02)
        key = ("str", "call-1")
        matching = '{"jsonrpc":"2.0","id":"call-1","result":{"value":"ignored"}}'
        second = '{"jsonrpc":"2.0","method":"notifications/progress","params":{}}'
        release_waiter = threading.Event()
        outcomes: list[object] = []

        def wait_for_matching_response() -> None:
            release_waiter.wait(1)
            try:
                outcomes.append(
                    backend._wait_for_response(
                        key, time.monotonic() + 1, "tools/list", "call-1"
                    )
                )
            except BaseException as exc:
                outcomes.append(exc)

        waiter = threading.Thread(target=wait_for_matching_response)
        waiter.start()
        try:
            with backend._condition:
                backend._pending_ids.add(key)
            backend._publish_event(1, stop, SSEEvent(data=matching, id="business-1"))
            backend._publish_event(1, stop, SSEEvent(data=second, id="business-2"))
            overflow = backend.terminal_error
            self.assertIsInstance(overflow, EventQueueOverflow)
            release_waiter.set()
            waiter.join(timeout=1)
            self.assertFalse(waiter.is_alive())
            self.assertEqual(len(outcomes), 1)
            self.assertIs(outcomes[0], overflow)
            self.assertEqual(backend.diagnostics["queue_depth"], 1)
            with self.assertRaises(EventQueueOverflow) as future:
                backend._raise_if_unavailable("tools/list", "call-2")
            self.assertIs(future.exception, overflow)
        finally:
            release_waiter.set()
            waiter.join(timeout=1)
            backend.close()

    def test_closing_preempts_overflow_and_matching_response_for_waiter(self) -> None:
        backend, stop = self._armed_backend(enqueue_timeout=0.01)
        release_waiter = threading.Event()
        adapter_close_started = threading.Event()
        release_adapter_close = threading.Event()
        outcomes: list[object] = []

        def stalled_adapter_close() -> None:
            adapter_close_started.set()
            release_adapter_close.wait(1)

        backend._adapter.close = stalled_adapter_close
        with backend._condition:
            backend._pending_ids.add(("str", "call-1"))
        backend._publish_event(
            1,
            stop,
            SSEEvent(data='{"jsonrpc":"2.0","id":"call-1","result":{}}'),
        )
        backend._publish_event(
            1,
            stop,
            SSEEvent(data='{"jsonrpc":"2.0","method":"notifications/progress"}'),
        )
        overflow = backend.terminal_error
        self.assertIsInstance(overflow, EventQueueOverflow)

        def wait_for_response() -> None:
            release_waiter.wait(1)
            try:
                outcomes.append(
                    backend._wait_for_response(
                        ("str", "call-1"),
                        time.monotonic() + 1,
                        "tools/list",
                        "call-1",
                    )
                )
            except BaseException as exc:
                outcomes.append(exc)

        waiter = threading.Thread(target=wait_for_response)
        closer = threading.Thread(target=backend.close)
        waiter.start()
        closer.start()
        try:
            self.assertTrue(adapter_close_started.wait(1))
            self.assertEqual(backend.diagnostics["state"], "closing")
            release_waiter.set()
            waiter.join(timeout=1)
            self.assertFalse(waiter.is_alive())
            self.assertEqual(len(outcomes), 1)
            self.assertIsInstance(outcomes[0], BackendClosedError)
            with self.assertRaises(BackendClosedError):
                backend._raise_if_unavailable("tools/list", "call-2")
        finally:
            release_waiter.set()
            release_adapter_close.set()
            waiter.join(timeout=1)
            closer.join(timeout=1)
        self.assertFalse(closer.is_alive())
        self.assertEqual(backend.diagnostics["state"], "closed")
        self.assertEqual(backend.diagnostics["queue_depth"], 0)

    def test_close_interrupts_business_producer_wait(self) -> None:
        backend, stop = self._armed_backend(enqueue_timeout=1.0)
        first = '{"jsonrpc":"2.0","method":"notifications/progress","params":{"step":1}}'
        second = '{"jsonrpc":"2.0","method":"notifications/progress","params":{"step":2}}'
        backend._publish_event(1, stop, SSEEvent(data=first))
        producer = threading.Thread(
            target=backend._publish_event,
            args=(1, stop, SSEEvent(data=second)),
        )
        producer.start()
        time.sleep(0.03)
        started = time.monotonic()
        backend.close()
        producer.join(timeout=0.3)
        self.assertFalse(producer.is_alive())
        self.assertLess(time.monotonic() - started, 0.3)

    def test_cleanup_worker_start_failure_is_isolated_from_close(self) -> None:
        backend, stop = self._armed_backend(enqueue_timeout=0.01)
        listener_exchange = _FakeExchange(200, {"content-type": "text/event-stream"})
        listener_exchange_ref = weakref.ref(listener_exchange)
        with backend._condition:
            backend._listener_exchange = listener_exchange
        backend._publish_event(
            1, stop, SSEEvent(data='{"jsonrpc":"2.0","method":"notifications/progress","params":{"step":1}}')
        )
        original_start = threading.Thread.start

        def fail_overflow_worker(thread: threading.Thread) -> None:
            if thread.name == "traceguard-mcp-http-overflow-listener-close":
                raise RuntimeError("sensitive worker start")
            original_start(thread)

        with patch.object(threading.Thread, "start", fail_overflow_worker):
            backend._publish_event(
                1, stop, SSEEvent(data='{"jsonrpc":"2.0","method":"notifications/progress","params":{"step":2}}')
            )
        self.assertIsInstance(backend.terminal_error, EventQueueOverflow)
        backend.close()
        del listener_exchange
        gc.collect()
        self.assertEqual(backend.diagnostics["state"], "closed")
        self.assertEqual(len(backend._cleanup_workers), 0)
        self.assertIsNone(listener_exchange_ref())
        self.assertNotIn("sensitive", repr(backend.diagnostics))

    def test_stale_generation_cannot_fill_current_event_queue_or_terminal(self) -> None:
        backend, old_stop = self._armed_backend()
        current_stop = threading.Event()
        with backend._condition:
            backend._listener_generation = 2
            backend._listener_stop = current_stop
        try:
            backend._publish_event(
                1,
                old_stop,
                SSEEvent(data='{"jsonrpc":"2.0","id":"secret","result":{}}'),
            )
            diagnostics = backend.diagnostics
            self.assertEqual(diagnostics["queue_depth"], 0)
            self.assertIsNone(backend.terminal_error)
        finally:
            backend.close()

    def test_session_rotation_cannot_clear_overflow_or_nonempty_old_queue(self) -> None:
        backend, stop = self._armed_backend()
        payload = '{"jsonrpc":"2.0","id":"call-secret","result":{}}'
        try:
            with backend._condition:
                backend._pending_ids.add(("str", "call-secret"))
            backend._publish_event(1, stop, SSEEvent(data=payload, id="event-secret"))
            generation = backend.diagnostics["listener_generation"]
            with self.assertRaises(EventQueueOverflow) as queued:
                backend._replace_session(
                    "new-sensitive-session",
                    peer_address=("127.0.0.1", 1),
                )
            self.assertEqual(queued.exception.queue_limit, 1)
            self.assertEqual(backend.diagnostics["listener_generation"], generation)
            self.assertEqual(backend.diagnostics["queue_depth"], 1)

            with backend._condition:
                backend._event_queue.clear()
                overflow = EventQueueOverflow(queue_limit=1)
                backend._terminal_error = overflow
            with self.assertRaises(EventQueueOverflow) as terminal:
                backend._replace_session(
                    "another-sensitive-session",
                    peer_address=("127.0.0.1", 1),
                )
            self.assertIs(terminal.exception, overflow)
            self.assertIs(backend.terminal_error, overflow)
        finally:
            backend.close()

    def setUp(self) -> None:
        self.server_context = ResilientHTTPTestServer()
        self.server = self.server_context.__enter__()

    def tearDown(self) -> None:
        self.server_context.__exit__(None, None, None)

    def _backend(self, profile: str, adapter_name: str, **kwargs) -> StreamableHTTPBackend:
        timeout = kwargs.pop("timeout", 0.8)
        return StreamableHTTPBackend(
            f"{self.server.endpoint(profile)}?adapter={adapter_name}",
            adapter_name=adapter_name,
            timeout=timeout,
            listener_join_timeout=0.4,
            close_timeout=0.4,
            **kwargs,
        )

    def test_keepalive_pressure_drops_only_keepalives_then_delivers_response(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                self.server.pressure_filled.clear()
                self.server.release_pressure.clear()
                backend = self._backend(
                    "keepalive-pressure",
                    adapter_name,
                    event_queue_capacity=1,
                    event_enqueue_timeout=0.04,
                )
                result: list[object] = []
                try:
                    _initialize(backend)
                    requester = threading.Thread(
                        target=lambda: result.append(
                            backend.request(
                                {"jsonrpc": "2.0", "id": "call-2", "method": "tools/list"}
                            )
                        )
                    )
                    requester.start()
                    self.assertTrue(self.server.pressure_filled.wait(1))
                    deadline = time.monotonic() + 1
                    while (
                        backend.diagnostics["dropped_keepalives"] == 0
                        and time.monotonic() < deadline
                    ):
                        time.sleep(0.01)
                    diagnostics = backend.diagnostics
                    self.assertEqual(diagnostics["queue_depth"], 1)
                    self.assertGreater(diagnostics["dropped_keepalives"], 0)
                    self.assertIsNone(backend.terminal_error)
                    self.server.release_pressure.set()
                    requester.join(timeout=1)
                    self.assertFalse(requester.is_alive())
                    self.assertEqual(result[0]["id"], "call-2")
                finally:
                    self.server.release_pressure.set()
                    backend.close()

    def test_business_pressure_overflow_fails_current_and_future_requests(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                self.server.pressure_filled.clear()
                self.server.release_pressure.clear()
                backend = self._backend(
                    "business-pressure",
                    adapter_name,
                    event_queue_capacity=1,
                    event_enqueue_timeout=0.04,
                )
                errors: list[BaseException] = []
                try:
                    _initialize(backend)

                    def request() -> None:
                        try:
                            backend.request(
                                {"jsonrpc": "2.0", "id": "call-2", "method": "tools/list"}
                            )
                        except BaseException as exc:
                            errors.append(exc)

                    requester = threading.Thread(target=request)
                    requester.start()
                    self.assertTrue(self.server.pressure_filled.wait(1))
                    deadline = time.monotonic() + 1
                    while backend.terminal_error is None and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.server.release_pressure.set()
                    requester.join(timeout=1)
                    self.assertFalse(requester.is_alive())
                    self.assertEqual(len(errors), 1)
                    self.assertIsInstance(errors[0], EventQueueOverflow)
                    diagnostics = backend.diagnostics
                    self.assertEqual(diagnostics["business_overflows"], 1)
                    self.assertEqual(diagnostics["listener_status"], "terminal")
                    self.assertEqual(backend._last_event_id, "business-1")
                    post_count = len(self.server.wait_for_method("POST"))
                    with self.assertRaises(EventQueueOverflow):
                        backend.request(
                            {"jsonrpc": "2.0", "id": "call-3", "method": "tools/list"}
                        )
                    self.assertEqual(len(self.server.wait_for_method("POST")), post_count)
                finally:
                    self.server.release_pressure.set()
                    backend.close()

    def test_safe_request_retries_retryable_http_with_injected_delay(self) -> None:
        delays = []
        adapter = _ScriptedRetryAdapter(
            [
                _FakeExchange(503, {"retry-after": "0.25"}),
                _FakeExchange(
                    200,
                    {"content-type": "application/json"},
                    [b'{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}'],
                ),
            ]
        )
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                timeout=2,
                max_retries=1,
                sleeper=delays.append,
            )
        try:
            response = backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        finally:
            backend.close()
        self.assertEqual(response["id"], 2)
        self.assertEqual(len(adapter.open_calls), 2)
        self.assertEqual(delays, [0.25])

    def test_tool_2xx_without_valid_matching_jsonrpc_outcome_is_ambiguous(self) -> None:
        scenarios = (
            (_FakeExchange(200, {"content-type": "application/json"}, [b"{"]), {}),
            (
                _FakeExchange(
                    200,
                    {"content-type": "application/json"},
                    [b'{"jsonrpc":"2.0","id":"other","result":{}}'],
                ),
                {},
            ),
            (
                _FakeExchange(
                    200,
                    {"content-type": "application/json"},
                    [b'{"jsonrpc":"2.0","id":"call-7","result":{"long":"value"}}'],
                ),
                {"max_event_bytes": 8},
            ),
            (_FakeExchange(202, {}), {"timeout": 0.01}),
        )
        for exchange, kwargs in scenarios:
            with self.subTest(status=exchange.status, kwargs=kwargs):
                adapter = _ScriptedRetryAdapter([exchange])
                with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
                    backend = StreamableHTTPBackend("http://safe.invalid/mcp", **kwargs)
                try:
                    with self.assertRaises(AmbiguousToolCallError) as caught:
                        backend.request(
                            {"jsonrpc": "2.0", "id": "call-7", "method": "tools/call", "params": {}}
                        )
                finally:
                    backend.close()
                self.assertEqual(caught.exception.delivery_state, DeliveryState.SENT)
                self.assertEqual(len(adapter.open_calls), 1)

        adapter = _ScriptedRetryAdapter(
            [
                _FakeExchange(
                    200,
                    {"content-type": "application/json"},
                    [b'{"jsonrpc":"2.0","id":"call-7","error":{"code":-1,"message":"failed"}}'],
                )
            ]
        )
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend("http://safe.invalid/mcp")
        try:
            response = backend.request(
                {"jsonrpc": "2.0", "id": "call-7", "method": "tools/call", "params": {}}
            )
        finally:
            backend.close()
        self.assertEqual(response["error"]["code"], -1)

    def test_post_close_error_never_overrides_complete_http_outcome(self) -> None:
        requests_and_bodies = (
            (
                {"jsonrpc": "2.0", "id": "call-7", "method": "tools/call", "params": {}},
                b'{"jsonrpc":"2.0","id":"call-7","result":{}}',
            ),
            (
                {"jsonrpc": "2.0", "id": "call-7", "method": "tools/call", "params": {}},
                b'{"jsonrpc":"2.0","id":"call-7","error":{"code":-1,"message":"failed"}}',
            ),
            (
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                b'{"jsonrpc":"2.0","id":2,"result":{}}',
            ),
        )
        for request, body in requests_and_bodies:
            with self.subTest(method=request["method"], body=body):
                adapter = _ScriptedRetryAdapter(
                    [
                        _FakeExchange(
                            200,
                            {"content-type": "application/json"},
                            [body],
                            close_error=True,
                        )
                    ]
                )
                with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
                    backend = StreamableHTTPBackend("http://safe.invalid/mcp")
                try:
                    response = backend.request(request)
                    self.assertEqual(response["id"], request["id"])
                    self.assertIn("post_exchange", backend.diagnostics["close_errors"])
                finally:
                    backend.close()

        adapter = _ScriptedRetryAdapter(
            [
                _FakeExchange(503, {}, close_error=True),
                _FakeExchange(
                    200,
                    {"content-type": "application/json"},
                    [b'{"jsonrpc":"2.0","id":2,"result":{}}'],
                ),
            ]
        )
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp", max_retries=1, retry_backoff_seconds=0
            )
        try:
            self.assertEqual(
                backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["id"],
                2,
            )
        finally:
            backend.close()

    def test_known_non_2xx_status_skips_body_and_close_error_cannot_override_status(self) -> None:
        for status in (404, 410, 503):
            with self.subTest(status=status):
                exchange = _FakeExchange(
                    status,
                    {"content-type": "text/plain"},
                    [b"x" * 2_000_000],
                    close_error=True,
                    read_error=True,
                )
                adapter = _ScriptedRetryAdapter([exchange])
                with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
                    backend = StreamableHTTPBackend(
                        "http://safe.invalid/mcp", max_retries=0
                    )
                try:
                    if status == 503:
                        with self.assertRaises(RetryBudgetExceeded) as caught:
                            backend.request(
                                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                            )
                    else:
                        with self.assertRaises(MCPHTTPError) as caught:
                            backend.request(
                                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                            )
                    self.assertEqual(caught.exception.status, status)
                    self.assertEqual(exchange.read_count, 0)
                    self.assertIn("post_exchange", backend.diagnostics["close_errors"])
                finally:
                    backend.close()

    def test_retry_edge_callbacks_and_attempt_101_remain_structured(self) -> None:
        adapter = _ScriptedRetryAdapter([_FakeExchange(503, {})] * 101)
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                timeout=100,
                max_retries=100,
                retry_backoff_seconds=0,
                jitter=lambda _delay: 10**10000,
                wall_clock=lambda: 10**10000,
            )
        try:
            with self.assertRaises(RetryBudgetExceeded) as caught:
                backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        finally:
            backend.close()
        self.assertEqual(caught.exception.attempts, 101)

    def test_sse_keepalive_ids_advance_or_clear_resume_cursor(self) -> None:
        adapter = _ScriptedRetryAdapter([])
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend("http://safe.invalid/mcp")
        stop = threading.Event()
        key = ("str", "call-7")
        with backend._condition:
            backend._listener_generation = 1
            backend._listener_stop = stop
            backend._pending_ids.add(key)
        backend._publish_event(1, stop, SSEEvent(data="", id="prelude", comment=True))
        self.assertEqual(backend.evidence_snapshot()["response_mode"], "none")
        payload = '{"jsonrpc":"2.0","id":"call-7","result":{}}'
        backend._publish_event(1, stop, SSEEvent(data=payload, id="A"))
        with backend._condition:
            backend._event_queue.clear()
        backend._publish_event(1, stop, SSEEvent(data="", id=""))
        self.assertIsNone(backend._last_event_id)
        backend._publish_event(1, stop, SSEEvent(data=payload, id="A"))
        self.assertTrue(any(item[1] == key for item in backend._event_queue))
        backend._publish_event(1, stop, SSEEvent(data="", id="B"))
        self.assertEqual(backend._last_event_id, "B")
        backend.close()

    def test_retry_after_http_date_requires_explicit_gmt(self) -> None:
        wall = 1_735_689_600.0
        self.assertIsNone(_parse_retry_after("Wed, 01 Jan 2025 00:00:02", wall))
        self.assertIsNone(_parse_retry_after("Wed, 01 Jan 2025 02:00:02 +0200", wall))
        self.assertEqual(
            _parse_retry_after("Wed, 01 Jan 2025 00:00:02 GMT", wall),
            2.0,
        )

    def test_ambiguous_tool_call_is_never_replayed_or_leaked(self) -> None:
        adapter = _ScriptedRetryAdapter(
            [
                AdapterRequestError(
                    method="POST",
                    endpoint="http://safe.invalid/mcp",
                    delivery_state=DeliveryState.UNKNOWN,
                    cause=ConnectionResetError,
                )
            ]
        )
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend("http://safe.invalid/mcp", max_retries=3)
        request = {
            "jsonrpc": "2.0",
            "id": "call-7",
            "method": "tools/call",
            "params": {"name": "danger", "arguments": {"secret": "do-not-leak"}},
        }
        try:
            with self.assertRaises(AmbiguousToolCallError) as caught:
                backend.request(request)
        finally:
            backend.close()
        self.assertEqual(caught.exception.attempts, 1)
        self.assertEqual(len(adapter.open_calls), 1)
        self.assertFalse(caught.exception.has_tool_args)
        self.assertNotIn("do-not-leak", str(caught.exception))

    def test_retryable_failure_exhaustion_uses_structured_error(self) -> None:
        adapter = _ScriptedRetryAdapter(
            [_FakeExchange(503, {}), _FakeExchange(503, {})]
        )
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                timeout=2,
                max_retries=1,
                retry_backoff_seconds=0,
            )
        try:
            with self.assertRaises(RetryBudgetExceeded) as caught:
                backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        finally:
            backend.close()
        self.assertEqual(caught.exception.attempts, 2)
        self.assertEqual(caught.exception.status, 503)

    def test_retry_delay_precedence_http_date_clamp_jitter_and_exponential(self) -> None:
        cases = (
            ({"retry-after": "100"}, 0.125, lambda delay: 0.125 if delay == 30 else -1),
            ({}, 0.2, None),
        )
        for headers, expected, jitter in cases:
            with self.subTest(headers=headers):
                adapter = _ScriptedRetryAdapter(
                    [
                        _FakeExchange(503, headers),
                        _FakeExchange(
                            200,
                            {"content-type": "application/json"},
                            [b'{"jsonrpc":"2.0","id":2,"result":{}}'],
                        ),
                    ]
                )
                clock = _FakeClock()
                with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
                    backend = StreamableHTTPBackend(
                        "http://safe.invalid/mcp",
                        timeout=60,
                        max_retries=1,
                        retry_backoff_seconds=0.2,
                        sleeper=clock.sleep,
                        monotonic_clock=clock.monotonic,
                        jitter=jitter,
                    )
                try:
                    backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                finally:
                    backend.close()
                self.assertEqual(clock.sleeps, [expected])

        adapter = _ScriptedRetryAdapter(
            [
                _FakeExchange(503, {}),
                _FakeExchange(503, {}),
                _FakeExchange(
                    200,
                    {"content-type": "application/json"},
                    [b'{"jsonrpc":"2.0","id":2,"result":{}}'],
                ),
            ]
        )
        clock = _FakeClock()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                timeout=2,
                max_retries=2,
                retry_backoff_seconds=0.2,
                sleeper=clock.sleep,
                monotonic_clock=clock.monotonic,
            )
        try:
            backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        finally:
            backend.close()
        self.assertEqual(clock.sleeps, [0.2, 0.4])

    def test_retry_after_http_date_works_with_both_adapters(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                delays = []
                backend = self._backend(
                    "retry-after-date",
                    adapter_name,
                    timeout=5,
                    max_retries=1,
                    sleeper=delays.append,
                    wall_clock=lambda: 1_735_689_600.0,
                )
                try:
                    _initialize(backend)
                    response = backend.request(
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                    )
                finally:
                    backend.close()
                self.assertEqual(response["id"], 2)
                self.assertEqual(delays, [2.0])

    def test_absolute_deadline_stops_retry_before_sleep_or_second_attempt(self) -> None:
        adapter = _ScriptedRetryAdapter([_FakeExchange(503, {"retry-after": "1"})])
        clock = _FakeClock()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                timeout=0.5,
                max_retries=5,
                sleeper=clock.sleep,
                monotonic_clock=clock.monotonic,
            )
        try:
            with self.assertRaises(RetryBudgetExceeded):
                backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        finally:
            backend.close()
        self.assertEqual(clock.sleeps, [])
        self.assertEqual(len(adapter.open_calls), 1)

    def test_delivery_state_controls_replay_for_notification_safe_and_tool_requests(self) -> None:
        scenarios = (
            (
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                DeliveryState.NOT_SENT,
                None,
                2,
            ),
            ({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, DeliveryState.UNKNOWN, None, 2),
            (
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                DeliveryState.UNKNOWN,
                AdapterRequestError,
                1,
            ),
            (
                {"jsonrpc": "2.0", "id": "call-7", "method": "tools/call", "params": {}},
                DeliveryState.SENT,
                AmbiguousToolCallError,
                1,
            ),
        )
        for request, delivery_state, error_type, expected_calls in scenarios:
            with self.subTest(method=request["method"], delivery_state=delivery_state):
                outcomes = [
                    AdapterRequestError(
                        method="POST",
                        endpoint="http://safe.invalid/mcp",
                        delivery_state=delivery_state,
                        cause=ConnectionResetError,
                    )
                ]
                if expected_calls == 2:
                    response_id = request.get("id")
                    body = (
                        b""
                        if response_id is None
                        else json.dumps(
                            {"jsonrpc": "2.0", "id": response_id, "result": {}}
                        ).encode()
                    )
                    outcomes.append(
                        _FakeExchange(
                            202 if response_id is None else 200,
                            {} if response_id is None else {"content-type": "application/json"},
                            [body] if body else [],
                        )
                    )
                adapter = _ScriptedRetryAdapter(outcomes)
                with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
                    backend = StreamableHTTPBackend(
                        "http://safe.invalid/mcp", max_retries=1, retry_backoff_seconds=0
                    )
                try:
                    if error_type is None:
                        backend.request(request)
                    else:
                        with self.assertRaises(error_type):
                            backend.request(request)
                finally:
                    backend.close()
                self.assertEqual(len(adapter.open_calls), expected_calls)

    def test_transient_tool_status_is_ambiguous_once_and_redacted(self) -> None:
        for status in (408, 425, 429, 502, 503, 504):
            with self.subTest(status=status):
                adapter = _ScriptedRetryAdapter([_FakeExchange(status, {})])
                endpoint = "https://alice:pw@example.invalid:9443/private?token=secret"
                with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
                    backend = StreamableHTTPBackend(endpoint, max_retries=3)
                try:
                    with self.assertRaises(AmbiguousToolCallError) as caught:
                        backend.request(
                            {
                                "jsonrpc": "2.0",
                                "id": "call-7",
                                "method": "tools/call",
                                "params": {"arguments": {"secret": "do-not-leak"}},
                            }
                        )
                finally:
                    backend.close()
                self.assertEqual(len(adapter.open_calls), 1)
                for secret in ("alice", "pw", "9443", "private", "token", "do-not-leak"):
                    self.assertNotIn(secret, str(caught.exception))

    def test_transient_http_status_retries_safe_request_but_not_notification(self) -> None:
        for status in (408, 425, 429, 502, 503, 504):
            with self.subTest(status=status, request="safe"):
                adapter = _ScriptedRetryAdapter(
                    [
                        _FakeExchange(status, {}),
                        _FakeExchange(
                            200,
                            {"content-type": "application/json"},
                            [b'{"jsonrpc":"2.0","id":2,"result":{}}'],
                        ),
                    ]
                )
                with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
                    backend = StreamableHTTPBackend(
                        "http://safe.invalid/mcp", max_retries=1, retry_backoff_seconds=0
                    )
                try:
                    backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                finally:
                    backend.close()
                self.assertEqual(len(adapter.open_calls), 2)
            with self.subTest(status=status, request="notification"):
                adapter = _ScriptedRetryAdapter([_FakeExchange(status, {})])
                with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
                    backend = StreamableHTTPBackend(
                        "http://safe.invalid/mcp", max_retries=3, retry_backoff_seconds=0
                    )
                try:
                    with self.assertRaises(MCPHTTPError):
                        backend.request(
                            {"jsonrpc": "2.0", "method": "notifications/initialized"}
                        )
                finally:
                    backend.close()
                self.assertEqual(len(adapter.open_calls), 1)

    def test_close_interrupts_in_progress_session_recovery(self) -> None:
        adapter = _BlockingRecoveryAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp", timeout=5, listener_join_timeout=0.1
            )
        _initialize(backend)
        errors = []

        def recover() -> None:
            try:
                backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=recover)
        thread.start()
        self.assertTrue(adapter.recovery_started.wait(1))
        backend.close()
        thread.join(1)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], BackendClosedError)

    def test_recovery_closes_old_listener_before_single_deadline_join(self) -> None:
        for stubborn in (False, True):
            with self.subTest(stubborn=stubborn):
                adapter = _RecoveryCleanupAdapter(stubborn=stubborn)
                with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
                    backend = StreamableHTTPBackend(
                        "http://safe.invalid/mcp", timeout=1, listener_join_timeout=0.05
                    )
                try:
                    _initialize(backend)
                    deadline = time.monotonic() + 1
                    while backend.listener_status != "listening" and time.monotonic() < deadline:
                        time.sleep(0.005)
                    if stubborn:
                        with self.assertRaises(SessionExpiredError):
                            backend.request(
                                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                            )
                        self.assertEqual(adapter.post_calls, 2)
                        self.assertEqual(backend.listener_status, "terminal")
                    else:
                        response = backend.request(
                            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                        )
                        self.assertEqual(response["id"], 2)
                        self.assertEqual(adapter.post_calls, 4)
                        self.assertTrue(adapter.listener._closed.is_set())
                finally:
                    backend.close()

    def test_recovery_cleanup_uses_original_request_deadline(self) -> None:
        adapter = _DeadlineRecoveryAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp", timeout=0.01, listener_join_timeout=1
            )
        try:
            _initialize(backend)
            deadline = time.monotonic() + 1
            while backend.listener_status != "listening" and time.monotonic() < deadline:
                time.sleep(0.001)
            started = time.monotonic()
            with self.assertRaises(SessionExpiredError):
                backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            self.assertLess(time.monotonic() - started, 0.08)
            self.assertEqual(adapter.post_calls, 2)
            self.assertEqual(backend.listener_status, "terminal")
            self.assertTrue(adapter.listener.close_finished.wait(1))
        finally:
            backend.close()

    def test_retry_503_profile_works_with_both_adapters(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                delays = []
                backend = self._backend(
                    "retry-503", adapter_name, max_retries=1, sleeper=delays.append
                )
                try:
                    _initialize(backend)
                    response = backend.request(
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                    )
                finally:
                    backend.close()
                self.assertEqual(response["id"], 2)
                self.assertEqual(delays, [0.01])

    def test_real_non_2xx_fault_bodies_never_delay_recovery_or_retry(self) -> None:
        cases = (
            ("non2xx-404-oversized", 2),
            ("non2xx-410-incomplete", 2),
            ("non2xx-404-stalled", 2),
            ("non2xx-503-stalled", 1),
        )
        for adapter_name in ("httpx", "urllib"):
            for profile, expected_initializes in cases:
                with self.subTest(adapter_name=adapter_name, profile=profile):
                    record_start = len(self.server.records)
                    backend = self._backend(
                        profile,
                        adapter_name,
                        timeout=0.4,
                        max_retries=1,
                        retry_backoff_seconds=0,
                    )
                    try:
                        _initialize(backend)
                        started = time.monotonic()
                        response = backend.request(
                            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                        )
                        elapsed = time.monotonic() - started
                    finally:
                        backend.close()
                    self.assertEqual(response["id"], 2)
                    self.assertLess(elapsed, 0.3)
                    records = [
                        record
                        for record in self.server.records[record_start:]
                        if record["profile"] == profile and record["method"] == "POST"
                    ]
                    initialize_count = sum(
                        json.loads(record["body"])["method"] == "initialize"
                        for record in records
                    )
                    self.assertEqual(initialize_count, expected_initializes)

    def test_real_retry_sequence_applies_exponential_clamp_and_jitter_for_both_adapters(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                clock = _FakeClock()
                jitter_inputs = []

                def jitter(delay: float) -> float:
                    jitter_inputs.append(delay)
                    return delay / 2

                backend = self._backend(
                    "retry-sequence",
                    adapter_name,
                    timeout=60,
                    max_retries=2,
                    retry_backoff_seconds=20,
                    sleeper=clock.sleep,
                    monotonic_clock=clock.monotonic,
                    jitter=jitter,
                )
                try:
                    _initialize(backend)
                    response = backend.request(
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                    )
                finally:
                    backend.close()
                self.assertEqual(response["id"], 2)
                self.assertEqual(jitter_inputs, [20.0, 30.0])
                self.assertEqual(clock.sleeps, [10.0, 15.0])

    def test_real_retry_deadline_and_exhaustion_are_bounded_for_both_adapters(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name, case="deadline"):
                clock = _FakeClock()
                backend = self._backend(
                    "retry-deadline",
                    adapter_name,
                    timeout=0.5,
                    max_retries=3,
                    sleeper=clock.sleep,
                    monotonic_clock=clock.monotonic,
                )
                try:
                    _initialize(backend)
                    with self.assertRaises(RetryBudgetExceeded) as caught:
                        backend.request(
                            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                        )
                finally:
                    backend.close()
                self.assertEqual(caught.exception.attempts, 1)
                self.assertEqual(clock.sleeps, [])

            with self.subTest(adapter_name=adapter_name, case="exhaust"):
                clock = _FakeClock()
                backend = self._backend(
                    "retry-exhaust",
                    adapter_name,
                    timeout=2,
                    max_retries=1,
                    retry_backoff_seconds=0.25,
                    sleeper=clock.sleep,
                    monotonic_clock=clock.monotonic,
                )
                try:
                    _initialize(backend)
                    with self.assertRaises(RetryBudgetExceeded) as caught:
                        backend.request(
                            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                        )
                finally:
                    backend.close()
                self.assertEqual(caught.exception.attempts, 2)
                self.assertEqual(clock.sleeps, [0.25])

    def test_listener_resumes_with_last_event_id_and_deduplicates_replay(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                previous_gets = sum(
                    record["method"] == "GET" for record in self.server.records
                )
                delays = []
                backend = self._backend(
                    "disconnect-resume",
                    adapter_name,
                    max_retries=2,
                    retry_backoff_seconds=0,
                    sleeper=delays.append,
                )
                try:
                    _initialize(backend)
                    generation = backend.diagnostics["listener_generation"]
                    response = backend.request(
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                    )
                    gets = self.server.wait_for_method("GET", count=previous_gets + 2)
                    self.assertEqual(response["id"], 2)
                    self.assertEqual(gets[-1]["headers"]["last-event-id"], "event-1")
                    self.assertEqual(delays, [0.01])
                    self.assertEqual(backend.diagnostics["listener_generation"], generation)
                    self.assertIsNone(backend.terminal_error)
                finally:
                    backend.close()

    def test_post_410_recovers_once_and_replays_definitively_rejected_tool(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                initial_initialize_count = self.server.initialize_count
                initial_tool_count = self.server.executed_tool_calls
                initial_initialized_count = sum(
                    count
                    for key, count in self.server.profile_counts.items()
                    if key[:2] == ("initialized", "expire-once")
                )
                backend = self._backend("expire-once", adapter_name, retry_backoff_seconds=0)
                try:
                    _initialize(backend)
                    backend.request({"jsonrpc": "2.0", "method": "notifications/initialized"})
                    response = backend.request(
                        {
                            "jsonrpc": "2.0",
                            "id": "call-7",
                            "method": "tools/call",
                            "params": {"name": "echo", "arguments": {"secret": "value"}},
                        }
                    )
                    self.assertEqual(response["result"]["content"][0]["text"], "executed")
                    self.assertEqual(self.server.initialize_count, initial_initialize_count + 2)
                    self.assertEqual(self.server.executed_tool_calls, initial_tool_count + 1)
                    initialized_count = sum(
                        count
                        for key, count in self.server.profile_counts.items()
                        if key[:2] == ("initialized", "expire-once")
                    )
                    self.assertEqual(initialized_count, initial_initialized_count + 2)
                    records = [
                        record
                        for record in self.server.records
                        if record["profile"] == "expire-once"
                    ]
                    methods = [
                        json.loads(record["body"])["method"]
                        if record["method"] == "POST" and record["body"]
                        else record["method"]
                        for record in records
                    ]
                    second_initialize = len(methods) - 1 - methods[::-1].index("initialize")
                    restored_initialized = methods.index(
                        "notifications/initialized", second_initialize + 1
                    )
                    recovered_get = methods.index("GET", second_initialize + 1)
                    replay = methods.index("tools/call", second_initialize + 1)
                    self.assertLess(second_initialize, restored_initialized)
                    self.assertLess(restored_initialized, recovered_get)
                    self.assertLess(recovered_get, replay)
                    self.assertEqual(self.server.recovery_order_violations, 0)
                finally:
                    backend.close()

    def test_failed_initialized_restore_starts_no_listener_and_never_replays(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                before_deleted = len(self.server.deleted_sessions)
                before_tool_calls = sum(
                    record["profile"] == "expire-notify-fail"
                    and record["method"] == "POST"
                    and bool(record["body"])
                    and json.loads(record["body"]).get("method") == "tools/call"
                    for record in self.server.records
                )
                backend = self._backend("expire-notify-fail", adapter_name, max_retries=0)
                try:
                    _initialize(backend)
                    backend.request(
                        {"jsonrpc": "2.0", "method": "notifications/initialized"}
                    )
                    with self.assertRaises(SessionExpiredError):
                        backend.request(
                            {
                                "jsonrpc": "2.0",
                                "id": "call-7",
                                "method": "tools/call",
                                "params": {},
                            }
                        )
                    records = [
                        record
                        for record in self.server.records
                        if record["profile"] == "expire-notify-fail"
                    ]
                    recovered_gets = [
                        record
                        for record in records
                        if record["method"] == "GET"
                        and self.server.session_ordinals.get(
                            record["headers"].get("mcp-session-id", ""), 1
                        ) > 1
                    ]
                    tool_calls = [
                        record
                        for record in records
                        if record["method"] == "POST"
                        and record["body"]
                        and json.loads(record["body"]).get("method") == "tools/call"
                    ]
                    self.assertFalse(recovered_gets)
                    self.assertEqual(len(tool_calls), before_tool_calls + 1)
                    self.assertIsNone(backend.session_id)
                    self.assertNotEqual(backend.diagnostics["state"], "active")
                    self.assertEqual(backend.listener_status, "terminal")
                    self.assertEqual(len(self.server.deleted_sessions), before_deleted + 1)
                finally:
                    backend.close()

    def test_recovery_candidate_is_never_published_during_initialized_restore(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                self.server.recovery_restore_started.clear()
                self.server.release_recovery_restore.clear()
                backend = self._backend("expire-restore-block", adapter_name)
                results = []
                errors = []
                try:
                    _initialize(backend)
                    backend.request(
                        {"jsonrpc": "2.0", "method": "notifications/initialized"}
                    )

                    def recover() -> None:
                        try:
                            results.append(
                                backend.request(
                                    {
                                        "jsonrpc": "2.0",
                                        "id": "call-7",
                                        "method": "tools/call",
                                        "params": {},
                                    }
                                )
                            )
                        except Exception as exc:
                            errors.append(exc)

                    thread = threading.Thread(target=recover)
                    thread.start()
                    self.assertTrue(self.server.recovery_restore_started.wait(1))
                    observed = backend.diagnostics
                    self.assertIsNone(backend.session_id)
                    self.assertEqual(observed["state"], "recovering")
                    self.assertNotEqual(observed["listener_status"], "starting")
                    self.server.release_recovery_restore.set()
                    thread.join(2)
                    self.assertFalse(thread.is_alive())
                    self.assertFalse(errors)
                    self.assertEqual(results[0]["id"], "call-7")
                finally:
                    self.server.release_recovery_restore.set()
                    backend.close()

    def test_close_during_local_initialized_restore_never_commits_candidate(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                self.server.recovery_restore_started.clear()
                self.server.release_recovery_restore.clear()
                backend = self._backend("expire-restore-block", adapter_name)
                before_deleted = len(self.server.deleted_sessions)
                errors = []
                _initialize(backend)
                backend.request(
                    {"jsonrpc": "2.0", "method": "notifications/initialized"}
                )

                def recover() -> None:
                    try:
                        backend.request(
                            {
                                "jsonrpc": "2.0",
                                "id": "call-7",
                                "method": "tools/call",
                                "params": {},
                            }
                        )
                    except Exception as exc:
                        errors.append(exc)

                thread = threading.Thread(target=recover)
                thread.start()
                self.assertTrue(self.server.recovery_restore_started.wait(1))
                backend.close()
                self.server.release_recovery_restore.set()
                thread.join(2)
                self.assertFalse(thread.is_alive())
                self.assertEqual(len(errors), 1)
                self.assertIsInstance(errors[0], BackendClosedError)
                self.assertIsNone(backend.session_id)
                self.assertEqual(backend.diagnostics["state"], "closed")
                self.assertEqual(len(self.server.deleted_sessions), before_deleted + 1)
                snapshot = backend.evidence_snapshot()
                self.assertTrue(snapshot["session_delete_attempted"])
                self.assertTrue(snapshot["session_delete_completed"])
                recovered_gets = [
                    record
                    for record in self.server.records
                    if record["profile"] == "expire-restore-block"
                    and record["method"] == "GET"
                    and self.server.session_ordinals.get(
                        record["headers"].get("mcp-session-id", ""), 1
                    ) > 1
                ]
                self.assertFalse(recovered_gets)

    def test_failed_closed_state_candidate_delete_is_attempted_not_completed(self) -> None:
        adapter = _DeleteAdapter(500)
        adapter.open_control = lambda _method, _endpoint, **_kwargs: adapter.delete
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend("http://safe.invalid/mcp")
            with backend._state_lock:
                backend._state = SessionLifecycle.CLOSED
            backend._run_bounded_candidate_delete(
                "candidate-session-secret", ("127.0.0.1", 443)
            )
        snapshot = backend.evidence_snapshot()
        self.assertTrue(snapshot["session_delete_attempted"])
        self.assertFalse(snapshot["session_delete_completed"])
        self.assertEqual(backend.diagnostics["close_statuses"], {"delete": 500})

    def test_real_delivery_uncertainty_and_not_sent_preflight_for_both_adapters(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name, delivery="unknown-tool"):
                before = self.server.executed_tool_calls
                backend = self._backend("ambiguous-delivery", adapter_name, max_retries=2)
                try:
                    _initialize(backend)
                    with self.assertRaises(AmbiguousToolCallError):
                        backend.request(
                            {"jsonrpc": "2.0", "id": "call-7", "method": "tools/call", "params": {}}
                        )
                finally:
                    backend.close()
                self.assertEqual(self.server.executed_tool_calls, before + 1)

            with self.subTest(adapter_name=adapter_name, delivery="unknown-notification"):
                before_notifications = self.server.profile_counts.get(
                    ("received", "ambiguous-delivery", "notifications/initialized"), 0
                )
                backend = self._backend("ambiguous-delivery", adapter_name, max_retries=2)
                try:
                    _initialize(backend)
                    with self.assertRaises(AdapterRequestError):
                        backend.request(
                            {"jsonrpc": "2.0", "method": "notifications/initialized"}
                        )
                finally:
                    backend.close()
                self.assertEqual(
                    self.server.profile_counts.get(
                        ("received", "ambiguous-delivery", "notifications/initialized")
                    ),
                    before_notifications + 1,
                )

            with self.subTest(adapter_name=adapter_name, delivery="not-sent"):
                clock = _FakeClock()
                backend = StreamableHTTPBackend(
                    self.server.endpoint("preflight") + "/private-\u2603",
                    adapter_name=adapter_name,
                    timeout=2,
                    max_retries=1,
                    retry_backoff_seconds=0,
                    sleeper=clock.sleep,
                    monotonic_clock=clock.monotonic,
                )
                try:
                    with self.assertRaises(RetryBudgetExceeded) as caught:
                        backend.request(
                            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                        )
                finally:
                    backend.close()
                self.assertEqual(caught.exception.delivery_state, DeliveryState.NOT_SENT)
                self.assertEqual(caught.exception.attempts, 2)

    def test_second_post_expiry_is_terminal(self) -> None:
        backend = self._backend("expire-twice", "urllib", retry_backoff_seconds=0)
        try:
            _initialize(backend)
            with self.assertRaises(SessionExpiredError):
                backend.request(
                    {"jsonrpc": "2.0", "id": "call-7", "method": "tools/call", "params": {}}
                )
        finally:
            backend.close()

    def test_missing_initialize_template_is_terminal_and_does_not_replay(self) -> None:
        backend = self._backend("expire-once", "urllib", retry_backoff_seconds=0)
        try:
            _initialize(backend)
            with backend._state_lock:
                backend._initialize_template = None
            with self.assertRaises(SessionExpiredError):
                backend.request(
                    {"jsonrpc": "2.0", "id": "call-7", "method": "tools/call", "params": {}}
                )
            calls = [
                record
                for record in self.server.records
                if record["profile"] == "expire-once"
                and record["method"] == "POST"
                and record["body"]
                and json.loads(record["body"]).get("method") == "tools/call"
            ]
            self.assertEqual(len(calls), 1)
            self.assertEqual(backend.diagnostics["terminal_error"], "SessionExpiredError")
        finally:
            backend.close()

    def test_failed_reinitialize_is_terminal_and_never_replays_original(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                before_calls = sum(
                    record["profile"] == "reinit-fail"
                    and record["method"] == "POST"
                    and bool(record["body"])
                    and json.loads(record["body"]).get("method") == "tools/list"
                    for record in self.server.records
                )
                backend = self._backend(
                    "reinit-fail", adapter_name, max_retries=0, retry_backoff_seconds=0
                )
                try:
                    _initialize(backend)
                    with self.assertRaises(SessionExpiredError):
                        backend.request(
                            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                        )
                    calls = [
                        record
                        for record in self.server.records
                        if record["profile"] == "reinit-fail"
                        and record["method"] == "POST"
                        and record["body"]
                        and json.loads(record["body"]).get("method") == "tools/list"
                    ]
                    self.assertEqual(len(calls), before_calls + 1)
                    self.assertEqual(backend.diagnostics["terminal_error"], "SessionExpiredError")
                finally:
                    backend.close()

    def test_ambiguous_tool_profile_executes_once_for_both_adapters(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                before = self.server.executed_tool_calls
                backend = self._backend("ambiguous-tool", adapter_name, max_retries=3)
                try:
                    _initialize(backend)
                    with self.assertRaises(AmbiguousToolCallError) as caught:
                        backend.request(
                            {
                                "jsonrpc": "2.0",
                                "id": "call-7",
                                "method": "tools/call",
                                "params": {"arguments": {"token": "do-not-leak"}},
                            }
                        )
                    self.assertEqual(caught.exception.attempts, 1)
                    self.assertEqual(self.server.executed_tool_calls, before + 1)
                    self.assertNotIn("do-not-leak", str(caught.exception))
                finally:
                    backend.close()

    def test_listener_expiry_recovers_and_replays_pending_safe_request(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                before = self.server.initialize_count
                before_calls = sum(
                    record["profile"] == "listener-expire"
                    and record["method"] == "POST"
                    and bool(record["body"])
                    and json.loads(record["body"]).get("method") == "tools/list"
                    for record in self.server.records
                )
                backend = self._backend(
                    "listener-expire", adapter_name, max_retries=1, retry_backoff_seconds=0
                )
                try:
                    _initialize(backend)
                    response = backend.request(
                        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                    )
                    self.assertEqual(response["id"], 2)
                    self.assertEqual(self.server.initialize_count, before + 2)
                    calls = [
                        record
                        for record in self.server.records
                        if record["profile"] == "listener-expire"
                        and record["method"] == "POST"
                        and record["body"]
                        and json.loads(record["body"]).get("method") == "tools/list"
                    ]
                    self.assertEqual(len(calls), before_calls + 2)
                    self.assertEqual(backend.diagnostics["retired_listener_count"], 0)
                    self.assertEqual(backend.diagnostics["listener_count"], 1)
                finally:
                    backend.close()

    def test_listener_expiry_makes_pending_tool_ambiguous_without_recovery(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                before_init = self.server.initialize_count
                before_exec = self.server.executed_tool_calls
                backend = self._backend(
                    "listener-expire", adapter_name, max_retries=1, retry_backoff_seconds=0
                )
                try:
                    _initialize(backend)
                    with self.assertRaises(AmbiguousToolCallError):
                        backend.request(
                            {"jsonrpc": "2.0", "id": "call-7", "method": "tools/call", "params": {}}
                        )
                    self.assertEqual(self.server.initialize_count, before_init + 1)
                    self.assertEqual(self.server.executed_tool_calls, before_exec + 1)
                finally:
                    backend.close()

    def test_idle_listener_expiry_is_recovered_by_one_request_owner(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                before = self.server.initialize_count
                backend = self._backend(
                    "listener-expire", adapter_name, max_retries=1, retry_backoff_seconds=0
                )
                try:
                    _initialize(backend)
                    backend.request({"jsonrpc": "2.0", "method": "notifications/initialized"})
                    deadline = time.monotonic() + 1
                    while backend.listener_status != "recovery-needed" and time.monotonic() < deadline:
                        time.sleep(0.005)
                    results = []
                    errors = []

                    def request_tools(request_id: int) -> None:
                        try:
                            results.append(
                                backend.request(
                                    {"jsonrpc": "2.0", "id": request_id, "method": "tools/list"}
                                )
                            )
                        except Exception as exc:
                            errors.append(exc)

                    threads = [threading.Thread(target=request_tools, args=(value,)) for value in (2, 3)]
                    for thread in threads:
                        thread.start()
                    for thread in threads:
                        thread.join(2)
                    self.assertFalse(errors)
                    self.assertEqual(sorted(item["id"] for item in results), [2, 3])
                    self.assertEqual(self.server.initialize_count, before + 2)
                finally:
                    backend.close()

    def test_listener_retry_exhaustion_is_terminal_but_405_is_unsupported(self) -> None:
        for profile, expected_status, expected_error in (
            ("listener-exhaust", "terminal", RetryBudgetExceeded),
            ("get-unsupported", "unsupported", None),
        ):
            for adapter_name in ("httpx", "urllib"):
                with self.subTest(profile=profile, adapter_name=adapter_name):
                    backend = self._backend(
                        profile, adapter_name, max_retries=1, retry_backoff_seconds=0
                    )
                    try:
                        _initialize(backend)
                        deadline = time.monotonic() + 1
                        while backend.listener_status not in {expected_status, "terminal"}:
                            if time.monotonic() >= deadline:
                                self.fail("listener did not reach a bounded state")
                            time.sleep(0.005)
                        self.assertEqual(backend.listener_status, expected_status)
                        if expected_error is None:
                            self.assertIsNone(backend.terminal_error)
                            self.assertEqual(backend.evidence_snapshot()["retry_count"], 0)
                        else:
                            self.assertIsInstance(backend.terminal_error, expected_error)
                            self.assertEqual(backend.evidence_snapshot()["retry_count"], 1)
                    finally:
                        backend.close()

    def test_json_session_headers_notification_and_close(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("json", adapter_name)
                try:
                    initialized = _initialize(backend)
                    self.assertEqual(initialized["result"]["serverInfo"]["version"], "0.2.0")
                    session_id = backend.session_id
                    self.assertTrue(session_id.startswith("session-"))
                    self.assertIsNone(
                        backend.request({"jsonrpc": "2.0", "method": "notifications/initialized"})
                    )
                    tools = backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                    self.assertEqual(tools["result"]["tools"][0]["name"], "echo")
                    post = self.server.wait_for_method("POST")[-1]
                    self.assertEqual(post["headers"]["mcp-session-id"], session_id)
                    self.assertEqual(post["headers"]["mcp-protocol-version"], "2025-06-18")
                finally:
                    backend.close()

    def test_pre_initialize_session_header_is_ignored(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("rogue-preinit", adapter_name)
                try:
                    tools = backend.request({"jsonrpc": "2.0", "id": 9, "method": "tools/list"})
                    self.assertEqual(tools["id"], 9)
                    self.assertIsNone(backend.session_id)
                    self.assertEqual(backend.diagnostics["state"], "new")
                    self.assertFalse(backend.listener_alive)
                    self.assertFalse(
                        backend.evidence_snapshot()["session_header_observed"]
                    )
                    self.assertEqual(
                        sum(record["method"] == "GET" for record in self.server.records),
                        0,
                    )
                finally:
                    backend.close()

    def test_initialize_error_does_not_activate_response_session(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("init-error", adapter_name)
                try:
                    response = _initialize(backend)
                    self.assertIn("error", response)
                    self.assertIsNone(backend.session_id)
                    self.assertEqual(backend.diagnostics["state"], "new")
                    self.assertFalse(backend.listener_alive)
                    self.assertFalse(
                        backend.evidence_snapshot()["session_header_observed"]
                    )
                finally:
                    backend.close()

    def test_accepted_post_is_completed_by_get_sse(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("stream", adapter_name)
                try:
                    _initialize(backend)
                    session_id = backend.session_id
                    tools = backend.request({"jsonrpc": "2.0", "id": "call-7", "method": "tools/list"})
                    self.assertEqual(tools["id"], "call-7")
                    self.assertEqual(backend.evidence_snapshot()["response_mode"], "mixed")
                    get = self.server.wait_for_method("GET")[-1]
                    self.assertEqual(get["headers"]["mcp-session-id"], backend.session_id)
                    self.assertEqual(get["headers"]["accept"], "text/event-stream")
                finally:
                    backend.close()
                deletes = self.server.wait_for_method("DELETE")
                self.assertEqual(deletes[-1]["headers"]["mcp-session-id"], session_id)

    def test_finite_post_sse(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("post-sse", adapter_name)
                try:
                    initialized = _initialize(backend)
                    self.assertEqual(initialized["id"], 1)
                finally:
                    backend.close()

    def test_success_body_requires_supported_content_type(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            for profile in ("text-json", "missing-content-type"):
                with self.subTest(adapter_name=adapter_name, profile=profile):
                    backend = self._backend(profile, adapter_name)
                    try:
                        with self.assertRaises(MCPHTTPProtocolError) as caught:
                            _initialize(backend)
                        self.assertNotIn(self.server.endpoint(profile), str(caught.exception))
                        self.assertIsNone(backend.session_id)
                        self.assertEqual(backend.diagnostics["state"], "new")
                    finally:
                        backend.close()

    def test_json_content_type_allows_case_and_parameters(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("json-content-type-params", adapter_name)
                try:
                    self.assertEqual(_initialize(backend)["id"], 1)
                    self.assertTrue(backend.session_id)
                finally:
                    backend.close()

    def test_fragmented_utf8_get_event(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("fragmented", adapter_name)
                try:
                    _initialize(backend)
                    tools = backend.request({"jsonrpc": "2.0", "id": 8, "method": "tools/list"})
                    self.assertIn("你好", tools["result"]["tools"][0]["description"])
                finally:
                    backend.close()

    def test_get_unsupported_keeps_json_post_and_id_wait_uses_request_deadline(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("get-unsupported", adapter_name)
                try:
                    _initialize(backend)
                    self.server.wait_for_method("GET")
                    deadline = time.monotonic() + 1
                    while backend.listener_status == "starting" and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertEqual(backend.listener_status, "unsupported")
                    tools = backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                    self.assertEqual(tools["id"], 2)
                    started = time.monotonic()
                    with self.assertRaises(TimeoutError) as caught:
                        backend.request({"jsonrpc": "2.0", "id": 3, "method": "wait"})
                    self.assertLess(time.monotonic() - started, 1.2)
                    self.assertNotIn(self.server.endpoint("get-unsupported"), str(caught.exception))
                finally:
                    backend.close()

    def test_first_unknown_response_id_fails_closed_without_advancing_queue_or_cursor(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            for method in ("tools/list", "tools/call"):
                with self.subTest(adapter_name=adapter_name, method=method):
                    backend = self._backend(
                        "wrong-id",
                        adapter_name,
                        timeout=0.25,
                        event_queue_capacity=1,
                    )
                    try:
                        _initialize(backend)
                        generation = backend.diagnostics["listener_generation"]
                        with self.assertRaises(MCPHTTPProtocolError):
                            backend.request(
                                {"jsonrpc": "2.0", "id": "call-1", "method": method}
                            )
                        diagnostics = backend.diagnostics
                        self.assertEqual(diagnostics["queue_depth"], 0)
                        self.assertEqual(backend.listener_status, "terminal")
                        self.assertIsInstance(backend.terminal_error, MCPHTTPProtocolError)
                        self.assertEqual(diagnostics["listener_generation"], generation)
                        self.assertIsNone(backend._last_event_id)
                        self.assertIsNone(backend._last_dispatched_event_id)
                        post_count = len(self.server.wait_for_method("POST"))
                        with self.assertRaises(MCPHTTPProtocolError):
                            backend.request(
                                {
                                    "jsonrpc": "2.0",
                                    "id": "call-2",
                                    "method": "tools/list",
                                }
                            )
                        self.assertEqual(len(self.server.wait_for_method("POST")), post_count)
                    finally:
                        backend.close()

    def test_changed_session_replaces_listener_generation(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                backend = self._backend("stream", adapter_name)
                try:
                    previous_get_count = sum(
                        record["method"] == "GET" for record in self.server.records
                    )
                    _initialize(backend, 1)
                    first_session = backend.session_id
                    first_generation = backend.diagnostics["listener_generation"]
                    _initialize(backend, 2)
                    second_session = backend.session_id
                    self.assertNotEqual(first_session, second_session)
                    self.assertGreater(backend.diagnostics["listener_generation"], first_generation)
                    gets = self.server.wait_for_method("GET", count=previous_get_count + 2)
                    self.assertEqual(
                        [record["headers"]["mcp-session-id"] for record in gets[-2:]],
                        [first_session, second_session],
                    )
                    tools = backend.request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
                    self.assertEqual(tools["id"], 3)
                finally:
                    backend.close()

    def test_diagnostics_and_header_snapshots_are_safe_copies(self) -> None:
        backend = self._backend("json", "urllib")
        try:
            _initialize(backend)
            request_headers = backend.last_request_headers
            response_headers = backend.last_response_headers
            diagnostics = backend.diagnostics
            request_headers["authorization"] = "secret"
            response_headers["set-cookie"] = "secret"
            diagnostics["session_id"] = "secret"
            self.assertNotIn("authorization", backend.last_request_headers)
            self.assertNotIn("set-cookie", backend.last_response_headers)
            self.assertNotIn("session_id", backend.diagnostics)
            self.assertNotIn(backend.session_id, repr(backend.diagnostics))
            self.assertEqual(backend.last_request_headers["content-type"], "application/json")
            self.assertIn("content-type", backend.last_response_headers)
        finally:
            backend.close()

    def test_evidence_snapshot_records_safe_stateful_json_lifecycle(self) -> None:
        backend = self._backend("json", "urllib")
        expected_keys = {
            "response_mode",
            "session_header_observed",
            "session_mode",
            "retry_count",
            "recovery_count",
            "listener_started",
            "close_completed",
            "session_delete_attempted",
            "session_delete_completed",
        }
        initial = backend.evidence_snapshot()
        self.assertEqual(set(initial), expected_keys)
        self.assertEqual(
            initial,
            {
                "response_mode": "none",
                "session_header_observed": False,
                "session_mode": "stateless",
                "retry_count": 0,
                "recovery_count": 0,
                "listener_started": False,
                "close_completed": False,
                "session_delete_attempted": False,
                "session_delete_completed": False,
            },
        )
        initial["retry_count"] = 99
        self.assertEqual(backend.evidence_snapshot()["retry_count"], 0)
        session_id = None
        try:
            _initialize(backend)
            session_id = backend.session_id
            active = backend.evidence_snapshot()
            self.assertEqual(active["response_mode"], "json")
            self.assertTrue(active["session_header_observed"])
            self.assertEqual(active["session_mode"], "stateful")
            self.assertEqual(active["retry_count"], 0)
            self.assertEqual(active["recovery_count"], 0)
            self.assertTrue(active["listener_started"])
            self.assertFalse(active["close_completed"])
            self.assertFalse(active["session_delete_attempted"])
            self.assertFalse(active["session_delete_completed"])
        finally:
            backend.close()
        closed = backend.evidence_snapshot()
        self.assertTrue(closed["close_completed"])
        self.assertTrue(closed["session_delete_attempted"])
        self.assertTrue(closed["session_delete_completed"])
        serialized = json.dumps(closed, sort_keys=True)
        self.assertNotIn(session_id, serialized)
        self.assertNotIn("127.0.0.1", serialized)
        self.assertNotIn("content-type", serialized)

    def test_evidence_snapshot_records_stateless_sse_without_delete(self) -> None:
        adapter = _ScriptedRetryAdapter(
            [
                _FakeExchange(
                    200,
                    {"content-type": "text/event-stream", "x-secret": "header-secret"},
                    [
                        b"id: event-secret\n"
                        b"data: {\"jsonrpc\":\"2.0\",\"id\":2,"
                        b"\"result\":{\"secret\":\"body-secret\"}}\n\n"
                    ],
                    peer_address=("127.0.0.1", 443),
                )
            ]
        )
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/private-component?token=endpoint-secret"
            )
        response = backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(response["id"], 2)
        backend.close()
        snapshot = backend.evidence_snapshot()
        self.assertEqual(snapshot["response_mode"], "sse")
        self.assertFalse(snapshot["session_header_observed"])
        self.assertEqual(snapshot["session_mode"], "stateless")
        self.assertFalse(snapshot["listener_started"])
        self.assertTrue(snapshot["close_completed"])
        self.assertFalse(snapshot["session_delete_attempted"])
        self.assertFalse(snapshot["session_delete_completed"])
        serialized = json.dumps(snapshot, sort_keys=True)
        for secret in (
            "event-secret",
            "header-secret",
            "body-secret",
            "127.0.0.1",
            "private-component",
            "endpoint-secret",
        ):
            self.assertNotIn(secret, serialized)

    def test_evidence_snapshot_records_mixed_post_response_modes(self) -> None:
        adapter = _ScriptedRetryAdapter(
            [
                _FakeExchange(
                    200,
                    {"content-type": "application/json"},
                    [b'{"jsonrpc":"2.0","id":1,"result":{}}'],
                ),
                _FakeExchange(
                    200,
                    {"content-type": "text/event-stream"},
                    [b'data: {"jsonrpc":"2.0","id":2,"result":{}}\n\n'],
                ),
            ]
        )
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend("http://safe.invalid/mcp")
        try:
            backend.request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            self.assertEqual(backend.evidence_snapshot()["response_mode"], "json")
            backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            self.assertEqual(backend.evidence_snapshot()["response_mode"], "mixed")
        finally:
            backend.close()

    def test_evidence_snapshot_counts_only_executed_retry(self) -> None:
        adapter = _ScriptedRetryAdapter(
            [
                _FakeExchange(503, {"retry-after": "0"}),
                _FakeExchange(
                    200,
                    {"content-type": "application/json"},
                    [b'{"jsonrpc":"2.0","id":2,"result":{}}'],
                ),
            ]
        )
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp", max_retries=1, retry_backoff_seconds=0
            )
        try:
            backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            snapshot = backend.evidence_snapshot()
            self.assertEqual(snapshot["retry_count"], 1)
            self.assertEqual(snapshot["recovery_count"], 0)
        finally:
            backend.close()

    def test_evidence_snapshot_counts_only_executed_recovery(self) -> None:
        adapter = _RecoveryCleanupAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp", timeout=1, listener_join_timeout=0.05
            )
        try:
            _initialize(backend)
            deadline = time.monotonic() + 1
            while backend.listener_status != "listening" and time.monotonic() < deadline:
                time.sleep(0.005)
            response = backend.request(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
            )
            self.assertEqual(response["id"], 2)
            snapshot = backend.evidence_snapshot()
            self.assertEqual(snapshot["retry_count"], 0)
            self.assertEqual(snapshot["recovery_count"], 1)
        finally:
            backend.close()

    def test_constructor_jsonrpc_and_closed_validation_is_safe(self) -> None:
        invalid_options = [
            {"timeout": True},
            {"timeout": 0},
            {"max_retries": True},
            {"max_retries": -1},
            {"max_retries": 101},
            {"event_queue_capacity": 0},
            {"event_queue_capacity": 1_000_001},
            {"max_event_bytes": False},
            {"listener_join_timeout": 0},
        ]
        for options in invalid_options:
            with self.subTest(options=options), self.assertRaises((TypeError, ValueError)):
                StreamableHTTPBackend(self.server.endpoint("json"), **options)
        backend = self._backend("json", "urllib")
        with self.assertRaises((TypeError, ValueError, MCPHTTPProtocolError)):
            backend.request({"jsonrpc": "1.0", "id": 1, "method": "tools/list"})
        backend.close()
        with self.assertRaises(BackendClosedError):
            backend.request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})

    def test_close_is_concurrent_idempotent_and_deletes_once(self) -> None:
        backend = self._backend("stream", "urllib")
        _initialize(backend)
        self.server.wait_for_method("GET")
        threads = [threading.Thread(target=backend.close) for _ in range(16)]
        started = time.monotonic()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual(len(self.server.wait_for_method("DELETE")), 1)
        self.assertEqual(backend.listener_status, "closed")
        self.assertFalse(backend.listener_alive)
        self.assertIsNone(backend.session_id)
        self.assertEqual(backend.diagnostics["state"], "closed")
        self.assertEqual(backend.diagnostics["mailbox_count"], 0)
        self.assertEqual(backend.diagnostics["pending_count"], 0)

    def test_close_uses_one_total_listener_join_budget(self) -> None:
        adapter = _ScriptedRetryAdapter([])
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                close_timeout=0.02,
                listener_join_timeout=0.05,
            )
        release = threading.Event()
        threads = [threading.Thread(target=release.wait, args=(1,), daemon=True) for _ in range(4)]
        for thread in threads:
            thread.start()
        with backend._condition:
            backend._listener_thread = threads[0]
            backend._retired_listeners.extend(
                (thread, None, threading.Event()) for thread in threads[1:]
            )
        started = time.monotonic()
        backend.close()
        elapsed = time.monotonic() - started
        release.set()
        for thread in threads:
            thread.join(timeout=0.3)
        self.assertLess(elapsed, 0.11)

    def test_stalled_delete_and_adapter_close_share_bounded_close_deadline(self) -> None:
        adapter = _StallingCleanupAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                close_timeout=0.04,
                listener_join_timeout=0.04,
            )
        with backend._condition:
            backend._state = SessionLifecycle.ACTIVE
            backend._session_id = "sensitive-session"
            backend._session_peer_address = ("127.0.0.1", 1)
        started = time.monotonic()
        backend.close()
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 0.13)
        self.assertEqual(adapter.delete_calls, 1)
        self.assertEqual(adapter.close_calls, 1)
        self.assertTrue(adapter.delete_started.is_set())
        self.assertTrue(adapter.close_started.is_set())
        self.assertEqual(backend.diagnostics["state"], "closed")
        self.assertNotIn("sensitive-session", repr(backend.diagnostics))
        self.assertIn("delete_timeout", backend.diagnostics["close_errors"])
        self.assertFalse(backend.evidence_snapshot()["session_delete_completed"])
        adapter.release.set()
        deadline = time.monotonic() + 1
        while backend.diagnostics["delete_worker_alive"] and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertFalse(backend.diagnostics["delete_worker_alive"])
        self.assertIn("delete_timeout", backend.diagnostics["close_errors"])
        self.assertFalse(backend.evidence_snapshot()["session_delete_completed"])

    def test_successful_delete_worker_that_exits_late_remains_incomplete(self) -> None:
        adapter = _DeleteAdapter(204)
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                close_timeout=0.04,
                listener_join_timeout=0.04,
            )
        _initialize(backend)
        delete_succeeded = threading.Event()
        allow_delete_join = threading.Event()
        release_worker = threading.Event()
        original_delete_session = backend._delete_session
        original_join = threading.Thread.join

        def delayed_worker_return(*args, **kwargs) -> None:
            original_delete_session(*args, **kwargs)
            delete_succeeded.set()
            release_worker.wait(1)

        def controlled_join(thread: threading.Thread, timeout: float | None = None) -> None:
            if thread.name == "traceguard-mcp-http-delete":
                allow_delete_join.wait(1)
                return
            original_join(thread, timeout)

        close_thread = threading.Thread(target=backend.close)
        try:
            with (
                patch.object(backend, "_delete_session", side_effect=delayed_worker_return),
                patch.object(threading.Thread, "join", controlled_join),
            ):
                close_thread.start()
                self.assertTrue(delete_succeeded.wait(1))
                allow_delete_join.set()
                close_thread.join(1)
            self.assertFalse(close_thread.is_alive())
            self.assertIn("delete_timeout", backend.diagnostics["close_errors"])
            self.assertFalse(backend.evidence_snapshot()["session_delete_completed"])
        finally:
            allow_delete_join.set()
            release_worker.set()
            original_join(close_thread, 1)
        deadline = time.monotonic() + 1
        while backend.diagnostics["delete_worker_alive"] and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertFalse(backend.diagnostics["delete_worker_alive"])
        self.assertIn("delete_timeout", backend.diagnostics["close_errors"])
        self.assertFalse(backend.evidence_snapshot()["session_delete_completed"])

    def test_close_finalizes_state_when_every_transport_cleanup_stage_raises(self) -> None:
        adapter = _FailingCloseAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                adapter_name="urllib",
                timeout=0.5,
                listener_join_timeout=0.2,
                close_timeout=0.2,
            )
        _initialize(backend)
        deadline = time.monotonic() + 1
        while not backend.listener_alive and time.monotonic() < deadline:
            time.sleep(0.01)
        request_errors: list[BaseException] = []

        def wait_for_response() -> None:
            try:
                backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            except BaseException as exc:
                request_errors.append(exc)

        waiter = threading.Thread(target=wait_for_response)
        waiter.start()
        deadline = time.monotonic() + 1
        while backend.diagnostics["pending_count"] != 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        backend.close()
        waiter.join(timeout=1)
        backend.close()
        self.assertFalse(waiter.is_alive())
        self.assertEqual(len(request_errors), 1)
        self.assertIsInstance(request_errors[0], BackendClosedError)
        self.assertEqual(adapter.close_calls, 1)
        self.assertEqual(adapter.delete_calls, 1)
        self.assertIsNone(backend.session_id)
        self.assertFalse(backend.listener_alive)
        self.assertEqual(backend.listener_status, "closed")
        diagnostics = backend.diagnostics
        self.assertEqual(diagnostics["state"], "closed")
        self.assertEqual(diagnostics["mailbox_count"], 0)
        self.assertEqual(diagnostics["pending_count"], 0)
        self.assertEqual(
            set(diagnostics["close_errors"]),
            {"listener_cleanup", "listener_exchange", "delete", "adapter"},
        )
        self.assertNotIn("sensitive", repr(diagnostics))
        snapshot = backend.evidence_snapshot()
        self.assertTrue(snapshot["close_completed"])
        self.assertTrue(snapshot["session_delete_attempted"])
        self.assertFalse(snapshot["session_delete_completed"])

    def test_close_cannot_finish_before_published_listener_thread_starts(self) -> None:
        adapter = _FailingCloseAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                adapter_name="urllib",
                timeout=0.5,
                listener_join_timeout=0.2,
                close_timeout=0.2,
            )
        entered_start = threading.Event()
        release_start = threading.Event()
        original_start = threading.Thread.start

        def delayed_listener_start(thread: threading.Thread) -> None:
            if thread.name.startswith("traceguard-mcp-http-"):
                entered_start.set()
                release_start.wait(1)
            original_start(thread)

        initializer = threading.Thread(target=_initialize, args=(backend,))
        closer = threading.Thread(target=backend.close)
        with patch.object(threading.Thread, "start", delayed_listener_start):
            initializer.start()
            self.assertTrue(entered_start.wait(1))
            closer.start()
            time.sleep(0.05)
            self.assertTrue(closer.is_alive())
            release_start.set()
            initializer.join(timeout=1)
            closer.join(timeout=1)
        self.assertFalse(initializer.is_alive())
        self.assertFalse(closer.is_alive())
        self.assertFalse(backend.listener_alive)
        self.assertEqual(backend.diagnostics["state"], "closed")

    def test_close_wins_initialize_response_commit_race(self) -> None:
        adapter = _InitializeCloseRaceAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend("http://safe.invalid/mcp", adapter_name="urllib")
        results: list[object] = []

        def initialize() -> None:
            try:
                results.append(_initialize(backend))
            except BaseException as exc:
                results.append(exc)

        request_thread = threading.Thread(target=initialize)
        request_thread.start()
        self.assertTrue(adapter.response.read_started.wait(1))
        backend.close()
        adapter.response.release_body.set()
        request_thread.join(timeout=1)
        self.assertFalse(request_thread.is_alive())
        self.assertEqual(len(results), 1)
        self.assertIsInstance(results[0], BackendClosedError)
        self.assertEqual(backend.diagnostics["state"], "closed")
        self.assertIsNone(backend.session_id)
        self.assertFalse(backend.listener_alive)

    def test_delete_stream_is_not_drained_and_close_remains_bounded(self) -> None:
        adapter = _DeleteAdapter(204)
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                adapter_name="urllib",
                close_timeout=0.05,
                listener_join_timeout=0.05,
            )
        _initialize(backend)
        started = time.monotonic()
        backend.close()
        self.assertLess(time.monotonic() - started, 0.3)
        self.assertFalse(adapter.delete.iterated)
        self.assertTrue(adapter.closed)
        self.assertEqual(backend.diagnostics["state"], "closed")

    def test_delete_non_success_records_safe_status_and_still_closes(self) -> None:
        adapter = _DeleteAdapter(500, delete_close_error=True)
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend("http://safe.invalid/mcp", adapter_name="urllib")
        _initialize(backend)
        backend.close()
        diagnostics = backend.diagnostics
        self.assertEqual(diagnostics["state"], "closed")
        self.assertIn("delete", diagnostics["close_errors"])
        self.assertEqual(diagnostics["close_statuses"], {"delete": 500})
        self.assertFalse(adapter.delete.iterated)
        self.assertNotIn("delete-body-secret", repr(diagnostics))
        snapshot = backend.evidence_snapshot()
        self.assertTrue(snapshot["close_completed"])
        self.assertTrue(snapshot["session_delete_attempted"])
        self.assertFalse(snapshot["session_delete_completed"])

    def test_delete_slow_drip_headers_obey_absolute_close_timeout(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                self.server.release_slow_delete.clear()
                self.server.slow_delete_started.clear()
                self.server.slow_delete_finished.clear()
                backend = StreamableHTTPBackend(
                    self.server.endpoint("slow-delete"),
                    adapter_name=adapter_name,
                    timeout=0.3,
                    close_timeout=0.05,
                    listener_join_timeout=0.1,
                )
                _initialize(backend)
                session_id = backend.session_id
                close_thread = threading.Thread(target=backend.close)
                started = time.monotonic()
                close_thread.start()
                self.assertTrue(self.server.slow_delete_started.wait(1))
                close_thread.join(timeout=0.3)
                bounded = not close_thread.is_alive()
                elapsed = time.monotonic() - started
                self.server.release_slow_delete.set()
                close_thread.join(timeout=2)
                self.assertTrue(bounded)
                self.assertLess(elapsed, 0.3)
                self.assertFalse(close_thread.is_alive())
                self.assertEqual(backend.diagnostics["state"], "closed")
                self.assertIn("delete_timeout", backend.diagnostics["close_errors"])
                self.assertFalse(backend.diagnostics["delete_worker_alive"])
                self.assertTrue(self.server.slow_delete_finished.wait(2))
                deadline = time.monotonic() + 2
                while backend.diagnostics["delete_worker_alive"] and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertFalse(backend.diagnostics["delete_worker_alive"])
                self.assertNotIn(session_id, repr(backend.diagnostics))

    def test_close_cancels_listener_slow_drip_response_headers(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                self.server.release_slow_listener.clear()
                self.server.slow_listener_started.clear()
                self.server.slow_listener_finished.clear()
                backend = StreamableHTTPBackend(
                    self.server.endpoint("slow-listener"),
                    adapter_name=adapter_name,
                    timeout=1.0,
                    close_timeout=0.05,
                    listener_join_timeout=0.2,
                )
                _initialize(backend)
                self.assertTrue(self.server.slow_listener_started.wait(1))
                started = time.monotonic()
                backend.close()
                elapsed = time.monotonic() - started
                self.server.release_slow_listener.set()
                self.assertLess(elapsed, 0.4)
                self.assertFalse(backend.listener_alive)
                self.assertEqual(backend.diagnostics["state"], "closed")
                self.assertTrue(self.server.slow_listener_finished.wait(2))

    def test_control_cancellation_stress_leaves_no_threads_or_fds(self) -> None:
        baseline_fds = len(os.listdir("/proc/self/fd"))
        for adapter_name in ("httpx", "urllib"):
            for _iteration in range(5):
                self.server.release_slow_delete.clear()
                self.server.slow_delete_started.clear()
                self.server.slow_delete_finished.clear()
                backend = StreamableHTTPBackend(
                    self.server.endpoint("slow-delete"),
                    adapter_name=adapter_name,
                    timeout=0.3,
                    close_timeout=0.03,
                    listener_join_timeout=0.1,
                )
                _initialize(backend)
                backend.close()
                self.server.release_slow_delete.set()
                self.assertTrue(self.server.slow_delete_finished.wait(1))
                self.assertFalse(backend.listener_alive)
                self.assertFalse(backend.diagnostics["delete_worker_alive"])
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            leaked = [
                thread
                for thread in threading.enumerate()
                if thread.name.startswith("traceguard-mcp-http-")
            ]
            if not leaked:
                break
            time.sleep(0.01)
        self.assertEqual(leaked, [])
        gc.collect()
        deadline = time.monotonic() + 2
        while len(os.listdir("/proc/self/fd")) > baseline_fds + 4 and time.monotonic() < deadline:
            time.sleep(0.01)
            gc.collect()
        self.assertLessEqual(len(os.listdir("/proc/self/fd")), baseline_fds + 4)

    def test_initialized_control_requests_use_pinned_peer_without_dns(self) -> None:
        peer = ("127.0.0.1", self.server._server.server_address[1])
        previous_gets = 0
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                adapter = _PinnedControlAdapter(peer, adapter_name)
                with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
                    backend = StreamableHTTPBackend(
                        self.server.endpoint("get-unsupported"),
                        adapter_name=adapter_name,
                        timeout=0.5,
                        close_timeout=0.2,
                    )
                with patch("socket.getaddrinfo", side_effect=AssertionError("resolver called")) as resolver:
                    _initialize(backend)
                    previous_gets += 1
                    self.server.wait_for_method("GET", count=previous_gets)
                    backend.close()
                resolver.assert_not_called()
                self.assertEqual(adapter.resolved_addresses, [peer, peer])
                diagnostics = backend.diagnostics
                self.assertNotIn(str(peer), repr(diagnostics))
                self.assertNotIn("pinned-session", repr(diagnostics))

    def test_session_rotation_rebinds_control_peer_to_new_post_connection(self) -> None:
        adapter = _PeerRotationAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend("http://safe.invalid/mcp", adapter_name="urllib")
        _initialize(backend, 1)
        deadline = time.monotonic() + 1
        while len(adapter.control_calls) < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        _initialize(backend, 2)
        deadline = time.monotonic() + 1
        while len(adapter.control_calls) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        backend.close()
        self.assertEqual(
            adapter.control_calls,
            [
                ("GET", ("127.0.0.1", 11_111)),
                ("GET", ("127.0.0.1", 22_222)),
                ("DELETE", ("127.0.0.1", 22_222)),
            ],
        )
        self.assertNotIn("11111", repr(backend.diagnostics))
        self.assertNotIn("22222", repr(backend.diagnostics))

    def test_many_successful_rotations_prune_retired_listener_ownership(self) -> None:
        for adapter_name in ("httpx", "urllib"):
            with self.subTest(adapter_name=adapter_name):
                baseline_fds = len(os.listdir("/proc/self/fd"))
                record_start = len(self.server.records)
                backend = self._backend("rotation-stress", adapter_name, timeout=1.0)
                _initialize(backend, 1)
                try:
                    for request_id in range(2, 52):
                        self.assertEqual(_initialize(backend, request_id)["id"], request_id)
                        deadline = time.monotonic() + 1
                        while time.monotonic() < deadline:
                            diagnostics = backend.diagnostics
                            if (
                                diagnostics["listener_status"] == "listening"
                                and diagnostics["cleanup_worker_count"] == 0
                            ):
                                break
                            time.sleep(0.002)
                        diagnostics = backend.diagnostics
                        self.assertEqual(diagnostics["retired_listener_count"], 0)
                        self.assertEqual(diagnostics["listener_count"], 1)
                        self.assertEqual(diagnostics["cleanup_worker_count"], 0)
                        self.assertLessEqual(len(os.listdir("/proc/self/fd")), baseline_fds + 8)

                    started = time.monotonic()
                    backend.close()
                    self.assertLess(time.monotonic() - started, 0.3)
                finally:
                    backend.close()

                records = self.server.records[record_start:]
                self.assertEqual(sum(record["method"] == "DELETE" for record in records), 1)
                self.assertEqual(backend.diagnostics["retired_listener_count"], 0)
                self.assertEqual(backend.diagnostics["listener_count"], 0)
                self.assertEqual(backend.diagnostics["cleanup_worker_count"], 0)
                self.assertEqual(backend._owned_threads_snapshot(), ())
                deadline = time.monotonic() + 1
                while (
                    len(os.listdir("/proc/self/fd")) > baseline_fds + 4
                    and time.monotonic() < deadline
                ):
                    gc.collect()
                    time.sleep(0.01)
                self.assertLessEqual(len(os.listdir("/proc/self/fd")), baseline_fds + 4)

    def test_session_rotation_clears_terminal_from_old_generation(self) -> None:
        adapter = _RotationAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                adapter_name="urllib",
                listener_join_timeout=0.1,
            )
        try:
            _initialize(backend, 1)
            rotation_results: list[object] = []

            def rotate() -> None:
                try:
                    rotation_results.append(_initialize(backend, 2))
                except BaseException as exc:
                    rotation_results.append(exc)

            rotation_thread = threading.Thread(target=rotate)
            rotation_thread.start()
            self.assertTrue(adapter.rotation_response.read_started.wait(1))
            adapter.old_listener.close()
            deadline = time.monotonic() + 1
            while backend.terminal_error is None and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertIsInstance(backend.terminal_error, RetryBudgetExceeded)
            adapter.rotation_response.release_body.set()
            rotation_thread.join(timeout=1)
            self.assertFalse(rotation_thread.is_alive())
            self.assertEqual(rotation_results[0]["id"], 2)
            self.assertIsNone(backend.terminal_error)
            self.assertEqual(backend.session_id, "session-new")
            self.assertEqual(backend.request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})["id"], 3)
        finally:
            backend.close()

    def test_old_eof_after_rotation_generation_increment_is_ignored(self) -> None:
        adapter = _RotationAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                adapter_name="urllib",
                listener_join_timeout=0.1,
            )
        try:
            _initialize(backend, 1)
            rotation_results: list[object] = []
            rotation_thread = threading.Thread(
                target=lambda: rotation_results.append(_initialize(backend, 2))
            )
            rotation_thread.start()
            self.assertTrue(adapter.rotation_response.read_started.wait(1))
            adapter.rotation_response.release_body.set()
            rotation_thread.join(timeout=1)
            self.assertFalse(rotation_thread.is_alive())
            self.assertEqual(rotation_results[0]["id"], 2)
            self.assertIsNone(backend.terminal_error)
            self.assertEqual(backend.session_id, "session-new")
        finally:
            backend.close()

    def test_rotation_survives_old_listener_close_exception(self) -> None:
        adapter = _RotationAdapter(old_close_error=True)
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                adapter_name="urllib",
                listener_join_timeout=0.1,
            )
        try:
            _initialize(backend, 1)
            adapter.rotation_response.release_body.set()
            self.assertEqual(_initialize(backend, 2)["id"], 2)
            deadline = time.monotonic() + 1
            while backend.listener_status == "starting" and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertIn(backend.listener_status, {"listening", "starting"})
            self.assertIn("listener_cleanup", backend.diagnostics["close_errors"])
            self.assertEqual(backend.diagnostics["retired_listener_count"], 1)
            self.assertNotIn("sensitive", repr(backend.diagnostics))
            self.assertEqual(
                backend.request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})["id"],
                3,
            )
        finally:
            backend.close()

    def test_new_listener_start_failure_sets_terminal_fail_closed(self) -> None:
        adapter = _RotationAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend("http://safe.invalid/mcp", adapter_name="urllib")
        try:
            _initialize(backend, 1)
            adapter.rotation_response.release_body.set()
            original_start = threading.Thread.start

            def fail_new_listener_start(thread: threading.Thread) -> None:
                if (
                    thread.name.startswith("traceguard-mcp-http-")
                    and thread.name.removeprefix("traceguard-mcp-http-").isdigit()
                ):
                    raise RuntimeError("sensitive listener start")
                original_start(thread)

            with patch.object(threading.Thread, "start", fail_new_listener_start):
                with self.assertRaises(MCPHTTPProtocolError) as caught:
                    _initialize(backend, 2)
            self.assertNotIn("sensitive", str(caught.exception))
            self.assertEqual(backend.listener_status, "terminal")
            self.assertIsInstance(backend.terminal_error, MCPHTTPProtocolError)
            self.assertEqual(backend.diagnostics["retired_listener_count"], 0)
            with self.assertRaises(MCPHTTPProtocolError):
                backend.request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        finally:
            backend.close()

    def test_rotation_join_timeout_retains_old_listener_and_starts_no_second(self) -> None:
        adapter = _StubbornRotationAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp",
                adapter_name="urllib",
                listener_join_timeout=0.05,
            )
        _initialize(backend, 1)
        deadline = time.monotonic() + 1
        while backend.listener_status != "listening" and time.monotonic() < deadline:
            time.sleep(0.01)
        adapter.rotation_response.release_body.set()
        with self.assertRaises(MCPHTTPProtocolError):
            _initialize(backend, 2)
        self.assertEqual(adapter.get_sessions, ["session-old"])
        self.assertEqual(backend.session_id, "session-old")
        self.assertEqual(backend.listener_status, "terminal")
        self.assertEqual(backend.diagnostics["retired_listener_count"], 1)
        self.assertTrue(backend.listener_alive)
        backend.close()
        self.assertFalse(backend.listener_alive)
        self.assertEqual(backend.diagnostics["state"], "closed")

    def test_rotation_cleanup_uses_original_request_deadline(self) -> None:
        adapter = _DeadlineRotationAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend(
                "http://safe.invalid/mcp", timeout=0.01, listener_join_timeout=1
            )
        _initialize(backend, 1)
        deadline = time.monotonic() + 1
        while backend.listener_status != "listening" and time.monotonic() < deadline:
            time.sleep(0.001)
        adapter.rotation_response.release_body.set()
        started = time.monotonic()
        with self.assertRaises(MCPHTTPProtocolError):
            _initialize(backend, 2)
        self.assertLess(time.monotonic() - started, 0.08)
        self.assertEqual(adapter.get_sessions, ["session-old"])
        self.assertEqual(backend.listener_status, "terminal")
        self.assertTrue(adapter.old_listener.close_finished.wait(1))
        backend.close()

    def test_close_wins_session_rotation_response_commit_race(self) -> None:
        adapter = _RotationAdapter()
        with patch("traceguard.mcp_http.build_http_adapter", return_value=adapter):
            backend = StreamableHTTPBackend("http://safe.invalid/mcp", adapter_name="urllib")
        _initialize(backend, 1)
        rotation_results: list[object] = []

        def rotate() -> None:
            try:
                rotation_results.append(_initialize(backend, 2))
            except BaseException as exc:
                rotation_results.append(exc)

        rotation_thread = threading.Thread(target=rotate)
        rotation_thread.start()
        self.assertTrue(adapter.rotation_response.read_started.wait(1))
        backend.close()
        adapter.rotation_response.release_body.set()
        rotation_thread.join(timeout=1)
        self.assertFalse(rotation_thread.is_alive())
        self.assertIsInstance(rotation_results[0], BackendClosedError)
        self.assertEqual(backend.diagnostics["state"], "closed")
        self.assertIsNone(backend.session_id)
        self.assertFalse(backend.listener_alive)

    def test_json_payload_parser_uses_bounded_task2_semantics(self) -> None:
        invalid_payloads = [
            b'{"jsonrpc":"2.0","id":1,"result":' + (b"9" * 5000) + b"}",
            (b'{"jsonrpc":"2.0","id":1,"result":' + (b"[" * 1100) + b"0" + (b"]" * 1100) + b"}"),
            b'{"jsonrpc":"2.0","id":1,"result":1e400}',
            b'{"jsonrpc":"2.0","id":1,"result":NaN}',
            b'{"jsonrpc":"2.0","id":1,"result":Infinity}',
        ]
        for raw in invalid_payloads:
            with self.subTest(size=len(raw)), self.assertRaises(MCPHTTPProtocolError) as caught:
                _parse_http_mcp_payload(raw, "application/json")
            self.assertNotIn(raw[:40].decode("ascii"), str(caught.exception))
        payload = _parse_http_mcp_payload(
            b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}',
            "application/json",
        )
        self.assertEqual(payload["result"], {"ok": True})


if __name__ == "__main__":
    unittest.main()
