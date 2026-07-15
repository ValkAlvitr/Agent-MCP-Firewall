# Streamable HTTP MCP Resilience Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Harden the synchronous MCP Streamable HTTP backend with dual HTTP adapters, incremental SSE, bounded long-lived sessions, protocol-aware recovery, safe shutdown, and deterministic resilience evidence.

**Architecture:** Keep `StreamableHTTPBackend` as the synchronous public facade while extracting immutable transport/error types, incremental SSE parsing, and HTTP-engine adapters into focused modules. A lock-protected session controller owns one request at a time and one generation-tagged GET listener, applies an explicit delivery-state replay policy, and fails closed on ambiguous tool execution or business-event loss. A deterministic local fault server drives one shared adapter contract and a separate JSON/HTML evidence builder.

**Tech Stack:** Python 3.11, `unittest`, `httpx` 0.28.x, `urllib.request`, JSON-RPC 2.0, MCP protocol `2025-06-18`, SSE, `ThreadingHTTPServer`, Bash, JSON, HTML

---

## File Map

- Create `traceguard/mcp_http_types.py`: delivery state, lifecycle, replay classifier, sanitized transport exceptions, and endpoint fingerprinting.
- Create `traceguard/mcp_http_sse.py`: incremental UTF-8 SSE parser, immutable event model, JSON-RPC decoding, keepalive classification, and size limits.
- Create `traceguard/mcp_http_adapters.py`: common adapter protocol plus `httpx` and `urllib` implementations.
- Modify `traceguard/mcp_http.py`: backward-compatible backend facade, session state machine, GET listener, correlation, retry/recovery, and close.
- Create `demo/mock_resilient_http_mcp_server.py`: deterministic local fault-injection server used by tests and evidence.
- Create `traceguard/mcp_http_evidence.py`: deterministic resilience scenario runner and JSON/HTML renderer.
- Create `tests/test_mcp_http_types.py`: classifier and sanitization contracts.
- Create `tests/test_mcp_http_sse.py`: fragmented SSE parser contracts.
- Create `tests/test_mcp_http_adapters.py`: shared real-loopback adapter contracts.
- Create `tests/test_mcp_http_resilience.py`: session, listener, recovery, ambiguity, backpressure, and shutdown tests.
- Create `tests/test_mcp_http_evidence.py`: evidence schema, determinism, redaction, CLI, and demo tests.
- Modify `tests/test_mcp_http_ecosystem.py`: preserve existing public behavior through the new default adapter.
- Modify `traceguard/server.py`: close the probe backend deterministically after each health check.
- Modify `pyproject.toml`: add bounded `httpx` dependency.
- Modify `traceguard/cli.py`: add `mcp-http-resilience-eval` command.
- Create `demo/scripts/45_streamable_http_resilience.sh`: offline evidence demo.
- Generate `reports/streamable-http-resilience.json` and `reports/streamable-http-resilience.html`.
- Modify `demo/run_all_demos.sh`, `tests/test_demo_scripts.py`, `traceguard/submission_archive.py`, `package_submission.sh`, archive documentation, reviewer documentation, and the current handoff.

### Task 1: Define Dependency, Delivery State, Replay, And Sanitized Errors

**Files:**
- Modify: `pyproject.toml`
- Create: `traceguard/mcp_http_types.py`
- Create: `tests/test_mcp_http_types.py`

- [ ] **Step 1: Write failing dependency, classifier, and redaction tests**

Create `tests/test_mcp_http_types.py` with these contracts:

```python
import unittest
from importlib import metadata
from pathlib import Path
import tomllib

from traceguard.mcp_http_types import (
    AmbiguousToolCallError,
    DeliveryState,
    is_replay_safe,
    safe_endpoint_fingerprint,
)


class MCPHTTPTypesTests(unittest.TestCase):
    def test_project_declares_bounded_httpx_dependency(self) -> None:
        project = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"]
        self.assertIn("httpx>=0.28.1,<0.29", project["dependencies"])

    def test_httpx_verified_minor_is_installed(self) -> None:
        self.assertTrue(metadata.version("httpx").startswith("0.28."))

    def test_only_read_only_requests_are_replay_safe(self) -> None:
        for method in ("initialize", "ping", "tools/list", "resources/list", "resources/read",
                       "prompts/list", "prompts/get", "completion/complete"):
            self.assertTrue(is_replay_safe({"jsonrpc": "2.0", "id": 1, "method": method}))
        self.assertFalse(is_replay_safe({"jsonrpc": "2.0", "id": 1, "method": "tools/call"}))
        self.assertFalse(is_replay_safe({"jsonrpc": "2.0", "method": "ping"}))
        self.assertFalse(is_replay_safe({"jsonrpc": "2.0", "id": 1, "method": "vendor/mutate"}))

    def test_ambiguous_error_exposes_no_endpoint_or_payload_secret(self) -> None:
        error = AmbiguousToolCallError(
            method="tools/call",
            request_id="call-1",
            endpoint="https://alice:pw@example.test:9443/mcp/private?token=secret",
            attempts=1,
            delivery_state=DeliveryState.UNKNOWN,
        )
        rendered = str(error)
        self.assertIn("tools/call", rendered)
        self.assertIn("call-1", rendered)
        for secret in ("alice", "pw", "9443", "private", "token", "secret"):
            self.assertNotIn(secret, rendered)
        fingerprint = safe_endpoint_fingerprint("https://example.test:9443/mcp/private?token=secret")
        self.assertEqual(fingerprint["origin"], "https://example.test")
        self.assertEqual(len(fingerprint["path_sha256"]), 64)
```

- [ ] **Step 2: Run the tests and verify RED**

Run: `python -m unittest tests.test_mcp_http_types -v`

Expected: import fails because `traceguard.mcp_http_types` does not exist.

- [ ] **Step 3: Declare the bounded default dependency**

Add this entry to `project.dependencies` in `pyproject.toml`:

```toml
"httpx>=0.28.1,<0.29",
```

- [ ] **Step 4: Implement immutable types and the fixed replay allowlist**

Implement in `traceguard/mcp_http_types.py`:

```python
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


REPLAY_SAFE_METHODS = frozenset({
    "initialize", "ping", "tools/list", "resources/list", "resources/read",
    "prompts/list", "prompts/get", "completion/complete",
})


def is_replay_safe(request: Mapping[str, Any]) -> bool:
    return "id" in request and request.get("method") in REPLAY_SAFE_METHODS
```

Also define `MCPHTTPError`, `AdapterRequestError`, `BackendClosedError`, `MCPHTTPProtocolError`, `EventQueueOverflow`, `SessionExpiredError`, `RetryBudgetExceeded`, and `AmbiguousToolCallError`. Store structured safe fields, but build messages only from method, request ID, status, attempts, delivery state, and `safe_endpoint_fingerprint()`. The fingerprint must strip userinfo, port, query, and fragment, return `scheme://hostname`, and hash the path with SHA-256.

- [ ] **Step 5: Run focused tests and verify GREEN**

Run: `python -m unittest tests.test_mcp_http_types -v`

Expected: all type, dependency, classifier, and redaction tests pass.

- [ ] **Step 6: Commit the dependency and transport contracts**

```bash
git add pyproject.toml traceguard/mcp_http_types.py tests/test_mcp_http_types.py
git commit -m "feat: define MCP HTTP resilience contracts"
```

### Task 2: Build The Incremental SSE Parser

**Files:**
- Create: `traceguard/mcp_http_sse.py`
- Create: `tests/test_mcp_http_sse.py`
- Modify: `traceguard/mcp_http.py`

- [ ] **Step 1: Write failing fragmentation and classification tests**

Create parser tests that split the same stream at every byte boundary and assert identical events:

```python
import json
import unittest

from traceguard.mcp_http_sse import IncrementalSSEParser, is_keepalive, json_rpc_from_event
from traceguard.mcp_http_types import MCPHTTPProtocolError


STREAM = (
    ": alive\r\n"
    "event: message\r\n"
    "id: evt-7\r\n"
    "retry: 125\r\n"
    "data: {\"jsonrpc\":\"2.0\",\r\n"
    "data: \"id\":\"请求-1\",\"result\":{}}\r\n\r\n"
).encode("utf-8")


class IncrementalSSEParserTests(unittest.TestCase):
    def test_every_byte_split_produces_the_same_event(self) -> None:
        expected = None
        for split in range(len(STREAM) + 1):
            parser = IncrementalSSEParser(max_event_bytes=4096)
            events = parser.feed(STREAM[:split]) + parser.feed(STREAM[split:])
            parser.finalize()
            business = [event for event in events if event.data]
            self.assertEqual(len(business), 1)
            current = business[0]
            expected = expected or current
            self.assertEqual(current, expected)
            self.assertEqual(current.id, "evt-7")
            self.assertEqual(current.retry_ms, 125)
            self.assertEqual(json_rpc_from_event(current)["id"], "请求-1")

    def test_comment_and_known_ping_are_keepalive_only(self) -> None:
        parser = IncrementalSSEParser()
        comment, ping, response = parser.feed(
            b": ok\n\nevent: ping\ndata: {\"type\":\"keepalive\"}\n\n"
            b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n"
        )
        self.assertTrue(is_keepalive(comment))
        self.assertTrue(is_keepalive(ping))
        self.assertFalse(is_keepalive(response))

    def test_invalid_utf8_invalid_json_and_oversize_fail_closed(self) -> None:
        with self.assertRaises(MCPHTTPProtocolError):
            IncrementalSSEParser().feed(b"data: \xff\n\n")
        with self.assertRaises(MCPHTTPProtocolError):
            json_rpc_from_event(IncrementalSSEParser().feed(b"data: nope\n\n")[0])
        with self.assertRaises(MCPHTTPProtocolError):
            IncrementalSSEParser(max_event_bytes=4).feed(b"data: 12345\n\n")
```

Add tests for CR-only lines, colonless fields, one-space removal, multi-line data, NUL-containing IDs, negative/invalid retry values, and discarded unterminated EOF events.

- [ ] **Step 2: Run parser tests and verify RED**

Run: `python -m unittest tests.test_mcp_http_sse -v`

Expected: import fails because `traceguard.mcp_http_sse` does not exist.

- [ ] **Step 3: Implement the event model and streaming parser**

Implement the immutable event exactly as follows:

```python
@dataclass(frozen=True)
class SSEEvent:
    event: str = "message"
    data: str = ""
    id: str | None = None
    retry_ms: int | None = None
    comment: bool = False
```

`IncrementalSSEParser.__init__` takes keyword-only `max_event_bytes=1_048_576`, `min_retry_ms=10`, and `max_retry_ms=30_000`; `feed(chunk: bytes)` and `finalize()` return `list[SSEEvent]`. Add `is_keepalive(event: SSEEvent) -> bool` and `json_rpc_from_event(event: SSEEvent) -> dict[str, Any]`. Use `codecs.getincrementaldecoder("utf-8")(errors="strict")`; retain incomplete lines and a pending `\r` across feeds. Dispatch only on a complete blank line. Recognize keepalive only for comments, empty data, `event` in `{"ping", "keepalive"}` with empty/known keepalive JSON, or exact JSON `{"type": "keepalive"}`. Any other non-empty data is business-significant.

- [ ] **Step 4: Preserve the old buffered helper through the new parser**

Change `_sse_json_payloads()` in `traceguard/mcp_http.py` to feed the full encoded text through `IncrementalSSEParser`, return business event data, and keep `_parse_http_mcp_payload()` behavior compatible. Do not yet replace `StreamableHTTPBackend`.

- [ ] **Step 5: Run parser and existing HTTP tests**

Run: `python -m unittest tests.test_mcp_http_sse tests.test_mcp_http_ecosystem -v`

Expected: all tests pass, including the existing multi-event POST SSE case.

- [ ] **Step 6: Commit the parser**

```bash
git add traceguard/mcp_http_sse.py traceguard/mcp_http.py tests/test_mcp_http_sse.py
git commit -m "feat: parse MCP SSE incrementally"
```

### Task 3: Implement A Shared HTTP Adapter Contract

**Files:**
- Create: `traceguard/mcp_http_adapters.py`
- Create: `tests/test_mcp_http_adapters.py`

- [ ] **Step 1: Write the adapter contract once for both implementations**

Create a loopback `ThreadingHTTPServer` fixture and a mixin invoked by concrete `HttpxAdapterContractTests` and `UrllibAdapterContractTests`:

```python
class AdapterContractMixin:
    adapter_name = ""

    def make_adapter(self):
        return build_http_adapter(self.adapter_name)

    def test_post_stream_get_and_delete_share_headers(self) -> None:
        adapter = self.make_adapter()
        post = adapter.open("POST", self.url, headers=self.headers,
                            body=b"{}", timeout=1.0)
        self.assertEqual(post.status, 200)
        self.assertEqual(b"".join(post.iter_bytes()), b"{}")
        post.close()
        stream = adapter.open("GET", self.url, headers=self.headers,
                              body=None, timeout=1.0)
        self.assertEqual(next(iter(stream.iter_bytes())), b"data: {}\n\n")
        stream.close()
        deleted = adapter.open("DELETE", self.url, headers=self.headers,
                               body=None, timeout=1.0)
        self.assertEqual(deleted.status, 204)
        deleted.close()
        self.assertEqual(self.server.seen_methods, ["POST", "GET", "DELETE"])
        self.assertTrue(all(row["mcp-session-id"] == "session-test" for row in self.server.seen_headers))


class HttpxAdapterContractTests(AdapterContractMixin, unittest.TestCase):
    adapter_name = "httpx"


class UrllibAdapterContractTests(AdapterContractMixin, unittest.TestCase):
    adapter_name = "urllib"
```

Also assert redirects are not followed, response headers retain only `content-type`, `mcp-session-id`, `retry-after`, and `server`, and adapter exceptions carry `NOT_SENT` only for proven pre-send failures and otherwise `UNKNOWN`.

- [ ] **Step 2: Run adapter tests and verify RED**

Run: `python -m unittest tests.test_mcp_http_adapters -v`

Expected: import fails because `traceguard.mcp_http_adapters` does not exist.

- [ ] **Step 3: Implement normalized exchanges and the adapter protocol**

Define in `traceguard/mcp_http_adapters.py`:

```python
class HTTPExchange(Protocol):
    status: int
    headers: Mapping[str, str]
    delivery_state: DeliveryState
    def iter_bytes(self) -> Iterator[bytes]:
        raise NotImplementedError
    def close(self) -> None:
        raise NotImplementedError


class HTTPTransportAdapter(Protocol):
    name: str
    def open(self, method: str, endpoint: str, *, headers: Mapping[str, str],
             body: bytes | None, timeout: float) -> HTTPExchange:
        raise NotImplementedError
    def close(self) -> None:
        raise NotImplementedError


def build_http_adapter(name: str = "auto") -> HTTPTransportAdapter:
    if name == "auto":
        name = "httpx" if importlib.util.find_spec("httpx") is not None else "urllib"
    if name == "httpx":
        return HttpxTransportAdapter()
    if name == "urllib":
        return UrllibTransportAdapter()
    raise ValueError(f"Unsupported MCP HTTP adapter: {name}")
```

`HttpxTransportAdapter` uses one `httpx.Client(follow_redirects=False, trust_env=False)` and `client.send(request, stream=True)`. `UrllibTransportAdapter` uses an opener with a redirect handler that returns `None` and keeps the response open during iteration. Both emit bounded chunks, lowercase and allowlist response headers, close exchanges idempotently, and sanitize library exceptions before wrapping them.

- [ ] **Step 4: Verify both adapters against the identical suite**

Run: `python -m unittest tests.test_mcp_http_adapters -v`

Expected: every contract test passes twice, once for `httpx` and once for `urllib`.

- [ ] **Step 5: Commit dual adapters**

```bash
git add traceguard/mcp_http_adapters.py tests/test_mcp_http_adapters.py
git commit -m "feat: add dual MCP HTTP adapters"
```

### Task 4: Add Basic Session And Long-Lived SSE Behavior

**Files:**
- Create: `demo/mock_resilient_http_mcp_server.py`
- Create: `tests/test_mcp_http_resilience.py`
- Modify: `traceguard/mcp_http.py`
- Modify: `traceguard/server.py`

- [ ] **Step 1: Build a deterministic fault-server fixture and failing happy-path tests**

The fixture must allocate session and event IDs from counters, record method/header/request counts under a lock, and provide `/json`, `/post-sse`, `/stream`, and `/get-unsupported` profiles. Write a shared backend suite for `adapter_name in ("httpx", "urllib")`:

```python
def test_session_header_reaches_post_get_and_delete(self) -> None:
    backend = self.backend("/stream")
    initialized = backend.request(self.initialize_request())
    self.assertEqual(initialized["result"]["serverInfo"]["version"], "0.2.0")
    backend.request({"jsonrpc": "2.0", "method": "notifications/initialized"})
    tools = backend.request({"jsonrpc": "2.0", "id": "tools", "method": "tools/list"})
    self.assertEqual(tools["id"], "tools")
    backend.close()
    self.assertEqual(self.fault_server.method_count("DELETE"), 1)
    self.assertTrue(self.fault_server.all_session_headers_match())

def test_get_405_keeps_json_post_backend_usable(self) -> None:
    backend = self.backend("/get-unsupported")
    backend.request(self.initialize_request())
    response = backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    self.assertIn("tools", response["result"])
    self.assertEqual(backend.listener_status, "unsupported")
    backend.close()
```

Also test finite POST SSE, fragmented UTF-8 GET SSE, matching response IDs, wrong IDs as protocol errors, and the original observable `session_id`/header attributes.

- [ ] **Step 2: Run resilience tests and verify RED**

Run: `python -m unittest tests.test_mcp_http_resilience -v`

Expected: constructor rejects `adapter_name`, the listener does not exist, or DELETE is not sent.

- [ ] **Step 3: Refactor `StreamableHTTPBackend` around explicit session state**

Keep existing positional behavior and add keyword-only arguments `adapter_name="auto"`, `event_queue_capacity=128`, `event_enqueue_timeout=0.05`, `max_event_bytes=1_048_576`, `listener_join_timeout=1.0`, `close_timeout=1.0`, `sleeper=time.sleep`, `monotonic_clock=time.monotonic`, `wall_clock=time.time`, and `jitter=None` after the existing `protocol_version`, `timeout`, `max_retries`, and `retry_backoff_seconds` parameters. Validate all capacities/timeouts as positive and keep `max_retries` non-negative.

Add a request lock, state lock, condition variable, lifecycle, listener generation, stop event, listener exchange, bounded mailbox, initialize template, initialized-notification flag, absolute request deadline, and sanitized counters. Start GET after a successful initialize with a session ID. Treat GET `405/501` as unsupported, require `text/event-stream` for other `2xx` GET responses, and correlate JSON-RPC IDs before returning.

Build request headers from an explicit allowlist: POST sends `Content-Type`, `Accept`, `MCP-Protocol-Version`, and negotiated `Mcp-Session-Id`; GET sends `Accept: text/event-stream`, protocol version, session ID, and later `Last-Event-ID`; DELETE sends protocol version and session ID. Record `last_request_headers` in lowercase for backward-compatible diagnostics without retaining authorization or cookie values.

- [ ] **Step 4: Keep callers backward compatible**

Ensure `build_http_proxy`, `traceguard.server.test_mcp_streamable_http_server`, `traceguard.mcp_ecosystem`, and CLI construction still work without new arguments. Wrap the console/server probe's backend use in `try/finally: backend.close()` and preserve existing proxy close paths so the listener never leaks.

- [ ] **Step 5: Run happy-path and regression tests**

Run: `python -m unittest tests.test_mcp_http_resilience tests.test_mcp_http_ecosystem tests.test_mcp_proxy -v`

Expected: basic session/SSE tests pass for both adapters and existing HTTP/proxy tests remain green.

- [ ] **Step 6: Commit the session controller**

```bash
git add traceguard/mcp_http.py traceguard/server.py demo/mock_resilient_http_mcp_server.py \
  tests/test_mcp_http_resilience.py
git commit -m "feat: add resilient MCP HTTP sessions"
```

### Task 5: Add Protocol-Aware Retry, Resume, And Session Recovery

**Files:**
- Modify: `demo/mock_resilient_http_mcp_server.py`
- Modify: `tests/test_mcp_http_resilience.py`
- Modify: `traceguard/mcp_http.py`

- [ ] **Step 1: Add failing safe-retry and SSE-resume tests**

Add `/retry-503` and `/disconnect-resume` profiles, then assert for both adapters:

```python
def test_tools_list_retries_503_with_bounded_retry_after(self) -> None:
    sleeps = []
    backend = self.backend("/retry-503", sleeper=sleeps.append, jitter=lambda delay: delay)
    backend.request(self.initialize_request())
    response = backend.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    self.assertEqual(response["id"], 2)
    self.assertEqual(self.fault_server.request_count("tools/list"), 2)
    self.assertEqual(sleeps, [0.05])

def test_listener_resumes_from_last_dispatched_event(self) -> None:
    backend = self.backend("/disconnect-resume")
    backend.request(self.initialize_request())
    response = backend.request({"jsonrpc": "2.0", "id": "resume", "method": "tools/list"})
    self.assertEqual(response["id"], "resume")
    self.assertEqual(self.fault_server.last_event_headers(), [None, "event-1"])
    self.assertEqual(backend.diagnostics["duplicate_events"], 0)
```

Add assertions for exponential caps, HTTP-date and numeric `Retry-After`, clamped SSE `retry`, one absolute deadline, retry-count exhaustion, and listener terminal error after reconnect budget exhaustion.

- [ ] **Step 2: Add failing explicit expiry and ambiguous execution tests**

Add `/expire-once` and `/ambiguous-tool` profiles:

```python
def test_explicit_410_reinitializes_once_and_replays_rejected_tool_call(self) -> None:
    backend = self.backend("/expire-once")
    backend.request(self.initialize_request())
    result = backend.request({"jsonrpc": "2.0", "id": "call", "method": "tools/call",
                              "params": {"name": "fetch", "arguments": {"url": "https://example.com"}}})
    self.assertEqual(result["id"], "call")
    self.assertEqual(self.fault_server.request_count("initialize"), 2)
    self.assertEqual(self.fault_server.executed_tool_calls(), 1)

def test_ambiguous_tool_call_is_never_replayed(self) -> None:
    backend = self.backend("/ambiguous-tool")
    backend.request(self.initialize_request())
    with self.assertRaises(AmbiguousToolCallError):
        backend.request({"jsonrpc": "2.0", "id": "call", "method": "tools/call",
                         "params": {"name": "fetch", "arguments": {"token": "do-not-echo"}}})
    self.assertEqual(self.fault_server.request_count("tools/call"), 1)
```

Also assert notifications are not replayed after uncertain delivery, `NOT_SENT` may retry once, second `404/410` is terminal, missing initialize template is terminal, failed reinitialize never sends the original operation, and error strings contain no tool arguments/session/port/path.

- [ ] **Step 3: Run recovery tests and verify RED**

Run: `python -m unittest tests.test_mcp_http_resilience -v`

Expected: retry/resume/expiry scenarios fail because the controller has no protocol-aware recovery.

- [ ] **Step 4: Implement one bounded retry loop and listener resume**

Use one absolute deadline and one attempt counter per logical request. Retry after `NOT_SENT`; retry replay-safe requests after `UNKNOWN`, transient adapter errors, or HTTP `408/425/429/502/503/504`; never retry a notification after `SENT/UNKNOWN`. Compute delay from bounded `Retry-After`, then SSE retry, then exponential backoff, and pass it through injected jitter. Set `Last-Event-ID` only after a complete event is dispatched.

- [ ] **Step 5: Implement coordinated one-shot session recovery**

On `404/410` with a sent session header, stop the old listener generation, clear the rejected session, and let exactly one owner run the saved initialize request within the original deadline. Replay the rejected request once only after the replacement session and prior `notifications/initialized` state are restored. Mark an unknown `tools/call` delivery as `AmbiguousToolCallError` before any recovery branch.

- [ ] **Step 6: Run recovery and full HTTP tests**

Run: `python -m unittest tests.test_mcp_http_types tests.test_mcp_http_sse tests.test_mcp_http_adapters tests.test_mcp_http_resilience tests.test_mcp_http_ecosystem -v`

Expected: both adapters pass retry, resume, expiry, ambiguity, and compatibility cases.

- [ ] **Step 7: Commit recovery behavior**

```bash
git add traceguard/mcp_http.py demo/mock_resilient_http_mcp_server.py tests/test_mcp_http_resilience.py
git commit -m "feat: recover MCP HTTP streams safely"
```

### Task 6: Enforce Backpressure And Bounded Idempotent Shutdown

**Files:**
- Modify: `demo/mock_resilient_http_mcp_server.py`
- Modify: `tests/test_mcp_http_resilience.py`
- Modify: `traceguard/mcp_http.py`

- [ ] **Step 1: Write failing queue-pressure tests**

Add deterministic `/keepalive-pressure` and `/business-pressure` profiles and a listener publication barrier. Assert:

```python
def test_full_queue_drops_only_keepalive(self) -> None:
    backend = self.backend("/keepalive-pressure", event_queue_capacity=1)
    backend.request(self.initialize_request())
    self.fault_server.release_events()
    self.assertTrue(self.wait_until(lambda: backend.diagnostics["dropped_keepalives"] > 0))
    self.assertIsNone(backend.terminal_error)
    backend.close()

def test_full_queue_fails_closed_on_business_event(self) -> None:
    backend = self.backend("/business-pressure", event_queue_capacity=1)
    backend.request(self.initialize_request())
    self.fault_server.release_events()
    self.assertTrue(self.wait_until(lambda: isinstance(backend.terminal_error, EventQueueOverflow)))
    with self.assertRaises(EventQueueOverflow):
        backend.request({"jsonrpc": "2.0", "id": 9, "method": "ping"})
```

- [ ] **Step 2: Write failing close race and timeout tests**

Assert that concurrent `close()` calls send exactly one DELETE, close interrupts a stalled GET, waiting requests wake with `BackendClosedError`, listener generation cannot publish after recovery/close, session and queued payloads are cleared, and total close duration stays below `close_timeout + listener_join_timeout + 0.25` seconds.

- [ ] **Step 3: Run pressure/shutdown tests and verify RED**

Run: `python -m unittest tests.test_mcp_http_resilience -v`

Expected: business overflow is dropped or close is missing/unbounded.

- [ ] **Step 4: Implement fail-closed bounded publication**

Publish under a condition variable. If full, count and discard only `is_keepalive(event)`. For a business event, wait only the configured enqueue bound, then store one `EventQueueOverflow`, set the generation stop signal, close the stream, and wake every waiter. Check terminal listener error before each request and wait.

- [ ] **Step 5: Implement idempotent DELETE close**

Move lifecycle atomically to `CLOSING`, detach the session ID once, set stop, close the active exchange, send one best-effort DELETE with the session/protocol headers and dedicated timeout, close the adapter, join only to the configured bound, clear sensitive state/mailbox, wake waiters, and set `CLOSED`. Record only sanitized shutdown diagnostics.

- [ ] **Step 6: Run concurrency tests repeatedly**

Run: `for i in 1 2 3 4 5; do python -m unittest tests.test_mcp_http_resilience -q || exit 1; done`

Expected: all five runs pass without leaked threads, hangs, or random timing failures.

- [ ] **Step 7: Commit backpressure and shutdown**

```bash
git add traceguard/mcp_http.py demo/mock_resilient_http_mcp_server.py tests/test_mcp_http_resilience.py
git commit -m "feat: bound MCP HTTP queues and shutdown"
```

### Task 7: Generate Deterministic JSON And HTML Resilience Evidence

**Files:**
- Create: `traceguard/mcp_http_evidence.py`
- Create: `tests/test_mcp_http_evidence.py`
- Modify: `traceguard/cli.py`
- Create: `demo/scripts/45_streamable_http_resilience.sh`
- Modify: `demo/run_all_demos.sh`
- Generate: `reports/streamable-http-resilience.json`
- Generate: `reports/streamable-http-resilience.html`

- [ ] **Step 1: Write failing evidence schema and determinism tests**

Use an injected fault-server context and assert:

```python
report = build_streamable_http_resilience_evidence(
    out_path=json_path,
    html_out_path=html_path,
    server_factory=fake_server_factory,
)
self.assertEqual(report["schema_version"], "streamable_http_resilience.v1")
self.assertEqual({row["adapter"] for row in report["scenarios"]}, {"httpx", "urllib"})
self.assertEqual(
    {row["scenario_id"] for row in report["scenarios"]},
    {"normal_session", "sse_resume", "get_unsupported", "safe_retry",
     "session_recovery", "ambiguous_tool_refusal", "business_overflow", "delete_close"},
)
self.assertTrue(report["summary"]["all_passed"])
for row in report["scenarios"]:
    self.assertEqual(len(row["tools_hash"]), 64)
    self.assertEqual(len(row["schema_hash"]), 64)
    self.assertIn(row["decision"], {"allow", "ask_user", "block"})
    self.assertIn("has_drift", row["drift"])
    self.assertTrue(row["provenance_complete"])
```

Generate twice and assert byte-identical JSON/HTML. Search both for temporary roots, local usernames, random ports, session/event IDs, `Authorization`, query tokens, and raw arguments. Assert the HTML heading is `TraceGuard Streamable HTTP Resilience Eval` and contains `Bundled Fault Server`, not `Live Third-Party`.

- [ ] **Step 2: Run evidence tests and verify RED**

Run: `python -m unittest tests.test_mcp_http_evidence -v`

Expected: import fails because `traceguard.mcp_http_evidence` does not exist.

- [ ] **Step 3: Implement the evidence runner and renderer**

Define the scenario tuple exactly as follows:

```python
REQUIRED_SCENARIOS = (
    "normal_session", "sse_resume", "get_unsupported", "safe_retry",
    "session_recovery", "ambiguous_tool_refusal", "business_overflow", "delete_close",
)
```

Expose `build_streamable_http_resilience_evidence(*, out_path=None, html_out_path=None, server_factory=None) -> dict[str, Any]` and `write_streamable_http_resilience_html(report, path) -> None`. The injected factory is a zero-argument callable returning a context manager whose value exposes the fault server URL only to the runner. Run every required scenario for both adapter names in fixed order. Record TraceGuard/Python/httpx/fault-server versions, protocol version, attempts/reconnects/recovery/close outcomes, tools/schema/trace hashes, decision, drift, and provenance. Use fixed public fixture inputs for hashes and convert exceptions through the common sanitizer. Do not serialize timing, endpoint, session ID, event ID, body, or host state.

- [ ] **Step 4: Add the CLI command and offline demo**

Add `mcp-http-resilience-eval` with defaults `reports/streamable-http-resilience.json` and `.html`. `demo/scripts/45_streamable_http_resilience.sh` invokes it, verifies `summary.all_passed == true`, verifies 16 rows, and prints adapter/scenario/status without temporary files containing secrets. Add script `45` to the normal offline demo loop; preserve the special exclusion of only networked script `43`.

- [ ] **Step 5: Generate committed evidence and verify identity**

Run: `bash demo/scripts/45_streamable_http_resilience.sh`

Run: `sha256sum reports/streamable-http-resilience.json reports/streamable-http-resilience.html`

Run the demo again and rerun `sha256sum`.

Expected: 16/16 rows pass for two adapters and both hashes are unchanged across runs.

- [ ] **Step 6: Run focused evidence and CLI tests**

Run: `python -m unittest tests.test_mcp_http_evidence tests.test_demo_scripts -v`

Expected: report, CLI, executable mode, offline inclusion, determinism, terminology, and redaction tests pass.

- [ ] **Step 7: Commit evidence**

```bash
git add traceguard/mcp_http_evidence.py traceguard/cli.py tests/test_mcp_http_evidence.py \
  demo/scripts/45_streamable_http_resilience.sh demo/run_all_demos.sh \
  reports/streamable-http-resilience.json reports/streamable-http-resilience.html
git commit -m "feat: report MCP HTTP resilience evidence"
```

### Task 8: Update Claims, Archive Requirements, And Reproducible Packaging

**Files:**
- Modify: `README.md`
- Modify: `SUBMISSION.md`
- Modify: `HANDOFF_2026-07-14.md`
- Modify: `docs/design.md`
- Modify: `docs/deploy.md`
- Modify: `docs/plan.md`
- Modify: `docs/test_flow.md`
- Modify: `docs/scoring_matrix.md`
- Modify: `docs/submission_checklist.md`
- Modify: `docs/submission_archive_manifest.md`
- Modify: `traceguard/submission_archive.py`
- Modify: `package_submission.sh`
- Modify: `tests/test_demo_scripts.py`
- Modify: `tests/test_submission_docs.py`
- Modify: `dist/SHA256SUMS`
- Regenerate: `dist/traceguard-mcp-submission.tar.gz`
- Regenerate: `dist/traceguard-mcp-submission-audit.json`

- [ ] **Step 1: Write failing archive and terminology tests**

Require a `streamable_http_resilience` group containing:

```python
(
    "traceguard/mcp_http.py",
    "traceguard/mcp_http_types.py",
    "traceguard/mcp_http_sse.py",
    "traceguard/mcp_http_adapters.py",
    "traceguard/mcp_http_evidence.py",
    "demo/mock_resilient_http_mcp_server.py",
    "demo/scripts/45_streamable_http_resilience.sh",
    "reports/streamable-http-resilience.json",
    "reports/streamable-http-resilience.html",
)
```

Assert every file is in `package_submission.sh` required inputs, both reports are explicit tar inputs, script `43` remains excluded from offline demos, script `45` is included, documentation says both adapters and 16/16 resilience rows, and no document labels the fault server as live third-party evidence.

- [ ] **Step 2: Run documentation/archive tests and verify RED**

Run: `python -m unittest tests.test_demo_scripts tests.test_submission_docs -v`

Expected: failures identify the missing archive group, package inputs, script list, and reviewer claims.

- [ ] **Step 3: Update archive inputs and reviewer documentation**

Add the exact group above to `REQUIRED_ARCHIVE_GROUPS`, add reports and runtime files to package requirements, add both reports as explicit tar inputs, and add script `45` to executable/mode assertions. Replace claims of buffered POST-only SSE with session header propagation across POST/GET/DELETE, long-lived resume, safe recovery, ambiguous-call refusal, and bounded shutdown. Keep bundled compatibility, resilience fault evidence, and live third-party matrix as three distinct evidence classes.

- [ ] **Step 4: Run focused tests and full offline verification**

Run: `python -m unittest tests.test_demo_scripts tests.test_submission_docs -v`

Run: `bash run_checks.sh`

Expected: all focused tests pass; then the full suite, scenarios, and every offline demo including script `45` pass. Script `43` is printed as skipped and performs no network access.

- [ ] **Step 5: Package and audit twice for reproducibility**

Run:

```bash
bash package_submission.sh
python -m traceguard.cli submission-archive-audit \
  dist/traceguard-mcp-submission.tar.gz \
  --out dist/traceguard-mcp-submission-audit.json
sha256sum dist/traceguard-mcp-submission.tar.gz > /tmp/streamable-http-archive.sha
bash package_submission.sh
sha256sum -c /tmp/streamable-http-archive.sha
```

Expected: audit `ok: true`, no missing/forbidden entries, the new group is complete, and the second archive is byte-identical.

- [ ] **Step 6: Refresh and verify committed checksums**

From `dist/`, regenerate `SHA256SUMS` using the repository's existing sorted file list, then run `sha256sum -c SHA256SUMS`.

Expected: every checksum reports `OK` and the audit JSON contains no workspace-specific absolute path.

- [ ] **Step 7: Commit documentation and archive artifacts**

```bash
git add README.md SUBMISSION.md HANDOFF_2026-07-14.md docs traceguard/submission_archive.py \
  package_submission.sh tests/test_demo_scripts.py tests/test_submission_docs.py dist
git commit -m "docs: package Streamable HTTP resilience evidence"
```

### Task 9: Final Review And Clean-Checkout Verification

**Files:**
- Review: all files changed since `aadfbfb`
- Modify only if review finds a concrete defect

- [ ] **Step 1: Inspect the complete change set**

Run: `git diff --check aadfbfb..HEAD`

Run: `git diff --stat aadfbfb..HEAD`

Run: `git log --oneline aadfbfb..HEAD`

Expected: no whitespace errors; commits follow the planned dependency order; no unrelated files changed.

- [ ] **Step 2: Run security-focused assertions directly**

Run:

```bash
python -m unittest \
  tests.test_mcp_http_types \
  tests.test_mcp_http_sse \
  tests.test_mcp_http_adapters \
  tests.test_mcp_http_resilience \
  tests.test_mcp_http_evidence -v
jq -e '
  .schema_version == "streamable_http_resilience.v1" and
  .summary.all_passed == true and
  (.scenarios | length) == 16 and
  ([.scenarios[].adapter] | unique | sort) == ["httpx", "urllib"] and
  all(.scenarios[]; .provenance_complete == true and (.tools_hash | length) == 64 and (.schema_hash | length) == 64)
' reports/streamable-http-resilience.json
```

Expected: all focused tests pass and `jq` returns true.

- [ ] **Step 3: Run the full acceptance sequence from a clean checkout copy**

Create a temporary archive extraction or clean worktree at the final commit, install with `python -m pip install -e .`, then run:

```bash
bash run_checks.sh
bash package_submission.sh
python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz
cd dist && sha256sum -c SHA256SUMS
```

Expected: dependency installation succeeds, all offline tests/demos pass, archive audit is `ok: true`, and all checksums are valid without relying on untracked source files.

- [ ] **Step 4: Verify no sensitive or host-specific report content**

Run a repository test that reads both resilience reports and rejects the current username, workspace path, loopback URLs with numeric ports, session IDs, event IDs, authorization/cookie header names, bearer-token patterns, and URL query strings.

Expected: the redaction test passes and report bytes remain unchanged.

- [ ] **Step 5: Commit review fixes only when required**

If review found a defect, add a regression test first, fix it, rerun the focused and full gates, and commit with a message describing that defect. If no defect was found, do not create an empty commit.
