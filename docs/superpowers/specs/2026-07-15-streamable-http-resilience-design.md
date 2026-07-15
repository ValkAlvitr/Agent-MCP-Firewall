# Streamable HTTP MCP Resilience Design

## Scope

This phase hardens the existing synchronous `StreamableHTTPBackend` without changing the `BackendTransport.request()` contract used by the proxy, CLI, console probe, and MCP evaluation pipeline. It adds complete session propagation, a long-lived GET SSE channel, bounded event delivery, protocol-aware recovery, deterministic shutdown, and resilience evidence.

The implementation uses `httpx` as the primary HTTP engine and retains a standard-library `urllib` adapter as an explicitly selectable fallback. Both adapters must satisfy the same transport contract and test matrix. Live third-party server expansion remains the next Phase 1 project and is not counted as part of this work.

## Goals

- Send the negotiated `Mcp-Session-Id` on subsequent POST, GET, and DELETE requests.
- Attempt a background GET SSE listener after session establishment while remaining compatible with servers that explicitly reject GET streaming.
- Parse SSE incrementally across arbitrary byte boundaries, including `event`, `id`, `retry`, multi-line `data`, blank-line dispatch, comments, and UTF-8 boundaries.
- Resume a disconnected SSE stream with `Last-Event-ID` and bounded, jittered backoff.
- Recover from explicit session expiry without silently replaying an ambiguous tool execution.
- Keep memory bounded and fail closed if business events cannot be retained.
- Make `close()` bounded, idempotent, thread-safe, and capable of terminating the remote session with DELETE.
- Produce deterministic JSON and HTML evidence for both HTTP adapters and every required resilience scenario.

## Non-Goals

- Concurrent JSON-RPC calls through one backend instance. Calls remain serialized by the synchronous backend contract.
- HTTP/2-specific behavior, WebSocket transport, OAuth negotiation, or credential refresh.
- Delivering unsolicited server-to-client JSON-RPC requests into a new bidirectional proxy API.
- Persisting session IDs or event IDs across process restarts.
- Claiming the bundled fault server as a live third-party MCP server.
- Automatically replaying a `tools/call` after a response becomes ambiguous.

## Public Compatibility

`StreamableHTTPBackend` remains the public backend class. Its existing constructor parameters and observable `session_id`, `last_request_headers`, and `last_response_headers` attributes remain supported. New keyword-only options select the adapter, queue capacity, listener timeout, retry budget, backoff ceiling, and deterministic jitter source.

`request()` continues to return a JSON-RPC object or `None`. It serializes calls with an internal lock, correlates responses by JSON-RPC `id`, and raises structured transport exceptions on timeout, protocol failure, overflow, closure, or ambiguous delivery. Existing callers do not need an async event loop.

`close()` is added to the HTTP backend's concrete behavior and remains compatible with `BackendTransport.close()`. Context-manager support may delegate to `close()`, but it is not required by callers.

## Architecture

### Session Controller

A single session controller owns mutable protocol state under a lock:

- lifecycle: `NEW`, `ACTIVE`, `RECOVERING`, `CLOSING`, or `CLOSED`;
- current session ID and the initialize request needed for recovery;
- last dispatched SSE event ID and server-provided retry interval;
- current listener generation, stop signal, and terminal listener error;
- bounded event mailbox and request correlation state;
- sanitized counters used by evidence.

Only a successful `initialize` response may move `NEW` to `ACTIVE` and become the recovery template. A response header may update the session ID before the response body is processed. A changed non-empty session ID replaces the prior value atomically and causes any older listener generation to stop before a new one starts.

The controller never exposes a partially initialized replacement session. Recovery creates a new session, sends `notifications/initialized` when the original flow did so, starts its listener, and only then resumes the rejected operation.

### HTTP Adapter Boundary

An internal `HTTPTransportAdapter` protocol provides POST, streaming GET, DELETE, and close operations. Adapter results normalize status, allowlisted response headers, incremental body chunks, and delivery state:

- `NOT_SENT`: the adapter proves that no request body bytes were handed to the network stack;
- `SENT`: the complete request was accepted for transmission and a response was received;
- `UNKNOWN`: transmission may have occurred but no definitive response was received.

`HttpxTransportAdapter` is the default and reuses a bounded `httpx.Client`. `UrllibTransportAdapter` provides the same semantics with `urllib.request`. An explicit constructor value chooses the fallback; absence of `httpx` selects `urllib` only before the first request. The backend never switches adapters after a request failure because that could duplicate an in-flight operation.

Both adapters use finite connect, read, write, and pool limits where supported. Redirects are disabled so session and authorization headers are not forwarded to another origin. TLS verification remains enabled by default.

### Request Flow

For each request, the backend:

1. rejects calls after closing and validates that the JSON-RPC payload is an object;
2. classifies replay safety before serialization;
3. constructs allowlisted MCP headers and attaches the current session ID;
4. performs POST through the selected adapter;
5. atomically records response headers and any negotiated session ID;
6. returns a JSON response, incrementally consumes a finite POST SSE response, or waits for the matching response from the GET listener after `202`/empty success;
7. applies recovery only when the retry policy explicitly permits it.

Notifications return `None` after an accepted `202`/`204` or empty successful response. They are never replayed after `SENT` or `UNKNOWN` delivery because they have no response ID with which to prove execution state.

The first valid JSON-RPC object matching the current request ID completes the call. Keepalive events do not complete a call. A JSON-RPC response with a different ID remains in the bounded mailbox for its owner; because calls are serialized, an unmatched response that cannot belong to a known request is a protocol error rather than silently being discarded.

### SSE Parser And Event Model

The incremental parser accepts bytes and uses an incremental UTF-8 decoder. It normalizes CRLF, CR, and LF line endings without assuming chunk boundaries. Each blank line dispatches an immutable event containing `event`, `data`, `id`, and optional `retry` fields.

SSE rules are applied as follows:

- consecutive `data:` fields are joined with `\n`;
- a field without a colon has an empty value;
- one optional space after the colon is removed;
- comment lines beginning with `:` are classified as keepalive activity;
- an `id` containing NUL is ignored;
- a non-negative integer `retry` updates the reconnect delay, clamped to configured limits;
- invalid UTF-8, invalid JSON in a business event, and oversized event data are terminal protocol errors;
- EOF dispatches no unterminated partial event unless a complete blank-line delimiter was received.

An event is a keepalive only when it is a comment, has an empty data payload, or has an explicitly recognized keepalive event/payload shape. All JSON-RPC responses, requests, notifications, unknown non-empty data, and parse failures are business-significant and may not be dropped.

### Background Listener And Backpressure

After session establishment, one daemon reader thread performs a GET with `Accept: text/event-stream`, `MCP-Protocol-Version`, and `Mcp-Session-Id`. Reconnects add `Last-Event-ID` only after an event with a valid ID was fully dispatched. The reader publishes parsed events to a bounded mailbox and signals waiting requests through a condition variable.

An initial GET response of `405` or `501` marks long-lived SSE as unsupported for that session and is not a terminal backend error; finite JSON and POST SSE responses continue to work. Any other successful GET response must have `text/event-stream`. A request that receives `202` without a correlated response still expires at its original deadline when no listener is available.

When the mailbox is full, keepalive events may be discarded and counted. A business event is never evicted and never silently discarded. If it cannot be enqueued within the configured short bound, the listener records `EventQueueOverflow`, stops the session, wakes all waiters, and makes current and future requests fail closed until a fresh backend is created.

Listener generations prevent a stale thread from publishing into a recovered or closed session. The listener stores only sanitized error metadata. A waiting request has one absolute deadline; reconnects and recovery do not reset that deadline.

## Retry And Recovery Policy

### Replay Classification

Replay-safe methods are limited to `initialize`, `ping`, `tools/list`, `resources/list`, `resources/read`, `prompts/list`, `prompts/get`, and `completion/complete`. A notification, unknown method, or `tools/call` is non-replayable by default. Configuration cannot promote `tools/call` into the safe list.

Any request may be attempted again after `NOT_SENT`, because the adapter proved it did not reach the network. After `SENT` or `UNKNOWN`, only replay-safe methods may be retried for a transient transport failure or HTTP `408`, `425`, `429`, `502`, `503`, or `504` response. `Retry-After` and SSE `retry` values are honored within configured minimum and maximum bounds; otherwise exponential backoff with injected jitter is used. The total attempt count and elapsed retry budget are both bounded.

For `tools/call`, a failure marked `UNKNOWN` raises `AmbiguousToolCallError`. The exception records request ID, sanitized endpoint fingerprint, attempt count, and recovery guidance, but never arguments, credentials, response bodies, query strings, or session IDs. The backend does not retry, reinitialize, or convert this failure into a normal JSON-RPC result.

### Session Expiry

HTTP `404` or `410` received while a session header was sent is an explicit session rejection. The backend clears the rejected session, stops its listener, and enters `RECOVERING`.

If no successful initialize template exists, recovery fails with `SessionExpiredError`. Otherwise, the backend performs exactly one fresh initialize sequence within the original deadline. After successful reinitialization:

- the rejected request may be replayed because the server definitively rejected the old session request;
- `initialize` itself is not recursively preceded by another initialize;
- a second `404`/`410` in the same logical call is terminal;
- a failure while recreating the session is terminal and does not replay the original request;
- an ambiguous failure of a replayed `tools/call` still raises `AmbiguousToolCallError` and is never attempted again.

An SSE GET `404`/`410` triggers the same one-shot recovery, but recovery is coordinated with the request thread so only one component initializes a replacement session. Other listener disconnects reconnect within the listener retry budget using `Last-Event-ID`; exhaustion becomes a terminal listener error.

## Shutdown Semantics

`close()` atomically moves the backend to `CLOSING`, sets the listener stop signal, closes the active stream to interrupt reads, and sends one best-effort DELETE when a session ID exists. DELETE carries `Mcp-Session-Id` and `MCP-Protocol-Version`, uses a dedicated short timeout, and is never retried after ambiguous delivery.

The method then closes the adapter, waits for the listener only up to the configured join bound, clears session material and queued payloads, wakes waiters with `BackendClosedError`, and moves to `CLOSED`. Repeated or concurrent calls do not send another DELETE and return within the same bound. Shutdown errors are available as sanitized diagnostics but do not make `close()` unbounded or expose secrets.

## Error Safety

Transport exceptions use dedicated types beneath a common `MCPHTTPError`. Messages may include method, status, attempt count, request ID, and an endpoint origin plus hashed path. They must not include:

- authorization, cookie, proxy authorization, or arbitrary request headers;
- session IDs or `Last-Event-ID` values;
- endpoint credentials, query strings, fragments, local usernames, or random test ports;
- raw tool arguments, response bodies, environment variables, or bearer-token-shaped text.

Only protocol allowlist headers are retained for diagnostics. Server error bodies are parsed into bounded generic status metadata and are not copied verbatim. Evidence applies the same sanitizer before serialization.

## Fault Server And Contract Tests

The bundled mock server gains deterministic endpoints for normal JSON, finite POST SSE, long-lived GET SSE, split UTF-8 and field chunks, comments and multi-line data, disconnect/resume, retry hints, session rotation, `404`/`410` expiry, transient status responses, delayed responses, ambiguous connection loss, queue pressure, and DELETE accounting. It remains local test infrastructure and is labeled bundled/fault-injection evidence.

A shared adapter contract suite runs unchanged against `HttpxTransportAdapter` and `UrllibTransportAdapter`. It verifies:

- session headers on POST, GET, and DELETE;
- incremental SSE parsing and response-ID correlation;
- `Last-Event-ID` resume without duplicate event delivery;
- retry caps, `Retry-After`, server retry hints, backoff bounds, and deterministic jitter;
- safe-method replay after transient failure;
- no replay of notifications or ambiguous `tools/call`;
- one-shot reinitialize and replay after explicit session rejection;
- listener generation isolation and a single concurrent recovery owner;
- keepalive dropping versus fail-closed business-event overflow;
- bounded request timeouts and bounded, idempotent close;
- header, body, URL, session, username, and port redaction in errors and reports.

Existing ecosystem, CLI, proxy, server probe, and offline regression tests must continue to pass. Tests perform no external network access and use injected clocks/random sources where timing assertions would otherwise be flaky.

## Resilience Evidence

Add a deterministic builder and CLI/demo entrypoint that writes:

- `reports/streamable-http-resilience.json` with schema `streamable_http_resilience.v1`;
- `reports/streamable-http-resilience.html` with a reviewer-facing scenario matrix.

The report records the TraceGuard version, Python version, resolved `httpx` version or fallback status, adapter name, protocol version, bundled fault-server name and version, scenario decision, attempt/reconnect counts, recovery outcome, close outcome, tools hash, schema hash, trace hash, drift result, and provenance completeness. Required rows cover normal session flow, SSE resume, GET-unsupported fallback, safe retry, explicit session recovery, ambiguous tool-call refusal, queue overflow, and DELETE close for both adapters.

Evidence is successful only when both adapters pass the same required rows. Report generation uses fixed scenario IDs and deterministic ordering and excludes wall-clock timestamps, random ports, session/event IDs, temporary paths, usernames, credentials, and raw payloads so the submission archive remains byte-for-byte reproducible.

The existing bundled MCP compatibility and live third-party MCP reports keep their current schemas and meanings. The resilience report is additional transport evidence and must not be described as a live server matrix.

## Dependencies And Packaging

Add a bounded compatible `httpx` dependency to the default project dependencies. The standard-library adapter remains usable when `httpx` cannot be imported, but CI and acceptance test both adapters. No adapter may require an async runtime.

The implementation, tests, demo, JSON/HTML reports, design, and plan are added to submission archive requirements. Documentation updates must distinguish the old buffered POST SSE support from the new long-lived resilient transport and preserve the rule that networked live script `43` is excluded from offline checks.

## Acceptance Criteria

- The existing public backend works through `httpx` by default and through explicitly selected `urllib` fallback.
- A negotiated session ID is propagated to every applicable POST, GET, and DELETE without appearing in evidence or errors.
- Long-lived SSE resumes with `Last-Event-ID`, honors bounded retry hints, and parses fragmented events correctly.
- An explicit expired-session response performs at most one reinitialize cycle and preserves the original request deadline.
- An ambiguous `tools/call` is attempted once and raises a dedicated fail-closed error.
- Queue pressure may drop only keepalive traffic; loss of a business event terminates the backend fail closed.
- `close()` sends at most one DELETE and returns within its configured bound even when the listener or server stalls.
- The shared adapter contract suite, full offline test suite, archive audit, checksum verification, and reproducibility gates pass.
- Deterministic JSON and HTML resilience reports contain all required adapter/scenario rows, hashes, decisions, drift, and provenance fields without sensitive or host-specific values.

## Delivery Order

1. Add failing parser, classifier, and adapter contract tests.
2. Implement structured errors, replay classification, incremental SSE parsing, and the adapter protocol.
3. Implement the `httpx` and `urllib` adapters against the shared contracts.
4. Add the session controller, background listener, correlation, retry, and recovery paths.
5. Add bounded shutdown and DELETE behavior.
6. Extend the deterministic fault server and end-to-end transport tests.
7. Generate resilience JSON/HTML evidence and add the offline demo.
8. Update dependencies, documentation, archive requirements, and reviewer claims.
9. Run the full verification, archive audit, checksum, canonical identity, and reproducibility gates.
