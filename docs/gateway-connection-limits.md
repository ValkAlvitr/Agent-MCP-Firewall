# Gateway connection admission

GatewayHTTPServer admits at most 128 simultaneously handled TCP connections per
listener by default. Python callers may set max_connections to a positive integer
when constructing the server. This is separate from the MCP logical session limit.

Admission occurs before HTTP parsing and handler thread creation. Excess sockets
are closed immediately without an HTTP response; callers may observe EOF/reset or
an upstream proxy error. No unauthenticated error body is parsed or reflected.
The accept loop never waits for a slot. Slots return after normal completion,
handler errors, client disconnects, or thread-start failure. The operating system
listen backlog remains separate and is not counted as active handler threads.

Each request now has separate absolute header and body read deadlines, both using
the configured gateway timeout (10 seconds by default). The header budget starts
before reading the request line; the body budget starts after header parsing.
Each socket read uses the remaining monotonic-time budget, so periodic bytes do
not renew it. Buffered data is also checked against the deadline before dispatch.
Header expiry closes the connection; body expiry returns the existing generic
400 invalid_json_rpc response and closes it. Neither reaches backend execution.
The normal socket timeout is restored before responses and backend processing.
These are read deadlines, not an overall execution deadline or per-client budget.
Slow connections can still occupy all admitted slots within the permitted window;
per-client fairness and sustained saturation qualification remain outstanding.
Current short-connection behavior and backend socket isolation remain unchanged;
the experimental ingress keepalive candidate is not enabled.

Validation: 30 targeted tests passed, including six deadline tests. Real local
PostgreSQL/TLS restart acceptance passed 36/36 checks and 15 PostgreSQL tests;
400 measured requests before and 400 after restart completed without errors.
See reports/gateway-read-deadline-acceptance-20260920.json. P95 was 33.026 ms and
34.762 ms respectively: functional acceptance does not certify a 30 ms latency
target. The dist archive predates the connection admission and deadline fixes.
