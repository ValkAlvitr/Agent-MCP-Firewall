# HTTP Gateway Listener Design

## Goal

Replace the Compose Gateway's stdin-only process with a persistent private
HTTP listener that protects JSON-RPC MCP requests before forwarding them to the
configured Streamable HTTP backend.

## Request Flow

The listener binds `0.0.0.0:8080` inside the private Compose network. It
accepts `POST /mcp` with a JSON object, creates a request-scoped audit session,
runtime, MCP guard, and `StreamableHTTPBackend`, then returns the proxy result
as JSON. Notifications receive `202` without a response body. Invalid routes,
content types, and JSON fail closed with JSON-RPC errors.

Nginx proxies only `/mcp` to `traceguard-gateway:8080`; its existing `/` route
continues to target the Control Plane. The listener has no policy editing
capability and the Gateway keeps a read-only policy volume.

## Validation

Unit tests cover forwarding, blocked tool calls, notification handling, and
invalid input. Compose tests assert the listener command, private health check,
and Nginx upstream route. An end-to-end Compose call verifies the TLS proxy
and a backend `tools/list` request.
