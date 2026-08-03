# HTTP Gateway Listener Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run a persistent protected MCP HTTP endpoint in the Compose Gateway.

**Architecture:** A focused listener module owns HTTP parsing and response
semantics. It creates existing request-scoped TraceGuard proxy objects; Nginx
only routes `/mcp` to the internal listener.

**Tech Stack:** Python `ThreadingHTTPServer`, existing MCP proxy/runtime,
Docker Compose, Nginx.

---

### Task 1: Listener Contract

- [ ] Add failing tests for forwarding JSON-RPC, blocking a guarded call, and
  notification `202` behavior.
- [ ] Implement a request-scoped listener that returns JSON-RPC JSON and closes
  each backend/store deterministically.
- [ ] Run the listener tests.

### Task 2: CLI And Compose

- [ ] Add a `gateway-http-listener` CLI command with host, port, endpoint,
  policy, timeout, and audit configuration.
- [ ] Change the Gateway Compose command and health check to the listener.
- [ ] Add the Nginx `/mcp` upstream route and static Compose/Nginx tests.

### Task 3: Qualification Smoke

- [ ] Rebuild the Compose environment with secure bootstrap credentials.
- [ ] Verify all services, TLS health, and `POST /mcp` `tools/list` through the
  reverse proxy.
