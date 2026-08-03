# Gateway Process Resource Pool Implementation Plan

**Goal:** Reuse bounded PostgreSQL Store and Streamable HTTP backend instances within each Gateway process.

### Task 1: Pool Contract
- [ ] Add failing tests for borrow/return, exhaustion, and deterministic close.
- [ ] Implement a thread-safe bounded pool in gateway_http.

### Task 2: Gateway Integration
- [ ] Replace thread-local factories with per-process pools.
- [ ] Preserve one synchronous summary/outbox transaction per request.
- [ ] Run Gateway and Store tests.

### Task 3: Qualification
- [ ] Rebuild supervisor containers, verify pool metrics, run 200 RPS preflight, and require audit outbox drain.

