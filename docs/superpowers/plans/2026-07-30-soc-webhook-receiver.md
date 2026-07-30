# SOC Webhook Receiver Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an in-repository Mock SOC Receiver that validates Gateway webhook authentication, exposes deterministic retry failures, deduplicates valid events with HTTP 200 responses, and proves sensitive data is redacted.

**Architecture:** Keep sender behavior in `traceguard/soc_connector.py` and add a reusable in-memory receiver state plus standard-library HTTP server factory in `traceguard/mock_soc_receiver.py`. The demo launcher owns CLI/environment parsing only. Tests exercise state directly and use an in-process threaded HTTP server for the wire contract.

**Tech Stack:** Python 3.10+, `http.server`, `threading`, `hmac`, `hashlib`, `json`, `unittest`, existing `traceguard.soc_connector` helpers.

---

### Task 1: Define receiver behavior with failing tests

**Files:**
- Create: `tests/test_mock_soc_receiver.py`
- Reference: `traceguard/soc_connector.py`

- [ ] **Step 1: Add state-level tests for authentication and idempotency**

Create tests that construct a receiver with `secret="test-secret"`, build payloads with `build_delivery_payload`, and assert:

```python
accepted = receiver.receive(payload, sign_payload(payload, secret), idempotency_key(event))
assert accepted.status_code == 200
assert accepted.body["status"] == "accepted"

duplicate = receiver.receive(payload, sign_payload(payload, secret), idempotency_key(event))
assert duplicate.status_code == 200
assert duplicate.body["status"] == "duplicate"
assert receiver.accepted_events() == [event]
```

Add cases for a missing or invalid signature returning `401`, and a missing, malformed, or mismatched idempotency key returning `400`.

- [ ] **Step 2: Add tests for redaction and fault sequences**

Use an event containing `token`, `password`, `authorization`, nested `secret`, and a non-sensitive field. Assert the stored observation contains `[REDACTED]` for sensitive values and retains the safe field. Configure `faults={event_id: [503, 200]}` and assert two receiver attempts return `503` then `200`, with only one accepted event.

- [ ] **Step 3: Run the focused tests and verify failure**

Run: `python3 -m unittest tests.test_mock_soc_receiver -v`

Expected: FAIL because `traceguard.mock_soc_receiver` does not exist.

### Task 2: Implement reusable receiver state

**Files:**
- Create: `traceguard/mock_soc_receiver.py`
- Test: `tests/test_mock_soc_receiver.py`

- [ ] **Step 1: Add typed response and observation models**

Define `ReceiverResponse(status_code: int, body: dict[str, Any])` and an internal observation model containing event key, status, validation result, attempt number, and redacted event. Keep the shared secret private and never include it in either model.

- [ ] **Step 2: Implement canonical validation**

Implement `MockSOCReceiver.receive(payload: bytes, signature: str | None, supplied_key: str | None)`. Parse JSON as an object, calculate the expected signature with `sign_payload`, compare using `hmac.compare_digest`, and calculate the expected idempotency key from the parsed event. Return `401` for signature failures and `400` for JSON/key failures.

- [ ] **Step 3: Implement recursive redaction**

Implement a recursive function for dictionaries and lists. Match field names case-insensitively against the default set `{secret, token, password, authorization, api_key}` plus configured names, replacing values with `[REDACTED]`. Do not redact the event ID or event type unless explicitly configured.

- [ ] **Step 4: Implement deduplication and deterministic faults**

Track accepted event keys in memory. Before applying a configured response sequence, reject duplicates as logical duplicates with HTTP 200 and `status: duplicate`; otherwise consume the next configured status for the event, record the attempt, and accept on a 2xx response. Expose `observations()`, `accepted_events()`, and `reset()` for tests and the HTTP adapter.

- [ ] **Step 5: Run focused tests**

Run: `python3 -m unittest tests.test_mock_soc_receiver -v`

Expected: all state-level tests PASS.

### Task 3: Add HTTP server adapter and launcher

**Files:**
- Modify: `traceguard/mock_soc_receiver.py`
- Create: `demo/mock_soc_receiver.py`
- Test: `tests/test_mock_soc_receiver.py`

- [ ] **Step 1: Add HTTP contract tests**

Start `ThreadingHTTPServer(("127.0.0.1", 0), handler)` in a test fixture and send requests with `urllib.request`. Assert `POST /events`, `GET /healthz`, `GET /events`, and `POST /admin/reset`. Assert error responses preserve JSON bodies and never echo the secret or sensitive payload values.

- [ ] **Step 2: Implement request routing**

Create `make_server(host, port, receiver)` and a `BaseHTTPRequestHandler` subclass. Read bounded request bodies, pass `X-TraceGuard-Signature` and `Idempotency-Key` to `receive`, return JSON with `Content-Type` and `Content-Length`, and suppress default access logging so secrets cannot enter stderr. Return `404` for unknown paths and `405` for wrong methods.

- [ ] **Step 3: Implement the standalone launcher**

Add `argparse` options `--host`, `--port`, `--secret`, and repeatable `--fault EVENT_ID:STATUS[,STATUS...]`. Default host is `127.0.0.1`, default port is `8091`, and the secret may come from `SOC_WEBHOOK_SECRET`; refuse startup when no non-empty secret is provided. Install SIGINT/SIGTERM cleanup and call `serve_forever()`.

- [ ] **Step 4: Run HTTP tests**

Run: `python3 -m unittest tests.test_mock_soc_receiver -v`

Expected: all HTTP and state tests PASS.

### Task 4: Verify Gateway integration and document usage

**Files:**
- Modify: `demo/README.md`
- Modify: `README.md` only if the demo index requires it
- Test: `tests/test_mock_soc_receiver.py`

- [ ] **Step 1: Add an integration test using `deliver_with_ledger`**

Start the in-process receiver with a `503, 200` fault sequence, send through the existing HTTP sender shape, and assert `DeliveryResult.status == "delivered"`, `attempts == 2`, receiver attempts equal 2, and a second ledger delivery is `duplicate` without another HTTP call.

- [ ] **Step 2: Add sensitive-data assertions**

Serialize observations, HTTP responses, and captured handler output to one string and assert it does not contain the configured secret, token, password, or authorization value. Assert `[REDACTED]` is present where expected.

- [ ] **Step 3: Document startup and inspection commands**

Document:

```bash
SOC_WEBHOOK_SECRET=local-secret python demo/mock_soc_receiver.py
curl http://127.0.0.1:8091/healthz
curl http://127.0.0.1:8091/events
```

Also document the `200/duplicate` response and the fault-policy syntax.

- [ ] **Step 4: Run the repository verification suite**

Run: `python3 -m unittest discover`

Expected: the full existing suite and new receiver tests PASS.

- [ ] **Step 5: Review the diff and commit the feature**

Run: `git diff --check` and `git status --short`. Stage only the receiver files, tests, demo launcher, and relevant documentation, then commit with:

```bash
git commit -m "feat: add mock SOC webhook receiver"
```

