# SOC Webhook Receiver Design

## Goal

Add a lightweight Mock SOC Receiver that can be started inside the repository and called by the existing Gateway/SOC connector. It must make delivery behavior observable and testable without becoming a production SOC implementation.

## Scope

The receiver will validate the existing webhook contract:

- JSON event body serialized with the existing canonical serializer.
- `X-TraceGuard-Signature` using HMAC-SHA256 and the configured shared secret.
- `Idempotency-Key` matching the canonical event digest.

It will expose `POST /events`, `GET /healthz`, `GET /events`, and `POST /admin/reset`. The standalone demo entry point will bind to localhost by default and accept host, port, secret, and fault-policy options.

## Behavior

Authentication and validation happen before event acceptance. Missing or invalid signatures return `401`. Missing, malformed, or mismatched idempotency keys return `400`. Valid first deliveries are stored as `accepted` and return HTTP 200. A valid repeated delivery returns HTTP 200 with `status: duplicate`; it must not create a second accepted event.

The receiver supports deterministic fault injection for tests. A configured event may return a response sequence such as `503, 200`, allowing the existing sender retry policy to be exercised. Fault injection is applied after authentication and validation, and each HTTP attempt is recorded separately.

## Data handling

The receiver stores request metadata, validation outcomes, attempt counts, event identifiers, and a redacted event representation. Redaction is recursive for configured field names and includes common names such as `secret`, `token`, `password`, `authorization`, and `api_key`. The shared secret is never stored, returned, or written to logs. Raw request bytes are used transiently for signature verification and are not persisted.

## Components

- `traceguard/mock_soc_receiver.py`: reusable receiver state, validation, deduplication, redaction, response policy, and HTTP handler/server factory.
- `demo/mock_soc_receiver.py`: command-line launcher for local Gateway integration.
- `tests/test_mock_soc_receiver.py`: unit and HTTP-level behavior tests.
- Existing `traceguard/soc_connector.py` remains the sender-side source of truth for signing and idempotency.

## Test strategy

Tests will cover valid authentication, invalid and missing signatures, invalid idempotency keys, accepted delivery, `200/duplicate` behavior, deterministic `5xx` fault injection, retry compatibility with `deliver_with_ledger`, and absence of sensitive values in stored observations and responses. Tests will use an in-process HTTP server and avoid external services.

## Non-goals

This component will not implement persistent event storage, queueing, TLS termination, production-grade authentication rotation, a web UI, or full SIEM/SOAR semantics. Persistence and transport concerns remain outside this mock's purpose.

