import unittest
import tempfile
from pathlib import Path

from traceguard.store import AuditStore
from traceguard.soc_connector import (
    DeliveryResponse,
    build_delivery_payload,
    deliver_event,
    deliver_with_ledger,
    idempotency_key,
    sign_payload,
)


class SocConnectorTests(unittest.TestCase):
    def test_payload_signature_and_idempotency_are_deterministic(self) -> None:
        event = {"trace_id": "trace-1", "event_type": "decision", "decision": "block"}
        payload = build_delivery_payload(event)
        self.assertEqual(payload, build_delivery_payload(dict(reversed(event.items()))))
        self.assertEqual(sign_payload(payload, "demo-secret"), sign_payload(payload, "demo-secret"))
        self.assertTrue(sign_payload(payload, "demo-secret").startswith("sha256="))
        self.assertEqual(idempotency_key(event), idempotency_key(event))
        self.assertNotIn("demo-secret", payload.decode("utf-8"))

    def test_delivery_retries_5xx_and_succeeds(self) -> None:
        responses = iter([DeliveryResponse(503, "unavailable"), DeliveryResponse(200, "ok")])
        sleeps: list[float] = []
        result = deliver_event(
            event={"trace_id": "trace-1", "event_type": "decision"},
            secret="demo-secret",
            sender=lambda _payload, _signature, _key: next(responses),
            max_attempts=2,
            sleeper=sleeps.append,
        )
        self.assertEqual(result.status, "delivered")
        self.assertEqual(result.attempts, 2)
        self.assertEqual(sleeps, [0.25])

    def test_delivery_dead_letters_non_retryable_response(self) -> None:
        result = deliver_event(
            event={"trace_id": "trace-2", "event_type": "decision"},
            secret="demo-secret",
            sender=lambda _payload, _signature, _key: DeliveryResponse(400, "bad request"),
            max_attempts=3,
        )
        self.assertEqual(result.status, "dead_letter")
        self.assertEqual(result.attempts, 1)
        self.assertNotIn("demo-secret", result.error)

    def test_ledger_suppresses_duplicate_after_restart(self) -> None:
        calls = []
        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "audit.db"
            event = {"trace_id": "trace-3", "event_type": "decision"}
            store = AuditStore(db)
            first = deliver_with_ledger(
                store=store, connector_id="loopback", event=event, secret="demo-secret",
                sender=lambda *_args: (calls.append(1) or DeliveryResponse(200, "ok")),
            )
            store.close()
            store = AuditStore(db)
            second = deliver_with_ledger(
                store=store, connector_id="loopback", event=event, secret="demo-secret",
                sender=lambda *_args: (calls.append(1) or DeliveryResponse(200, "ok")),
            )
            store.close()
            self.assertEqual(first.status, "delivered")
            self.assertEqual(second.status, "duplicate")
            self.assertEqual(calls, [1])


if __name__ == "__main__":
    unittest.main()
