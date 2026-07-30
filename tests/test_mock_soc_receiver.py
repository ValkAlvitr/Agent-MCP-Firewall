import json
from concurrent.futures import ThreadPoolExecutor
import unittest

from traceguard.mock_soc_receiver import MockSOCReceiver
from traceguard.soc_connector import (
    build_delivery_payload,
    idempotency_key,
    sign_payload,
)


SECRET = "test-secret"


class MockSOCReceiverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.event = {
            "event_id": "event-1",
            "event_type": "decision",
            "decision": "block",
        }
        self.payload = build_delivery_payload(self.event)
        self.signature = sign_payload(self.payload, SECRET)
        self.key = idempotency_key(self.event)

    def test_accepts_valid_delivery_and_returns_duplicate_for_replay(self) -> None:
        receiver = MockSOCReceiver(secret=SECRET)

        accepted = receiver.receive(self.payload, self.signature, self.key)
        duplicate = receiver.receive(self.payload, self.signature, self.key)

        self.assertEqual(accepted.status_code, 200)
        self.assertEqual(accepted.body["status"], "accepted")
        self.assertEqual(duplicate.status_code, 200)
        self.assertEqual(duplicate.body["status"], "duplicate")
        self.assertEqual(receiver.accepted_events(), [self.event])

    def test_rejects_missing_or_invalid_signature(self) -> None:
        receiver = MockSOCReceiver(secret=SECRET)

        for signature in (None, "sha256=invalid"):
            with self.subTest(signature=signature):
                response = receiver.receive(self.payload, signature, self.key)
                self.assertEqual(response.status_code, 401)

    def test_rejects_missing_malformed_or_mismatched_idempotency_key(self) -> None:
        receiver = MockSOCReceiver(secret=SECRET)

        for supplied_key in (None, "not-a-sha256-key", "0" * 64):
            with self.subTest(supplied_key=supplied_key):
                response = receiver.receive(self.payload, self.signature, supplied_key)
                self.assertEqual(response.status_code, 400)

    def test_rejects_invalid_json(self) -> None:
        receiver = MockSOCReceiver(secret=SECRET)

        response = receiver.receive(b"{invalid-json", self.signature, self.key)

        self.assertEqual(response.status_code, 400)

    def test_rejects_json_that_is_not_an_object(self) -> None:
        receiver = MockSOCReceiver(secret=SECRET)
        payload = b"[\"event\"]"

        response = receiver.receive(payload, sign_payload(payload, SECRET), self.key)

        self.assertEqual(response.status_code, 400)

    def test_redacts_sensitive_values_in_nested_observation(self) -> None:
        event = {
            "event_id": "event-sensitive",
            "event_type": "decision",
            "safe": "retain-me",
            "token": "token-value",
            "password": "password-value",
            "authorization": "Bearer authorization-value",
            "metadata": {"secret": "nested-secret", "safe_nested": "also-retain-me"},
        }
        payload = build_delivery_payload(event)
        receiver = MockSOCReceiver(secret=SECRET)

        response = receiver.receive(payload, sign_payload(payload, SECRET), idempotency_key(event))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.body["status"], "accepted")
        observation = receiver.observations()[0]["redacted_event"]
        self.assertEqual(observation["token"], "[REDACTED]")
        self.assertEqual(observation["password"], "[REDACTED]")
        self.assertEqual(observation["authorization"], "[REDACTED]")
        self.assertEqual(observation["metadata"]["secret"], "[REDACTED]")
        self.assertEqual(observation["safe"], "retain-me")
        self.assertEqual(observation["metadata"]["safe_nested"], "also-retain-me")

    def test_accepted_events_are_redacted(self) -> None:
        event = {"event_id": "accepted-sensitive", "token": "keep-out", "nested": {"password": "keep-out"}}
        payload = build_delivery_payload(event)
        receiver = MockSOCReceiver(secret=SECRET)

        receiver.receive(payload, sign_payload(payload, SECRET), idempotency_key(event))

        self.assertEqual(receiver.accepted_events(), [{
            "event_id": "accepted-sensitive",
            "token": "[REDACTED]",
            "nested": {"password": "[REDACTED]"},
        }])

    def test_non_string_authentication_inputs_return_errors(self) -> None:
        receiver = MockSOCReceiver(secret=SECRET)

        self.assertEqual(receiver.receive(self.payload, 123, self.key).status_code, 401)
        self.assertEqual(receiver.receive(self.payload, self.signature, 123).status_code, 400)

    def test_rejects_invalid_fault_statuses_at_initialization(self) -> None:
        for statuses in ([99], [600], [200, "503"], [True]):
            with self.subTest(statuses=statuses):
                with self.assertRaises(ValueError):
                    MockSOCReceiver(secret=SECRET, faults={"event": statuses})

    def test_concurrent_replays_only_accept_once(self) -> None:
        receiver = MockSOCReceiver(secret=SECRET)

        def deliver() -> int:
            return receiver.receive(self.payload, self.signature, self.key).status_code

        with ThreadPoolExecutor(max_workers=8) as executor:
            statuses = list(executor.map(lambda _: deliver(), range(32)))

        self.assertEqual(statuses.count(200), 32)
        self.assertEqual(
            [item["status"] for item in receiver.observations()].count("accepted"), 1
        )
        self.assertEqual(receiver.accepted_events(), [self.event])

    def test_fault_sequence_retries_then_accepts_once(self) -> None:
        event = {"event_id": "faulty-event", "event_type": "decision"}
        payload = build_delivery_payload(event)
        key = idempotency_key(event)
        receiver = MockSOCReceiver(secret=SECRET, faults={event["event_id"]: [503, 200]})

        first = receiver.receive(payload, sign_payload(payload, SECRET), key)
        second = receiver.receive(payload, sign_payload(payload, SECRET), key)

        self.assertEqual(first.status_code, 503)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(second.body["status"], "accepted")
        self.assertEqual(receiver.accepted_events(), [event])

    def test_observation_contains_delivery_metadata_and_is_json_serializable(self) -> None:
        receiver = MockSOCReceiver(secret=SECRET)

        receiver.receive(self.payload, self.signature, self.key)

        observation = receiver.observations()[0]
        self.assertEqual(
            set(observation),
            {
                "event_key",
                "idempotency_key",
                "status",
                "validation_result",
                "attempt_number",
                "redacted_event",
            },
        )
        self.assertEqual(observation["event_key"], self.event["event_id"])
        self.assertEqual(observation["idempotency_key"], self.key)
        self.assertEqual(observation["status"], "accepted")
        self.assertEqual(observation["validation_result"], "valid")
        self.assertEqual(observation["attempt_number"], 1)
        json.dumps(observation)

    def test_non_success_faults_are_recorded_without_accepting_event(self) -> None:
        event = {"event_id": "non-success-faults", "event_type": "decision"}
        payload = build_delivery_payload(event)
        key = idempotency_key(event)
        receiver = MockSOCReceiver(secret=SECRET, faults={event["event_id"]: [400, 300, 200]})

        responses = [
            receiver.receive(payload, sign_payload(payload, SECRET), key)
            for _ in range(3)
        ]

        self.assertEqual([response.status_code for response in responses], [400, 300, 200])
        self.assertEqual([response.body["status"] for response in responses], [
            "rejected", "rejected", "accepted"
        ])
        self.assertEqual(receiver.accepted_events(), [event])
        self.assertEqual([item["status"] for item in receiver.observations()], [
            "rejected", "rejected", "accepted"
        ])


if __name__ == "__main__":
    unittest.main()
