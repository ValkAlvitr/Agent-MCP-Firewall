import json
import argparse
import importlib
import os
import socket
import subprocess
import sys
import threading
import time
import tempfile
from pathlib import Path
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
import unittest

from traceguard.mock_soc_receiver import MockSOCReceiver, make_server
from traceguard.soc_connector import DeliveryResponse, deliver_with_ledger
from traceguard.store import AuditStore
from traceguard.soc_connector import (
    build_delivery_payload,
    idempotency_key,
    sign_payload,
)


SECRET = "test-secret"
demo_mock_soc_receiver = importlib.import_module("demo.mock_soc_receiver")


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
        for statuses in ([99], [100], [199], [204], [304], [600], [200, "503"], [True]):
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


class MockSOCReceiverDemoTests(unittest.TestCase):
    def test_fault_parser_rejects_non_integer_and_out_of_range_statuses(self) -> None:
        for value in (
            "event:not-int", "event:99", "event:100", "event:199",
            "event:204", "event:304", "event:600", "event:200,700",
        ):
            with self.subTest(value=value):
                with self.assertRaises(argparse.ArgumentTypeError):
                    demo_mock_soc_receiver._fault(value)

    def test_repeated_fault_events_merge_status_sequences(self) -> None:
        self.assertEqual(
            demo_mock_soc_receiver._faults(
                [("event", [503, 429]), ("event", [200])]
            ),
            {"event": [503, 429, 200]},
        )

    def test_secret_resolution_rejects_whitespace_only_values(self) -> None:
        for explicit, environment in (("   ", None), (None, "\t")):
            with self.subTest(explicit=explicit, environment=environment):
                with self.assertRaises(ValueError):
                    demo_mock_soc_receiver._resolve_secret(explicit, environment)

    def test_secret_resolution_preserves_non_whitespace_secret(self) -> None:
        self.assertEqual(demo_mock_soc_receiver._resolve_secret(" secret ", None), " secret ")

    def test_demo_exits_cleanly_after_sigterm(self) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        process = subprocess.Popen(
            [sys.executable, "demo/mock_soc_receiver.py", "--port", str(port), "--secret", SECRET],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                with socket.socket() as connection:
                    connection.settimeout(0.1)
                    try:
                        connection.connect(("127.0.0.1", port))
                        break
                    except OSError:
                        time.sleep(0.02)
            else:
                self.fail("demo did not start listening")
            process.terminate()
            stdout, stderr = process.communicate(timeout=3)
            self.assertEqual(process.returncode, 0, stdout)
            self.assertNotIn("Traceback", stderr)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=2)

    def test_http_delivery_retries_fault_and_ledger_suppresses_duplicate(self) -> None:
        event = {"event_id": "http-fault", "event_type": "decision"}
        payload = build_delivery_payload(event)
        receiver = MockSOCReceiver(secret=SECRET, faults={event["event_id"]: [503]})
        server = make_server("127.0.0.1", 0, receiver)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def sender(body: bytes, signature: str, key: str) -> DeliveryResponse:
                request = urllib.request.Request(
                    f"http://127.0.0.1:{server.server_port}/events",
                    data=body,
                    headers={"X-TraceGuard-Signature": signature, "Idempotency-Key": key},
                    method="POST",
                )
                try:
                    response = urllib.request.urlopen(request, timeout=2)
                except urllib.error.HTTPError as error:
                    return DeliveryResponse(error.code, error.read().decode())
                with response:
                    return DeliveryResponse(response.status, response.read().decode())

            with tempfile.TemporaryDirectory() as directory:
                store = AuditStore(Path(directory) / "audit.db")
                first = deliver_with_ledger(
                    store=store, connector_id="http", event=event, secret=SECRET,
                    sender=sender, max_attempts=2, sleeper=lambda _delay: None,
                )
                observations_after_delivery = len(receiver.observations())
                second = deliver_with_ledger(
                    store=store, connector_id="http", event=event, secret=SECRET,
                    sender=sender, max_attempts=2, sleeper=lambda _delay: None,
                )
                store.close()
            self.assertEqual((first.status, first.attempts), ("delivered", 2))
            self.assertEqual((second.status, second.attempts), ("duplicate", 2))
            self.assertEqual(len(receiver.observations()), observations_after_delivery)
            self.assertEqual(receiver.accepted_events(), [event])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


class MockSOCReceiverHTTPTests(unittest.TestCase):
    def setUp(self) -> None:
        self.event = {"event_id": "http-event", "event_type": "decision", "token": "secret-value"}
        self.payload = build_delivery_payload(self.event)
        self.receiver = MockSOCReceiver(secret=SECRET)
        self.server = make_server("127.0.0.1", 0, self.receiver)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, method: str, path: str, data: bytes | None = None, headers: dict[str, str] | None = None):
        request = urllib.request.Request(self.base_url + path, data=data, headers=headers or {}, method=method)
        try:
            return urllib.request.urlopen(request, timeout=2)
        except urllib.error.HTTPError as error:
            return error

    def read_json(self, response):
        body = response.read()
        self.assertEqual(response.headers["Content-Type"], "application/json")
        self.assertEqual(int(response.headers["Content-Length"]), len(body))
        return response.status, json.loads(body)

    def test_post_events_success_and_does_not_leak_sensitive_values(self) -> None:
        response = self.request("POST", "/events", self.payload, {
            "X-TraceGuard-Signature": sign_payload(self.payload, SECRET),
            "Idempotency-Key": idempotency_key(self.event),
        })
        status, body = self.read_json(response)
        self.assertEqual(status, 200)
        serialized = json.dumps(body)
        for value in (SECRET, "secret-value", sign_payload(self.payload, SECRET), idempotency_key(self.event)):
            self.assertNotIn(value, serialized)

    def test_post_events_error_is_json_and_does_not_echo_payload(self) -> None:
        response = self.request("POST", "/events", self.payload, {
            "X-TraceGuard-Signature": "invalid-signature",
            "Idempotency-Key": "sensitive-idempotency-key",
        })
        status, body = self.read_json(response)
        self.assertEqual(status, 401)
        self.assertNotIn("invalid-signature", json.dumps(body))
        self.assertNotIn("sensitive-idempotency-key", json.dumps(body))
        self.assertNotIn("secret-value", json.dumps(body))

    def test_health_events_and_reset(self) -> None:
        self.request("POST", "/events", self.payload, {
            "X-TraceGuard-Signature": sign_payload(self.payload, SECRET),
            "Idempotency-Key": idempotency_key(self.event),
        }).read()
        status, health = self.read_json(self.request("GET", "/healthz"))
        self.assertEqual((status, health), (200, {"status": "ok"}))
        status, events = self.read_json(self.request("GET", "/events"))
        self.assertEqual(status, 200)
        self.assertEqual(len(events), 1)
        self.assertNotIn("secret-value", json.dumps(events))
        self.assertNotIn("idempotency_key", events[0])
        self.assertNotIn(idempotency_key(self.event), json.dumps(events))
        status, reset = self.read_json(self.request("POST", "/admin/reset"))
        self.assertEqual((status, reset), (200, {"status": "reset"}))
        self.assertEqual(self.read_json(self.request("GET", "/events"))[1], [])

    def test_unknown_path_and_wrong_method(self) -> None:
        self.assertEqual(self.request("GET", "/missing").status, 404)
        for method, path in (
            ("PUT", "/healthz"), ("POST", "/healthz"), ("GET", "/admin/reset"),
            ("TRACE", "/events"), ("OPTIONS", "/missing"),
        ):
            with self.subTest(method=method, path=path):
                self.assertEqual(self.request(method, path).status, 405)

    def test_oversized_content_length_is_rejected_without_waiting_for_body(self) -> None:
        with socket.create_connection(("127.0.0.1", self.server.server_port), timeout=1) as connection:
            connection.sendall(
                b"POST /events HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: 1048577\r\n"
                b"Connection: keep-alive\r\n\r\n"
            )
            connection.settimeout(1)
            response = connection.recv(4096)
        self.assertIn(b"HTTP/1.0 413", response)
        self.assertIn(b"Connection: close", response)


if __name__ == "__main__":
    unittest.main()
