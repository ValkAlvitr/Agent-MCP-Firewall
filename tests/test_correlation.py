"""Behavioral tests for TraceGuard correlation context transport."""

import base64
import hashlib
import json
import unittest

from traceguard.correlation import (
    TRACEGUARD_CORRELATION_ENV,
    TraceGuardCorrelationContext,
    TraceGuardCorrelationError,
)


TRACE_ID = "123e4567-e89b-12d3-a456-426614174000"
NOW = 1_700_000_000


def _encode_payload(payload):
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")
    return base64.urlsafe_b64encode(encoded).decode("ascii").rstrip("=")


def _signed_value(**changes):
    unsigned = {
        "version": 1,
        "trace_id": TRACE_ID,
        "parent_run_id": "run-42",
        "parent_call_id": "call-9",
        "issued_at": NOW,
    }
    unsigned.update(changes)
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("ascii")
    payload = dict(unsigned, integrity_tag=hashlib.sha256(canonical).hexdigest())
    return _encode_payload(payload)


class TraceGuardCorrelationContextTests(unittest.TestCase):
    def test_valid_round_trip_uses_canonical_urlsafe_value(self):
        context = TraceGuardCorrelationContext.create(
            trace_id=TRACE_ID,
            parent_run_id="run-42",
            parent_call_id="call-9",
            issued_at=NOW,
        )

        value = context.to_environment_value()
        restored = TraceGuardCorrelationContext.from_environment_value(value, now=NOW)
        decoded_payload = json.loads(base64.urlsafe_b64decode(value + "=="))
        decoded_json = json.dumps(decoded_payload, sort_keys=True)

        self.assertEqual(restored, context)
        self.assertNotIn("=", value)
        self.assertEqual(value, context.to_environment_value())
        self.assertEqual(
            set(decoded_payload),
            {
                "version",
                "trace_id",
                "parent_run_id",
                "parent_call_id",
                "issued_at",
                "integrity_tag",
            },
        )
        for forbidden_value in (
            "tool_arguments=--force",
            "source_content=internal-report",
            "credential=sk-live-example",
            "policy_data=restricted",
            "approval_state=approved",
        ):
            with self.subTest(forbidden_value=forbidden_value):
                self.assertNotIn(forbidden_value, decoded_json)

    def test_create_rejects_positional_arguments(self):
        with self.assertRaises(TypeError):
            TraceGuardCorrelationContext.create(TRACE_ID, "run-42", "call-9", NOW)

    def test_environment_round_trip(self):
        context = TraceGuardCorrelationContext.create(
            trace_id=TRACE_ID,
            parent_run_id="run-42",
            parent_call_id="call-9",
            issued_at=NOW,
        )
        environment = {"UNRELATED": "preserved"}

        context.to_environment(environment)

        self.assertEqual(environment["UNRELATED"], "preserved")
        self.assertEqual(
            TraceGuardCorrelationContext.from_environment(environment, now=NOW), context
        )

    def test_absent_environment_value_is_isolated(self):
        environment = {"UNRELATED": "preserved"}

        self.assertIsNone(TraceGuardCorrelationContext.from_environment(environment, now=NOW))

    def test_malformed_base64_or_json_is_rejected_without_detail(self):
        for value in ("%%%", _encode_payload(["not", "an", "object"])):
            with self.subTest(value=value):
                with self.assertRaisesRegex(
                    TraceGuardCorrelationError, r"^Invalid TraceGuard correlation context\.$"
                ):
                    TraceGuardCorrelationContext.from_environment_value(value, now=NOW)

    def test_missing_integrity_tag_is_rejected(self):
        value = _encode_payload(
            {
                "version": 1,
                "trace_id": TRACE_ID,
                "parent_run_id": "run-42",
                "parent_call_id": "call-9",
                "issued_at": NOW,
            }
        )

        with self.assertRaisesRegex(
            TraceGuardCorrelationError, r"^Invalid TraceGuard correlation context\.$"
        ):
            TraceGuardCorrelationContext.from_environment_value(value, now=NOW)

    def test_altered_payload_or_tag_reports_integrity_failure(self):
        valid = _signed_value()
        payload = json.loads(base64.urlsafe_b64decode(valid + "=="))
        payload["parent_run_id"] = "run-altered"
        altered_payload = _encode_payload(payload)
        payload = json.loads(base64.urlsafe_b64decode(valid + "=="))
        payload["integrity_tag"] = "0" * 64
        altered_tag = _encode_payload(payload)

        for value in (altered_payload, altered_tag):
            with self.subTest(value=value):
                with self.assertRaisesRegex(
                    TraceGuardCorrelationError, r"^Correlation context integrity check failed\.$"
                ):
                    TraceGuardCorrelationContext.from_environment_value(value, now=NOW)

    def test_non_ascii_integrity_tag_is_rejected_without_type_error(self):
        valid = _signed_value()
        payload = json.loads(base64.urlsafe_b64decode(valid + "=="))
        payload["integrity_tag"] = "caf\u00e9"

        with self.assertRaisesRegex(
            TraceGuardCorrelationError, r"^Invalid TraceGuard correlation context\.$"
        ):
            TraceGuardCorrelationContext.from_environment_value(
                _encode_payload(payload), now=NOW
            )

    def test_unknown_field_is_rejected(self):
        with self.assertRaisesRegex(
            TraceGuardCorrelationError, r"^Invalid TraceGuard correlation context\.$"
        ):
            TraceGuardCorrelationContext.from_environment_value(
                _signed_value(extra="must-not-pass"), now=NOW
            )

    def test_non_uuid_trace_id_is_rejected(self):
        with self.assertRaisesRegex(
            TraceGuardCorrelationError, r"^Invalid TraceGuard correlation context\.$"
        ):
            TraceGuardCorrelationContext.from_environment_value(
                _signed_value(trace_id="not-a-uuid"), now=NOW
            )

    def test_overlong_or_non_ascii_parent_identifier_is_rejected(self):
        for field, value in (
            ("parent_run_id", "r" * 129),
            ("parent_call_id", "call-caf\u00e9"),
        ):
            with self.subTest(field=field):
                with self.assertRaisesRegex(
                    TraceGuardCorrelationError, r"^Invalid TraceGuard correlation context\.$"
                ):
                    TraceGuardCorrelationContext.from_environment_value(
                        _signed_value(**{field: value}), now=NOW
                    )

    def test_expired_context_is_rejected(self):
        with self.assertRaisesRegex(
            TraceGuardCorrelationError, r"^Invalid TraceGuard correlation context\.$"
        ):
            TraceGuardCorrelationContext.from_environment_value(
                _signed_value(issued_at=NOW - 301), now=NOW, max_age_seconds=300
            )

    def test_context_beyond_future_skew_is_rejected(self):
        with self.assertRaisesRegex(
            TraceGuardCorrelationError, r"^Invalid TraceGuard correlation context\.$"
        ):
            TraceGuardCorrelationContext.from_environment_value(
                _signed_value(issued_at=NOW + 61), now=NOW
            )

    def test_negative_max_age_is_rejected(self):
        with self.assertRaisesRegex(
            TraceGuardCorrelationError, r"^max_age_seconds must be non-negative\.$"
        ):
            TraceGuardCorrelationContext.from_environment_value(
                _signed_value(), now=NOW, max_age_seconds=-1
            )


if __name__ == "__main__":
    unittest.main()
