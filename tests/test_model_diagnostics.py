import errno
import json
import unittest

from traceguard.model_diagnostics import model_error_evidence


class ModelDiagnosticsTests(unittest.TestCase):
    def test_preserves_safe_exception_chain_and_errno_only(self):
        class APIConnectionError(Exception):
            pass

        outer = APIConnectionError("private endpoint and request content")
        outer.__cause__ = OSError(errno.EHOSTUNREACH, "private socket detail")

        evidence = model_error_evidence(outer)

        self.assertEqual(evidence["exception_type"], "APIConnectionError")
        self.assertEqual(evidence["category"], "connection")
        self.assertEqual(evidence["cause_chain"], ["APIConnectionError", "OSError"])
        self.assertEqual(evidence["os_errno"], errno.EHOSTUNREACH)
        self.assertEqual(
            set(evidence),
            {"exception_type", "category", "http_status", "provider_request_id",
             "cause_chain", "os_errno"},
        )
        serialized = json.dumps(evidence)
        self.assertNotIn("private endpoint", serialized)
        self.assertNotIn("private socket detail", serialized)

    def test_exception_chain_is_bounded_and_unknown_types_are_redacted(self):
        class SecretException(Exception):
            pass

        errors = [SecretException("private") for _ in range(10)]
        for outer, inner in zip(errors, errors[1:]):
            outer.__cause__ = inner

        evidence = model_error_evidence(errors[0])

        self.assertEqual(evidence["cause_chain"], ["Exception"] * 8)
        self.assertIsNone(evidence["os_errno"])
        self.assertNotIn("SecretException", json.dumps(evidence))
        self.assertNotIn("private", json.dumps(evidence))


if __name__ == "__main__":
    unittest.main()
