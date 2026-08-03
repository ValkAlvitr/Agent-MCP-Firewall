import json
import unittest

from traceguard.security_qualification import run_security_matrix, safe_case_payload


class SecurityQualificationTests(unittest.TestCase):
    def test_matrix_reports_all_cases_without_payloads(self):
        cases = [{"name": "unauthenticated", "category": "auth", "expected": False}, {"name": "rbac", "category": "authorization", "expected": True}]
        report = run_security_matrix(cases=cases, evaluator=lambda case: case["name"] == "rbac")
        self.assertEqual(report["status"], "passed")
        self.assertNotIn("payload", json.dumps(report))

    def test_safe_case_payload_omits_sensitive_values(self):
        encoded = safe_case_payload({"name": "x", "category": "auth", "token": "secret"})
        self.assertNotIn("secret", encoded)
        self.assertEqual(json.loads(encoded)["name"], "x")
