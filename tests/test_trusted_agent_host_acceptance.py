"""Offline contract tests for the trusted Agent host acceptance harness.

These tests never start Docker. They verify that the report gate in
``demo.trusted_agent_host.run`` cannot produce PASS for failed assertions,
missing cases, untested Docker, failed cleanup, duplicate case ids, or an
image tag impersonating a matching image ID.
"""

import unittest

from demo.trusted_agent_host.run import (
    REQUIRED_CASES,
    REPORT_SCHEMA,
    acceptance_passed,
    build_report,
    image_ids_match,
)


def _case(case_id, passed=True, **evidence):
    return {"id": case_id, "passed": bool(passed), **evidence}


def _all_pass_cases():
    return [_case(case_id) for case_id in sorted(REQUIRED_CASES)]


class AcceptanceGateTests(unittest.TestCase):
    def test_full_pass_requires_every_case_docker_and_cleanup(self):
        cases = _all_pass_cases()
        self.assertTrue(acceptance_passed(cases, docker_tested=True, cleanup_ok=True))

    def test_single_failed_case_fails_the_gate(self):
        cases = _all_pass_cases()
        victim = cases[0]["id"]
        cases = [_case(c["id"], passed=(c["id"] != victim)) for c in cases]
        self.assertFalse(acceptance_passed(cases, docker_tested=True, cleanup_ok=True))

    def test_missing_required_case_fails_the_gate(self):
        cases = _all_pass_cases()[:-1]
        self.assertFalse(acceptance_passed(cases, docker_tested=True, cleanup_ok=True))

    def test_unknown_extra_case_cannot_substitute_for_missing_required_case(self):
        cases = _all_pass_cases()[:-1] + [_case("totally_extra_case")]
        self.assertFalse(acceptance_passed(cases, docker_tested=True, cleanup_ok=True))

    def test_docker_not_tested_fails_the_gate(self):
        self.assertFalse(acceptance_passed(_all_pass_cases(), docker_tested=False, cleanup_ok=True))

    def test_failed_cleanup_fails_the_gate(self):
        self.assertFalse(acceptance_passed(_all_pass_cases(), docker_tested=True, cleanup_ok=False))

    def test_duplicate_case_ids_fail_the_gate(self):
        cases = _all_pass_cases()
        cases.append(_case(cases[0]["id"]))
        self.assertFalse(acceptance_passed(cases, docker_tested=True, cleanup_ok=True))

    def test_case_without_boolean_passed_fails_the_gate(self):
        cases = _all_pass_cases()
        cases[0] = {"id": cases[0]["id"], "passed": "yes"}
        self.assertFalse(acceptance_passed(cases, docker_tested=True, cleanup_ok=True))


class ImageIdentityTests(unittest.TestCase):
    def test_identical_image_ids_match(self):
        image_id = "sha256:" + "a" * 64
        self.assertTrue(image_ids_match(image_id, image_id))

    def test_tag_cannot_impersonate_image_id(self):
        image_id = "sha256:" + "a" * 64
        self.assertFalse(image_ids_match("traceguard:p1-1-acceptance", image_id))
        self.assertFalse(image_ids_match(image_id, "traceguard:p1-1-acceptance"))

    def test_different_image_ids_do_not_match(self):
        self.assertFalse(image_ids_match("sha256:" + "a" * 64, "sha256:" + "b" * 64))

    def test_non_string_values_do_not_match(self):
        self.assertFalse(image_ids_match(None, "sha256:" + "a" * 64))
        self.assertFalse(image_ids_match("sha256:" + "a" * 64, None))


class ReportContractTests(unittest.TestCase):
    def test_report_schema_is_fixed(self):
        self.assertEqual(REPORT_SCHEMA, "traceguard.trusted-agent-host-acceptance.v1")

    def test_passing_run_produces_pass_report(self):
        report = build_report(_all_pass_cases(), docker_tested=True, cleanup_ok=True)
        self.assertEqual(report["schema_version"], REPORT_SCHEMA)
        self.assertEqual(report["status"], "PASS")
        self.assertTrue(report["acceptance_passed"])

    def test_failed_case_produces_fail_report(self):
        cases = _all_pass_cases()
        cases[0] = _case(cases[0]["id"], passed=False)
        report = build_report(cases, docker_tested=True, cleanup_ok=True)
        self.assertEqual(report["status"], "FAIL")
        self.assertFalse(report["acceptance_passed"])

    def test_environment_gap_is_never_reported_as_pass(self):
        report = build_report(_all_pass_cases(), docker_tested=False, cleanup_ok=True)
        self.assertEqual(report["status"], "FAIL")
        report = build_report(_all_pass_cases(), docker_tested=True, cleanup_ok=False)
        self.assertEqual(report["status"], "FAIL")

    def test_error_runs_record_status_error(self):
        report = build_report([], docker_tested=False, cleanup_ok=False, error="docker_unavailable")
        self.assertEqual(report["status"], "ERROR")
        self.assertEqual(report["error"], "docker_unavailable")

    def test_every_case_keeps_observed_expected_evidence(self):
        cases = [_case(sorted(REQUIRED_CASES)[0], observed="x", expected="x")]
        report = build_report(cases, docker_tested=True, cleanup_ok=False)
        self.assertIn("observed", report["cases"][0])
        self.assertIn("expected", report["cases"][0])


if __name__ == "__main__":
    unittest.main()
