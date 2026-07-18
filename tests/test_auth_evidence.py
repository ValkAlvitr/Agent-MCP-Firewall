import json
import unittest

from traceguard.auth_evidence import build_auth_evidence, sanitize_auth_event


class AuthEvidenceTests(unittest.TestCase):
    def test_auth_event_summary_is_redacted(self) -> None:
        event = sanitize_auth_event(
            {
                "event": "login_success",
                "username": "alice",
                "password": "correct horse battery staple",
                "token": "bearer-secret",
                "session_id": "session-raw",
                "detail": {"authorization": "Bearer bearer-secret"},
            }
        )
        serialized = json.dumps(event, sort_keys=True)
        self.assertNotIn("correct horse battery staple", serialized)
        self.assertNotIn("bearer-secret", serialized)
        self.assertNotIn("session-raw", serialized)
        self.assertEqual(event["event"], "login_success")
        self.assertEqual(event["username"], "alice")

    def test_evidence_contract_is_deterministic_and_secret_free(self) -> None:
        inputs = dict(
            users=[{"username": "alice", "role": "developer", "enabled": True}],
            route_decisions=[{"role": "developer", "method": "GET", "path": "/api/summary", "status": 200}],
            auth_events=[
                {
                    "event": "login_failure",
                    "username": "alice",
                    "password": "secret",
                    "token": "raw-token",
                    "session_id": "session-raw",
                    "private_path": "/home/private/auth.db",
                }
            ],
        )
        evidence = build_auth_evidence(**inputs)
        repeat = build_auth_evidence(**inputs)
        self.assertEqual(evidence["schema_version"], "authenticated_soc_rbac_eval.v1")
        self.assertEqual(json.dumps(evidence, sort_keys=True), json.dumps(repeat, sort_keys=True))
        serialized = json.dumps(evidence, sort_keys=True)
        self.assertNotIn("secret", serialized)
        self.assertNotIn("raw-token", serialized)
        self.assertNotIn("session-raw", serialized)
        self.assertNotIn("/home/private", serialized)

    def test_unknown_roles_fail_and_lifecycle_accepts_event_type(self) -> None:
        evidence = build_auth_evidence(
            users=[{"username": "alice", "role": "analyst", "enabled": True}],
            route_decisions=[{"role": "analyst", "method": "GET", "path": "/api/summary", "status": 200}],
            auth_events=[
                {"event_type": "login_succeeded"},
                {"event_type": "logout_succeeded"},
                {"event_type": "session_expired"},
                {"event_type": "session_revoked"},
            ],
            migration_idempotent=True,
        )
        self.assertEqual(evidence["configured_roles"], [])
        self.assertEqual(evidence["invalid_roles"], ["analyst"])
        self.assertFalse(evidence["summary"]["all_passed"])
        self.assertTrue(all(evidence["auth_lifecycle"].values()))

    def test_route_matrix_mismatch_fails_contract(self) -> None:
        evidence = build_auth_evidence(
            users=[
                {"username": "a", "role": "admin"},
                {"username": "d", "role": "developer"},
                {"username": "r", "role": "security_reviewer"},
            ],
            route_decisions=[{"id": "anonymous_health", "role": "anonymous", "method": "POST", "path": "/api/health", "status": 200, "decision": "allow"}],
            auth_events=[{"event": name} for name in ("login_success", "logout", "session_expired", "session_revoked")],
            migration_idempotent=True,
        )
        self.assertFalse(evidence["summary"]["all_passed"])
        self.assertFalse(evidence["route_decisions"]["cases"][0]["passed"])

    def test_free_text_credential_assignments_are_redacted(self) -> None:
        event = sanitize_auth_event({"detail": "password=top-secret token:raw-token secret hidden bearer abc session_id=session-raw secret=top secret:top api_key=abc credential=xyz private_key=key"})
        serialized = json.dumps(event)
        for value in ("top-secret", "raw-token", "hidden", "abc", "session-raw", "top", "xyz", "key"):
            self.assertNotIn(value, serialized)


if __name__ == "__main__":
    unittest.main()
