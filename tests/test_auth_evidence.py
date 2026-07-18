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
        evidence = build_auth_evidence(
            users=[{"username": "alice", "role": "developer", "enabled": True}],
            route_decisions=[{"role": "developer", "method": "GET", "path": "/api/summary", "status": 200}],
            auth_events=[{"event": "login_failure", "username": "alice", "password": "secret", "token": "raw-token"}],
        )
        self.assertEqual(evidence["schema_version"], "authenticated_soc_rbac_eval.v1")
        serialized = json.dumps(evidence, sort_keys=True)
        self.assertNotIn("secret", serialized)
        self.assertNotIn("raw-token", serialized)
        self.assertNotIn("session_id", serialized)


if __name__ == "__main__":
    unittest.main()
