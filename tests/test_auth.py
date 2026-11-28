import sqlite3
import tempfile
import unittest
from pathlib import Path

from traceguard.auth import (
    hash_password,
    hash_session_token,
    new_session_token,
    role_allows,
    validate_session,
    verify_password,
)


class AuthPrimitiveTests(unittest.TestCase):
    def test_password_hash_is_versioned_and_verifies(self) -> None:
        encoded = hash_password("correct horse battery staple", iterations=2_000)
        self.assertRegex(encoded, r"^pbkdf2_sha256\$2000\$[^$]+\$[^$]+$")
        self.assertTrue(verify_password("correct horse battery staple", encoded))
        self.assertFalse(verify_password("wrong password", encoded))

    def test_malformed_password_hash_fails_closed(self) -> None:
        for malformed in ("", "plain-text", "pbkdf2_sha256$bad", "pbkdf2_sha256$999999999999999999$aa$bb"):
            self.assertFalse(verify_password("secret", malformed))

    def test_session_token_hash_is_one_way_and_tokens_are_unpredictable(self) -> None:
        first = new_session_token()
        second = new_session_token()
        self.assertNotEqual(first, second)
        digest = hash_session_token(first)
        self.assertNotEqual(digest, first)
        self.assertEqual(len(digest), 64)
        self.assertNotIn(first, digest)

    def test_session_expiry_revocation_and_disabled_user_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db = sqlite3.connect(Path(tmpdir) / "auth.db")
            try:
                db.execute("CREATE TABLE auth_users (id TEXT, username TEXT, role TEXT, enabled INTEGER)")
                db.execute("CREATE TABLE auth_sessions (id TEXT, user_id TEXT, token_hash TEXT, expires_at REAL, revoked_at REAL, last_seen_at REAL)")
                db.execute("INSERT INTO auth_users VALUES ('u1', 'dev', 'developer', 1)")
                db.execute("INSERT INTO auth_sessions VALUES ('s1', 'u1', ?, 110.0, NULL, 100.0)", (hash_session_token("token"),))
                db.commit()
                valid = validate_session(db, "token", now=105.0)
                self.assertEqual(valid.user_id, "u1")
                self.assertEqual(valid.role, "developer")
                self.assertIsNone(validate_session(db, "token", now=111.0))
                db.execute("UPDATE auth_sessions SET revoked_at = 106.0")
                db.commit()
                self.assertIsNone(validate_session(db, "token", now=105.0))
                db.execute("UPDATE auth_sessions SET revoked_at = NULL")
                db.execute("UPDATE auth_users SET enabled = 0")
                db.commit()
                self.assertIsNone(validate_session(db, "token", now=105.0))
            finally:
                db.close()

    def test_concurrent_sessions_are_independently_valid_and_revocable(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db = sqlite3.connect(Path(tmpdir) / "auth.db")
            try:
                db.execute("CREATE TABLE auth_users (id TEXT, username TEXT, role TEXT, enabled INTEGER)")
                db.execute("CREATE TABLE auth_sessions (id TEXT, user_id TEXT, token_hash TEXT, expires_at REAL, revoked_at REAL, last_seen_at REAL)")
                db.execute("INSERT INTO auth_users VALUES ('u1', 'dev', 'developer', 1)")
                db.executemany(
                    "INSERT INTO auth_sessions VALUES (?, 'u1', ?, 110.0, NULL, 100.0)",
                    [("s1", hash_session_token("token-1")), ("s2", hash_session_token("token-2"))],
                )
                db.commit()
                self.assertEqual(validate_session(db, "token-1", now=105.0).session_id, "s1")
                self.assertEqual(validate_session(db, "token-2", now=105.0).session_id, "s2")
                db.execute("UPDATE auth_sessions SET revoked_at = 105.0 WHERE id = 's1'")
                db.commit()
                self.assertIsNone(validate_session(db, "token-1", now=106.0))
                self.assertIsNotNone(validate_session(db, "token-2", now=106.0))
            finally:
                db.close()

    def test_last_seen_updates_only_after_successful_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db = sqlite3.connect(Path(tmpdir) / "auth.db")
            try:
                db.execute("CREATE TABLE auth_users (id TEXT, username TEXT, role TEXT, enabled INTEGER)")
                db.execute("CREATE TABLE auth_sessions (id TEXT, user_id TEXT, token_hash TEXT, expires_at REAL, revoked_at REAL, last_seen_at REAL)")
                db.execute("INSERT INTO auth_users VALUES ('u1', 'dev', 'developer', 1)")
                db.execute("INSERT INTO auth_sessions VALUES ('s1', 'u1', ?, 110.0, NULL, 100.0)", (hash_session_token("token"),))
                db.commit()
                seen = []
                self.assertIsNone(validate_session(db, "wrong", now=105.0, update_last_seen=lambda sid, ts: seen.append((sid, ts))))
                self.assertEqual(seen, [])
                self.assertIsNotNone(validate_session(db, "token", now=105.0, update_last_seen=lambda sid, ts: seen.append((sid, ts))))
                self.assertEqual(seen, [("s1", 105.0)])
            finally:
                db.close()

    def test_role_permissions_cover_representative_routes(self) -> None:
        allowed = {
            "developer": [("GET", "/api/summary"), ("GET", "/api/live/events"), ("POST", "/api/simulate"), ("GET", "/api/sessions")],
            "security_reviewer": [("GET", "/api/live/events"), ("GET", "/api/approvals"), ("POST", "/api/approvals/a1"), ("GET", "/api/memory-recovery")],
            "admin": [("GET", "/api/live/events"), ("POST", "/api/users"), ("POST", "/api/policy"), ("POST", "/api/setup/install"), ("POST", "/api/mcp-servers/import"), ("GET", "/api/approvals"), ("GET", "/api/memory-recovery")],
        }
        forbidden = {
            "developer": [("POST", "/api/policy"), ("POST", "/api/mcp-servers"), ("POST", "/api/setup/install")],
            "security_reviewer": [("POST", "/api/policy"), ("POST", "/api/mcp-servers"), ("POST", "/api/users"), ("POST", "/api/setup/install")],
            "admin": [("POST", "/api/simulate")],
        }
        for role, routes in allowed.items():
            for method, path in routes:
                self.assertTrue(role_allows(role, method, path), (role, method, path))
        for role, routes in forbidden.items():
            for method, path in routes:
                self.assertFalse(role_allows(role, method, path), (role, method, path))
        self.assertFalse(role_allows("unknown", "GET", "/api/live/events"))
        self.assertFalse(role_allows("developer", "POST", "/api/live/events"))
        self.assertTrue(role_allows("developer", "POST", "/api/policy-releases/r1/submit"))
        self.assertFalse(role_allows("developer", "POST", "/api/policy-releases/r1/publish"))
        self.assertTrue(role_allows("security_reviewer", "POST", "/api/policy-releases/r1/review"))
        self.assertFalse(role_allows("security_reviewer", "POST", "/api/policy-releases/r1/publish"))
        self.assertTrue(role_allows("admin", "POST", "/api/policy-releases/r1/publish"))

    def test_declared_role_rules_and_route_boundaries(self) -> None:
        from traceguard.auth import _ROLE_RULES

        for role, rules in _ROLE_RULES.items():
            for method, route, prefix in rules:
                self.assertTrue(role_allows(role, method, route))
                self.assertFalse(role_allows(role, "PATCH" if method != "PATCH" else "OPTIONS", route))
        self.assertFalse(role_allows("unknown", "GET", "/api/summary"))


if __name__ == "__main__":
    unittest.main()
