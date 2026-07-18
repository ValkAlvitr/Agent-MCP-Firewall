"""Authentication primitives for the hosted TraceGuard console.

This module intentionally has no application or framework dependencies.  Stored
passwords and sessions contain only one-way digests; callers receive a small,
immutable identity record after session validation.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import sqlite3
import time
from dataclasses import dataclass
from typing import Any


PASSWORD_VERSION = "pbkdf2_sha256"
DEFAULT_ITERATIONS = 310_000
MAX_ITERATIONS = 10_000_000
SALT_BYTES = 16
DK_BYTES = 32


@dataclass(frozen=True)
class SessionValidationResult:
    """The identity and session metadata associated with a valid bearer token."""

    session_id: str
    user_id: str
    username: str
    role: str


def _b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def hash_password(password: str, *, iterations: int = DEFAULT_ITERATIONS) -> str:
    """Return a versioned PBKDF2-HMAC-SHA256 password representation."""

    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if isinstance(iterations, bool) or not isinstance(iterations, int):
        raise TypeError("iterations must be an integer")
    if iterations < 1 or iterations > MAX_ITERATIONS:
        raise ValueError("iterations out of range")
    salt = secrets.token_bytes(SALT_BYTES)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=DK_BYTES)
    return f"{PASSWORD_VERSION}${iterations}${_b64encode(salt)}${_b64encode(digest)}"


def verify_password(password: str, encoded: str) -> bool:
    """Verify a password, rejecting malformed or unreasonably expensive hashes."""

    if not isinstance(password, str) or not isinstance(encoded, str):
        return False
    try:
        parts = encoded.split("$")
        if len(parts) != 4 or parts[0] != PASSWORD_VERSION:
            return False
        iteration_text = parts[1]
        if not iteration_text.isdecimal() or len(iteration_text) > 8:
            return False
        iterations = int(iteration_text)
        if iterations < 1 or iterations > MAX_ITERATIONS:
            return False
        salt = base64.b64decode(parts[2], validate=True)
        expected = base64.b64decode(parts[3], validate=True)
        if not (8 <= len(salt) <= 64) or len(expected) != DK_BYTES:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=DK_BYTES)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, UnicodeError):
        return False


def new_session_token() -> str:
    """Generate a cryptographically random bearer token."""

    return secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    """Hash a bearer token for storage or lookup."""

    if not isinstance(token, str):
        raise TypeError("token must be a string")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def validate_session(db: sqlite3.Connection, token: str, *, now: float | None = None) -> SessionValidationResult | None:
    """Resolve an active session and enabled user, failing closed on bad input."""

    if not isinstance(token, str) or not token:
        return None
    current = time.time() if now is None else now
    try:
        token_hash = hash_session_token(token)
        row = db.execute(
            """
            SELECT s.id, s.user_id, s.expires_at, s.revoked_at,
                   u.username, u.role, u.enabled
              FROM auth_sessions AS s
              JOIN users AS u ON u.id = s.user_id
             WHERE s.token_hash = ?
             LIMIT 1
            """,
            (token_hash,),
        ).fetchone()
        if row is None:
            return None
        session_id, user_id, expires_at, revoked_at, username, role, enabled = row
        if not enabled or expires_at is None or float(expires_at) <= current:
            return None
        # A revocation marker invalidates the session immediately, regardless
        # of the timestamp supplied by a deterministic test clock.
        if revoked_at is not None:
            return None
        return SessionValidationResult(str(session_id), str(user_id), str(username), str(role))
    except (sqlite3.Error, TypeError, ValueError, OverflowError):
        return None


_ROLE_RULES: dict[str, tuple[tuple[str, str, bool], ...]] = {
    "developer": (
        ("GET", "/api/summary", False),
        ("POST", "/api/simulate", False),
        ("GET", "/api/sessions", False),
    ),
    "security_reviewer": (
        ("GET", "/api/approvals", False),
        ("POST", "/api/approvals/", True),
        ("GET", "/api/memory-recovery", False),
    ),
    "admin": (
        ("POST", "/api/users", False),
        ("POST", "/api/policy", False),
        ("POST", "/api/setup/install", False),
        ("POST", "/api/mcp-servers/import", False),
        ("GET", "/api/approvals", False),
        ("GET", "/api/memory-recovery", False),
    ),
}


def role_allows(role: str, method: str, path: str) -> bool:
    """Return whether a role may invoke the given method/path pair."""

    if not isinstance(role, str) or not isinstance(method, str) or not isinstance(path, str):
        return False
    normalized_method = method.upper()
    for allowed_method, route, prefix in _ROLE_RULES.get(role, ()):
        if normalized_method != allowed_method:
            continue
        if path == route or (prefix and path.startswith(route) and len(path) > len(route)):
            return True
    return False
