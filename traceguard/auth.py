"""Authentication primitives for the hosted TraceGuard console.

This module intentionally has no application or framework dependencies.  Stored
passwords and sessions contain only one-way digests; callers receive a small,
immutable identity record after session validation.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import secrets
import sqlite3
import time
from dataclasses import dataclass
from collections.abc import Callable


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


def update_session_last_seen(db: sqlite3.Connection, session_id: str, now: float) -> None:
    """Persist activity for a validated session."""
    if not isinstance(session_id, str) or not session_id or not math.isfinite(float(now)):
        raise ValueError("invalid session activity")
    db.execute("UPDATE auth_sessions SET last_seen_at = ? WHERE id = ?", (now, session_id))
    db.commit()


def validate_session_record(
    record: dict[str, object] | None,
    *,
    now: float,
    update_last_seen: Callable[[str, float], None],
) -> SessionValidationResult | None:
    """Validate a backend-neutral session lookup record and update activity."""
    try:
        if record is None or not math.isfinite(float(now)):
            return None
        session_id = record["session_id"]
        user_id = record["user_id"]
        expires_at = record["expires_at"]
        revoked_at = record["revoked_at"]
        username = record["username"]
        role = record["role"]
        enabled = record["enabled"]
        if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
            return None
        if revoked_at is not None and (isinstance(revoked_at, bool) or not isinstance(revoked_at, (int, float))):
            return None
        if not isinstance(enabled, (bool, int)) or enabled not in (0, 1):
            return None
        if not enabled or not math.isfinite(float(expires_at)) or float(expires_at) <= now:
            return None
        if revoked_at is not None or any(
            not isinstance(value, str) or not value
            for value in (session_id, user_id, username, role)
        ):
            return None
        if role not in _VALID_ROLES:
            return None
        session = SessionValidationResult(session_id, user_id, username, role)
        update_last_seen(session.session_id, now)
        return session
    except (KeyError, TypeError, ValueError, OverflowError):
        return None


def validate_session(
    db: sqlite3.Connection,
    token: str,
    *,
    now: float | None = None,
    update_last_seen: Callable[[str, float], None] | None = None,
) -> SessionValidationResult | None:
    """Resolve an active session and enabled user, failing closed on bad input."""

    if not isinstance(token, str) or not token:
        return None
    current = time.time() if now is None else now
    try:
        if not math.isfinite(float(current)):
            return None
        token_hash = hash_session_token(token)
        row = db.execute(
            """
            SELECT s.id, s.user_id, s.expires_at, s.revoked_at,
                   u.username, u.role, u.enabled
              FROM auth_sessions AS s
              JOIN auth_users AS u ON u.id = s.user_id
             WHERE s.token_hash = ?
             LIMIT 1
            """,
            (token_hash,),
        ).fetchone()
        if row is None:
            return None
        session_id, user_id, expires_at, revoked_at, username, role, enabled = row
        updater = update_last_seen or (lambda sid, seen_at: update_session_last_seen(db, sid, seen_at))
        return validate_session_record(
            {
                "session_id": session_id,
                "user_id": user_id,
                "expires_at": expires_at,
                "revoked_at": revoked_at,
                "username": username,
                "role": role,
                "enabled": enabled,
            },
            now=current,
            update_last_seen=updater,
        )
    except (sqlite3.Error, TypeError, ValueError, OverflowError):
        return None


_REPORT_READS = (
    "/api/summary",
    "/api/sessions",
    "/api/live/events",
    "/api/scenario-coverage",
    "/api/alignment-batch",
    "/api/external-alignment-scorecard",
)

_ROLE_RULES: dict[str, tuple[tuple[str, str, bool], ...]] = {
    "developer": tuple(("GET", path, False) for path in _REPORT_READS) + (
        ("GET", "/api/sessions/", True),
        ("POST", "/api/simulate", False),
        ("POST", "/api/policy-releases", False),
        ("POST", "/api/policy-releases/", True),
    ),
    "security_reviewer": tuple(("GET", path, False) for path in _REPORT_READS) + (
        ("GET", "/api/sessions/", True),
        ("GET", "/api/approvals", False),
        ("GET", "/api/approvals/", True),
        ("POST", "/api/approvals/", True),
        ("GET", "/api/memory-recovery", False),
        ("POST", "/api/memory-sources/", True),
        ("GET", "/api/policy-releases", False),
        ("POST", "/api/policy-releases/", True),
    ),
    "admin": tuple(("GET", path, False) for path in _REPORT_READS) + (
        ("GET", "/api/sessions/", True),
        ("POST", "/api/users", False),
        ("GET", "/api/policy", False),
        ("POST", "/api/policy", False),
        ("GET", "/api/policy-profiles", False),
        ("POST", "/api/policy-profiles", False),
        ("GET", "/api/policy-versions", False),
        ("POST", "/api/policy-versions", False),
        ("GET", "/api/policy-releases", False),
        ("POST", "/api/policy-releases", False),
        ("POST", "/api/policy-releases/", True),
        ("GET", "/api/scenario-drafts", False),
        ("POST", "/api/scenario-drafts", False),
        ("POST", "/api/scenario-drafts/", True),
        ("GET", "/api/mcp-servers", False),
        ("GET", "/api/mcp-servers/", True),
        ("POST", "/api/mcp-servers", False),
        ("POST", "/api/mcp-servers/", True),
        ("DELETE", "/api/mcp-servers/", True),
        ("POST", "/api/mcp-servers/import", False),
        ("POST", "/api/mcp-servers/protect-config", False),
        ("GET", "/api/mcp-client-configs", False),
        ("POST", "/api/mcp-client-configs/install", False),
        ("POST", "/api/mcp-client-configs/verify", False),
        ("POST", "/api/mcp-client-configs/restore", False),
        ("GET", "/api/setup/status", False),
        ("GET", "/api/setup/operations", False),
        ("GET", "/api/setup/report", False),
        ("POST", "/api/setup/install", False),
        ("GET", "/api/approvals", False),
        ("GET", "/api/approvals/", True),
        ("POST", "/api/approvals/", True),
        ("GET", "/api/memory-recovery", False),
        ("POST", "/api/memory-sources/", True),
    ),
}
_VALID_ROLES = frozenset(_ROLE_RULES)


def role_allows(role: str, method: str, path: str) -> bool:
    """Return whether a role may invoke the given method/path pair."""

    if not isinstance(role, str) or not isinstance(method, str) or not isinstance(path, str):
        return False
    normalized_method = method.upper()
    if path.startswith("/api/policy-releases/") and path.count("/") >= 4 and normalized_method == "POST":
        action = path.rsplit("/", 1)[-1]
        allowed_actions = {
            "developer": {"submit"},
            "security_reviewer": {"review"},
            "admin": {"submit", "review", "publish", "rollback"},
        }
        return action in allowed_actions.get(role, set())
    for allowed_method, route, prefix in _ROLE_RULES.get(role, ()):
        if normalized_method != allowed_method:
            continue
        if path == route or (prefix and path.startswith(route) and len(path) > len(route) and not path[len(route):].startswith("/")):
            return True
    return False
