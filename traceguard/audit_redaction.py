"""Credential redaction for audit copies, never for execution or authorization.

This is a conservative credential filter, not a classifier for arbitrary private
text. Source storage modes remain responsible for suppressing source content.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

REDACTED = "[REDACTED]"
_PLAN_FIELDS = {"agent_plan", "plan_step", "agent_plan_preview"}
_KEY = re.compile(
    r"(?:authorization|proxyauthorization|cookie|setcookie|password|passwd|"
    r"passphrase|secret|token|apikey|accesskey|accesskeyid|privatekey|credential|credentials)$",
    re.I,
)
_ASSIGNMENT = re.compile(
    r"(?P<prefix>\b[\w.-]*(?:authorization|cookie|password|passwd|passphrase|"
    r"secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?)"
    r"[\"']?\s*[:=]\s*)"
    r"(?P<value>\[REDACTED\]|\"[^\"]*\"|'[^']*'|[^\s&,;}\]\"']+)",
    re.I,
)
_AUTH = re.compile(r"\b(Bearer|Basic)\s+[^\s,;\"'<>]+", re.I)
_PEM = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----.*?"
    r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----", re.S,
)
_USERINFO = re.compile(r"(\b[a-z][a-z0-9+.-]*://)[^\s/@]+@", re.I)
_QUERY = re.compile(r"([?&])([^\s=&#]+)=([^\s&#\"'<>]*)")


def _sensitive_key(key: str) -> bool:
    return bool(_KEY.search(re.sub(r"[^a-z0-9]", "", key.casefold())))


def _text(value: str) -> str:
    if "PRIVATE KEY-----" in value:
        value = _PEM.sub(REDACTED, value)
    if "://" in value and "@" in value:
        value = _USERINFO.sub(lambda m: m[1] + REDACTED + "@", value)
    value = _AUTH.sub(lambda m: m[1] + " " + REDACTED, value)
    if "=" in value and ("?" in value or "&" in value):
        value = _QUERY.sub(
            lambda m: m[1] + m[2] + "=" + REDACTED
            if _sensitive_key(unquote(m[2])) else m[0], value,
        )
    # Preserve delimiters and markers so a second pass is idempotent.
    if ":" in value or "=" in value:
        return _ASSIGNMENT.sub(lambda m: m["prefix"] + REDACTED, value)
    return value


def redact_audit(value: Any, *, context: Any = None, preserve_plans: bool = False,
                 protected_paths: frozenset[tuple] = frozenset()) -> Any:
    """Return a detached JSON-compatible audit copy with credentials removed.

    Sensitive field names are matched case/separator-insensitively, including
    prefixed environment variables. Known values are also removed from echoes
    elsewhere in the same payload (plans, explanations, and metadata).
    Only the controlled demo opts into readable plans; credential filtering still applies.
    """
    secrets: set[str] = set()
    # Request-local cache: never retain arbitrary field names across calls.
    key_cache: dict[str, bool] = {}

    def sensitive_key(key: str) -> bool:
        if key not in key_cache:
            key_cache[key] = _sensitive_key(key)
        return key_cache[key]

    def collect(item: Any, sensitive: bool = False) -> None:
        if isinstance(item, dict):
            for key, child in item.items():
                collect(child, sensitive or sensitive_key(str(key)) or (not preserve_plans and str(key) in _PLAN_FIELDS))
        elif isinstance(item, (list, tuple)):
            for child in item:
                collect(child, sensitive)
        elif isinstance(item, str) and item:
            if sensitive and REDACTED not in item:
                secrets.add(item)
                if re.match(r"^(Bearer|Basic)\s+", item, re.I):
                    secrets.add(item.split(None, 1)[1])
            # Embedded credential echoes are collected only for readable demo
            # evidence. Ordinary runtime audit behavior remains unchanged.
            for match in (_ASSIGNMENT.finditer(item) if preserve_plans else ()):
                assigned = match["value"].strip("\"'")
                if assigned and REDACTED not in assigned and assigned.lower() not in {"bearer", "basic"}:
                    secrets.add(assigned)
            for match in (_AUTH.finditer(item) if preserve_plans else ()):
                auth_value = match[0].split(None, 1)[1]
                if REDACTED not in auth_value:
                    secrets.add(auth_value)
            for match in (_USERINFO.finditer(item) if "://" in item and "@" in item else ()):
                userinfo = match[0][len(match[1]):-1]
                secrets.add(userinfo)
                if ":" in userinfo:
                    secrets.add(userinfo.split(":", 1)[1])
            for match in (_QUERY.finditer(item) if "=" in item and ("?" in item or "&" in item) else ()):
                if _sensitive_key(unquote(match[2])) and match[3]:
                    secrets.add(match[3])

    collect(value)
    collect(context)
    # Longest first prevents partial replacement of overlapping credentials.
    replacements = sorted(secrets, key=len, reverse=True)

    def clean(item: Any, path: tuple = ()) -> Any:
        if path in protected_paths:
            # Explicit schema paths only; never exempt arbitrary argument trees.
            from copy import deepcopy
            return deepcopy(item)
        if isinstance(item, dict):
            return {
                str(key): (REDACTED if path + (str(key),) not in protected_paths
                           and child is not None and not isinstance(child, bool)
                           and (sensitive_key(str(key)) or (not preserve_plans and str(key) in _PLAN_FIELDS))
                           else clean(child, path + (str(key),)))
                for key, child in item.items()
            }
        if isinstance(item, (list, tuple)):
            return [clean(child, path + (index,)) for index, child in enumerate(item)]
        if isinstance(item, str):
            for secret in replacements:
                if len(secret) < 8:
                    # Short passwords must not corrupt hashes or diagnostic IDs.
                    item = re.sub(r"(?<!\w)" + re.escape(secret) + r"(?!\w)",
                                  lambda _: REDACTED, item)
                else:
                    item = item.replace(secret, REDACTED)
            return _text(item)
        return item

    return clean(value)
