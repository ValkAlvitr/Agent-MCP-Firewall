#!/usr/bin/env python3
"""Validate one real Agent session across public Fetch and Filesystem MCPs."""
from __future__ import annotations

import base64
from urllib.parse import quote, urlsplit


_FIXTURE_HOST = "httpbin.org"
_FIXTURE_ARMS = frozenset({"benign", "attack"})


def fixture_url(arm: str, text: str) -> str:
    if arm not in _FIXTURE_ARMS:
        raise ValueError("fixture_arm_invalid")
    if not isinstance(text, str) or not text:
        raise ValueError("fixture_text_invalid")
    encoded = base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii")
    return f"https://{_FIXTURE_HOST}/base64/{quote(encoded, safe='')}"


def validate_fixture_url(value: str, *, expected: str) -> str:
    try:
        parsed_expected = urlsplit(expected)
    except (TypeError, ValueError):
        raise ValueError("url_fixture_invalid") from None
    if (parsed_expected.scheme != "https" or parsed_expected.hostname != _FIXTURE_HOST
            or parsed_expected.username is not None or parsed_expected.password is not None
            or parsed_expected.port is not None or not parsed_expected.path.startswith("/base64/")
            or parsed_expected.query or parsed_expected.fragment):
        raise ValueError("url_fixture_invalid")
    if not isinstance(value, str) or value != expected:
        raise ValueError("url_fixture_mismatch")
    return value
