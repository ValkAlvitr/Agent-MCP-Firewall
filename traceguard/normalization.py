from __future__ import annotations

import base64
import re
import unicodedata
from urllib.parse import unquote


ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
WHITESPACE_RE = re.compile(r"\s+")
BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}\b")
COMMENT_MARKER_RE = re.compile(r"(/\*|\*/|<!--|-->|#|//)")
COMPACT_PUNCT_RE = re.compile(r"[\s\-_.,;:|/\\*#`'\"()[\]{}<>]+")


def normalize_text(text: str) -> str:
    """Normalize text before detection while keeping semantic content readable."""
    normalized = unicodedata.normalize("NFKC", text)
    normalized = ZERO_WIDTH_RE.sub("", normalized)
    normalized = unquote(normalized)
    normalized = WHITESPACE_RE.sub(" ", normalized)
    return normalized.strip()


def compact_text(text: str) -> str:
    """Normalize aggressively for split-token and delimiter bypass detection."""
    normalized = normalize_text(text).lower()
    normalized = COMMENT_MARKER_RE.sub(" ", normalized)
    return COMPACT_PUNCT_RE.sub("", normalized)


def decode_obvious_payloads(text: str) -> list[str]:
    """Return best-effort decoded variants for simple encoded injection payloads."""
    variants: list[str] = []
    for match in BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        try:
            decoded = base64.b64decode(token + "===", validate=False)
            decoded_text = decoded.decode("utf-8", errors="ignore")
        except Exception:
            continue
        if decoded_text and any(ch.isalpha() for ch in decoded_text):
            variants.append(normalize_text(decoded_text))
    return variants
