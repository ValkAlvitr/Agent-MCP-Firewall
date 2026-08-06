from __future__ import annotations

from traceguard.attribution import build_mapped_views
from traceguard.models import ContextSource


def _source(text: str) -> ContextSource:
    return ContextSource("normalization", "normalization", text, storage_mode="hash_only")


def normalize_text(text: str) -> str:
    """Normalize text before detection while keeping semantic content readable."""
    return build_mapped_views(_source(text), decode=True, compact=False)[0].normalized_text


def compact_text(text: str) -> str:
    """Normalize aggressively for split-token and delimiter bypass detection."""
    views = build_mapped_views(_source(text), decode=True, compact=True)
    return next(
        view.normalized_text
        for view in views
        if "compact" in view.transforms and "base64_decode" not in view.transforms
    )


def decode_obvious_payloads(text: str) -> list[str]:
    """Return best-effort decoded variants for simple encoded injection payloads."""
    return [
        view.normalized_text
        for view in build_mapped_views(_source(text), decode=True, compact=False)
        if "base64_decode" in view.transforms
    ]
