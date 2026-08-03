"""Bounded, dependency-free observability primitives."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from time import time
from typing import Any

_SENSITIVE = re.compile(r"token|password|secret|authorization|cookie|dsn|api[_-]?key", re.I)


def correlation_hash(value: str) -> str:
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:16]


def redact_fields(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: "[REDACTED]" if _SENSITIVE.search(str(key)) else redact_fields(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_fields(item) for item in value[:100]]
    if isinstance(value, str) and len(value) > 512:
        return value[:512] + "...[TRUNCATED]"
    return value


def structured_log(*, level: str, event: str, fields: dict[str, Any] | None = None, correlation_id: str = "") -> str:
    payload = {"timestamp": round(time(), 3), "level": level, "event": event, **redact_fields(fields or {})}
    if correlation_id:
        payload["correlation_hash"] = correlation_hash(correlation_id)
    return json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


@dataclass
class MetricRegistry:
    max_series: int = 1000
    counters: dict[tuple[str, tuple[tuple[str, str], ...]], int] = field(default_factory=dict)
    gauges: dict[tuple[str, tuple[tuple[str, str], ...]], float] = field(default_factory=dict)
    histograms: dict[tuple[str, tuple[tuple[str, str], ...]], list[float]] = field(default_factory=dict)

    def _key(self, name: str, labels: dict[str, Any] | None) -> tuple[str, tuple[tuple[str, str], ...]]:
        normalized = tuple(sorted((str(key), str(value)) for key, value in (labels or {}).items()))
        key = (name, normalized)
        if key not in self.counters and key not in self.gauges and key not in self.histograms:
            total = len(set(self.counters) | set(self.gauges) | set(self.histograms))
            if total >= self.max_series:
                raise ValueError("metric_cardinality_limit")
        return key

    def inc(self, name: str, value: int = 1, *, labels: dict[str, Any] | None = None) -> None:
        key = self._key(name, labels); self.counters[key] = self.counters.get(key, 0) + value

    def set_gauge(self, name: str, value: float, *, labels: dict[str, Any] | None = None) -> None:
        self.gauges[self._key(name, labels)] = float(value)

    def observe(self, name: str, value: float, *, labels: dict[str, Any] | None = None) -> None:
        key = self._key(name, labels); values = self.histograms.setdefault(key, [])
        if len(values) < 10_000: values.append(float(value))

    def snapshot(self) -> dict[str, Any]:
        return {"counters": {str(key): value for key, value in self.counters.items()}, "gauges": {str(key): value for key, value in self.gauges.items()}, "histograms": {str(key): {"count": len(values), "p50": quantile(values, .5), "p95": quantile(values, .95), "p99": quantile(values, .99)} for key, values in self.histograms.items()}}


def quantile(values: list[float], percentile: float) -> float:
    if not values or not 0 <= percentile <= 1: return 0.0
    ordered = sorted(values); index = min(len(ordered) - 1, int((len(ordered) - 1) * percentile)); return round(ordered[index], 3)


def slo_pass(values: list[float], *, percentile: float, threshold: float) -> bool:
    return bool(values) and quantile(values, percentile) <= threshold
