"""Deterministic SLO and alert evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from traceguard.observability import quantile


@dataclass(frozen=True)
class Alert:
    name: str
    severity: str
    fired: bool
    reason: str


def evaluate_alerts(*, decision_latencies_ms: list[float], request_count: int, error_count: int, worker_backlog: int, postgres_available: bool, policy_verified: bool, dead_letter_count: int, worker_oldest_pending_age_seconds: float = 0.0) -> list[Alert]:
    error_rate = error_count / request_count if request_count else 0.0
    backlog_depth_breached = worker_backlog > 100
    backlog_age_breached = worker_oldest_pending_age_seconds > 60
    backlog_reason = "queue depth exceeds 100" if backlog_depth_breached else "oldest pending age exceeds 60s" if backlog_age_breached else "queue depth and oldest pending age within threshold"
    return [
        Alert("decision_latency_p95", "critical", bool(decision_latencies_ms) and quantile(decision_latencies_ms, .95) > 30, "p95 exceeds 30ms"),
        Alert("decision_latency_p99", "critical", bool(decision_latencies_ms) and quantile(decision_latencies_ms, .99) > 75, "p99 exceeds 75ms"),
        Alert("request_error_rate", "critical", error_rate > .001, "error rate exceeds 0.1%"),
        Alert("worker_backlog", "warning", backlog_depth_breached or backlog_age_breached, backlog_reason),
        Alert("postgres_unavailable", "critical", not postgres_available, "postgres dependency unavailable"),
        Alert("policy_unverified", "critical", not policy_verified, "no verified policy loaded"),
        Alert("worker_dead_letter", "warning", dead_letter_count > 0, "dead-letter jobs exist"),
    ]


def dashboard_snapshot(*, alerts: list[Alert], metrics: dict[str, Any]) -> dict[str, Any]:
    return {"alerts": [{"name": alert.name, "severity": alert.severity, "fired": alert.fired, "reason": alert.reason} for alert in alerts], "metrics": metrics}
