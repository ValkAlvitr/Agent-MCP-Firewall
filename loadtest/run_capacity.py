#!/usr/bin/env python3
"""Run the Phase 6 TLS MCP Gateway capacity qualification workload."""

from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import shlex
import ssl
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from traceguard.observability import quantile


_connections = threading.local()


def classify_transport_error(error: Exception) -> str:
    if isinstance(error, json.JSONDecodeError):
        return "invalid_json_response"
    if isinstance(error, TimeoutError):
        return "timeout"
    if isinstance(error, http.client.RemoteDisconnected):
        return "remote_disconnected"
    if isinstance(error, (http.client.CannotSendRequest, http.client.ResponseNotReady)):
        return "http_client_state"
    if isinstance(error, ConnectionResetError):
        return "connection_reset"
    if isinstance(error, ConnectionRefusedError):
        return "connection_refused"
    return "other"


def build_logical_sessions(*, seed: int, count: int) -> list[str]:
    if count < 1:
        raise ValueError("count must be positive")
    return [f"capacity-{seed}-{index:03d}" for index in range(count)]


def classify_measurement(*, planned: int, status_errors: int, dropped: int, completed_by_deadline: int) -> dict[str, float | int]:
    if planned < 0 or status_errors < 0 or dropped < 0 or completed_by_deadline < 0:
        raise ValueError("measurement counts must be non-negative")
    missed_deadline = max(0, planned - dropped - completed_by_deadline)
    errors = dropped + missed_deadline + status_errors
    return {"errors": errors, "error_rate": errors / planned if planned else 0.0}


def planned_request_count(*, rps: float, seconds: int) -> int:
    total = rps * seconds
    rounded = round(total)
    if abs(total - rounded) > 1e-9:
        raise ValueError("rps multiplied by seconds must be an integer")
    return rounded


def meets_target_rps(*, completed_by_deadline: int, rps: float, seconds: int) -> bool:
    return completed_by_deadline >= planned_request_count(rps=rps, seconds=seconds) - 1


def sample_host_metrics() -> dict[str, float | None]:
    memory_available_kib = None
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemAvailable:"):
                memory_available_kib = float(line.split()[1])
                break
    except OSError:
        pass
    disk = os.statvfs("/")
    try:
        load_1m = os.getloadavg()[0]
    except OSError:
        load_1m = None
    return {
        "cpu_load_1m": round(load_1m, 3) if load_1m is not None else None,
        "memory_available_mb": round(memory_available_kib / 1024, 3) if memory_available_kib is not None else None,
        "disk_free_mb": round(disk.f_bavail * disk.f_frsize / (1024 * 1024), 3),
    }


def _request_json(url: str, *, method: str = "GET", payload: dict | None = None, insecure: bool = False) -> tuple[int, dict]:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("capacity load test only supports absolute HTTP URLs")
    key = (parsed.scheme, parsed.hostname, parsed.port, insecure)
    body = b"" if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
    target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    connections = getattr(_connections, "items", {})
    connection = connections.get(key)
    try:
        if connection is None:
            if parsed.scheme == "https":
                context = ssl._create_unverified_context() if insecure else ssl.create_default_context()
                connection = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=10.0, context=context)
            else:
                connection = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=10.0)
            connections[key] = connection
            _connections.items = connections
        connection.request(method, target, body=body, headers={"Host": parsed.netloc, "Content-Type": "application/json", "Content-Length": str(len(body))})
        response = connection.getresponse()
        raw = response.read()
        return response.status, json.loads(raw) if raw else {}
    except (OSError, ValueError, http.client.HTTPException, json.JSONDecodeError) as error:
        if connection is not None:
            connection.close()
        connections.pop(key, None)
        return 0, {"error": "transport_error", "transport_error_kind": classify_transport_error(error)}


def _request_text(url: str, *, insecure: bool = False) -> tuple[int, str]:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("capacity load test only supports absolute HTTP URLs")
    connection = None
    target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    try:
        if parsed.scheme == "https":
            context = ssl._create_unverified_context() if insecure else ssl.create_default_context()
            connection = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=10.0, context=context)
        else:
            connection = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=10.0)
        connection.request("GET", target, headers={"Host": parsed.netloc})
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8")
    except (OSError, UnicodeDecodeError, ValueError, http.client.HTTPException):
        return 0, ""
    finally:
        if connection is not None:
            connection.close()


_WORKER_BACKLOG_METRICS = {
    "worker_queue_depth": ("queue_depth", int),
    "worker_jobs_pending": ("pending", int),
    "worker_jobs_running": ("running", int),
    "worker_jobs_dead_letter": ("dead_letter", int),
    "worker_oldest_pending_age_seconds": ("oldest_pending_age_seconds", float),
    "worker_retrying_jobs": ("retrying_count", int),
}

_WORKER_BACKLOG_SNAPSHOT_KEYS = {
    "pending", "running", "completed", "dead_letter", "queue_depth", "retrying_count", "oldest_pending_age_seconds",
}


def collect_worker_backlog(metrics_url: str, *, insecure: bool = False) -> tuple[dict[str, float | int] | None, str]:
    if not metrics_url:
        return None, "not_configured"
    status, body = _request_text(metrics_url, insecure=insecure)
    if status != 200:
        return None, f"unavailable_http_{status}"
    values: dict[str, float | int] = {}
    for line in body.splitlines():
        metric, _, raw_value = line.partition(" ")
        name, labels = metric.split("{", 1) if "{" in metric else (metric, "")
        if name not in _WORKER_BACKLOG_METRICS or 'service="worker"' not in labels:
            continue
        output_name, converter = _WORKER_BACKLOG_METRICS[name]
        try:
            numeric_value = float(raw_value)
        except ValueError:
            return None, f"unavailable_malformed_{name}"
        if not math.isfinite(numeric_value) or numeric_value < 0:
            return None, f"unavailable_malformed_{name}"
        if converter is int:
            if not numeric_value.is_integer():
                return None, f"unavailable_malformed_{name}"
            values[output_name] = int(numeric_value)
        else:
            values[output_name] = numeric_value
    missing = [name for name, (output_name, _) in _WORKER_BACKLOG_METRICS.items() if output_name not in values]
    if missing:
        return None, f"unavailable_missing_{missing[0]}"
    return values, "instrumented"


def collect_worker_backlog_command(command: str) -> tuple[dict[str, float | int] | None, str]:
    if not command:
        return None, "not_configured"
    try:
        completed = subprocess.run(shlex.split(command), shell=False, capture_output=True, text=True, timeout=15)
    except (OSError, ValueError):
        return None, "unavailable_command_start"
    except subprocess.TimeoutExpired:
        return None, "unavailable_command_timeout"
    if completed.returncode != 0:
        return None, f"unavailable_command_exit_{completed.returncode}"
    try:
        snapshot = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return None, "unavailable_command_malformed_json"
    if not isinstance(snapshot, dict) or set(snapshot) != _WORKER_BACKLOG_SNAPSHOT_KEYS:
        return None, "unavailable_command_incomplete_snapshot"
    normalized: dict[str, float | int] = {}
    for key in _WORKER_BACKLOG_SNAPSHOT_KEYS:
        try:
            value = float(snapshot[key])
        except (TypeError, ValueError):
            return None, "unavailable_command_malformed_snapshot"
        if not math.isfinite(value) or value < 0:
            return None, "unavailable_command_malformed_snapshot"
        if key == "oldest_pending_age_seconds":
            normalized[key] = value
        elif value.is_integer():
            normalized[key] = int(value)
        else:
            return None, "unavailable_command_malformed_snapshot"
    return normalized, "instrumented"


def _latency_summary(latencies: list[float], *, errors: int, total_requests: int) -> dict[str, float | int | None]:
    return {
        "count": len(latencies),
        "mean_ms": round(sum(latencies) / len(latencies), 3) if latencies else None,
        "p95_ms": round(quantile(latencies, 0.95), 3) if latencies else None,
        "p99_ms": round(quantile(latencies, 0.99), 3) if latencies else None,
        "min_ms": round(min(latencies), 3) if latencies else None,
        "max_ms": round(max(latencies), 3) if latencies else None,
        "errors": errors,
        "error_rate": errors / total_requests if total_requests else 0.0,
    }


def _run_phase(*, base_url: str, sessions: list[str], rps: float, seconds: int, max_in_flight: int, insecure: bool, measure: bool) -> dict:
    started_at = time.monotonic()
    deadline = started_at + seconds
    interval = 1.0 / rps
    semaphore = threading.BoundedSemaphore(max_in_flight)
    lock = threading.Lock()
    latencies: list[float] = []
    state = {"planned": 0, "submitted": 0, "dropped": 0, "completed": 0, "completed_by_deadline": 0, "status_errors": 0, "transport_errors": {}, "in_flight": 0, "max_in_flight_observed": 0}

    def send(sequence: int, scheduled_at: float) -> None:
        status = 0
        completed_at = time.monotonic()
        try:
            payload = {
                "jsonrpc": "2.0",
                "id": sequence,
                "method": "tools/call",
                "params": {"name": "list_allowed_directories", "arguments": {}, "_traceguard_capacity_session": sessions[sequence % len(sessions)]},
            }
            status, body = _request_json(f"{base_url.rstrip('/')}/mcp", method="POST", payload=payload, insecure=insecure)
            completed_at = time.monotonic()
        finally:
            with lock:
                state["completed"] += 1
                state["in_flight"] -= 1
                if completed_at <= deadline:
                    state["completed_by_deadline"] += 1
                    if measure:
                        latencies.append((completed_at - scheduled_at) * 1000)
                    if not 200 <= status < 300:
                        state["status_errors"] += 1
                        if body.get("error") == "transport_error":
                            kind = body["transport_error_kind"]
                            state["transport_errors"][kind] = state["transport_errors"].get(kind, 0) + 1
            semaphore.release()

    with ThreadPoolExecutor(max_workers=max_in_flight) as executor:
        for sequence in range(planned_request_count(rps=rps, seconds=seconds)):
            scheduled_at = started_at + sequence * interval
            now = time.monotonic()
            if now < scheduled_at:
                time.sleep(scheduled_at - now)
            state["planned"] += 1
            if semaphore.acquire(blocking=False):
                with lock:
                    state["submitted"] += 1
                    state["in_flight"] += 1
                    state["max_in_flight_observed"] = max(state["max_in_flight_observed"], state["in_flight"])
                executor.submit(send, sequence, scheduled_at)
            else:
                state["dropped"] += 1
        while time.monotonic() < deadline:
            time.sleep(0.001)
        with lock:
            state["in_flight_at_deadline"] = state["in_flight"]

    if measure:
        outcome = classify_measurement(planned=state["planned"], status_errors=state["status_errors"], dropped=state["dropped"], completed_by_deadline=state["completed_by_deadline"])
        state["results"] = _latency_summary(latencies, errors=int(outcome["errors"]), total_requests=state["planned"])
    return state


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default=os.environ.get("TRACEGUARD_GATEWAY_URL", "https://127.0.0.1:9443"))
    parser.add_argument("--sessions", type=int, default=50)
    parser.add_argument("--rps", type=float, default=200.0)
    parser.add_argument("--warmup-seconds", type=int, default=120)
    parser.add_argument("--duration-seconds", type=int, default=900)
    parser.add_argument("--max-in-flight", type=int)
    parser.add_argument("--seed", type=int, default=20260730)
    parser.add_argument("--out", default="reports/gateway-capacity.json")
    parser.add_argument("--worker-backlog-command", default=os.environ.get("TRACEGUARD_WORKER_BACKLOG_COMMAND", ""))
    parser.add_argument("--worker-metrics-url", default=os.environ.get("TRACEGUARD_WORKER_METRICS_URL", ""))
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()
    if args.sessions < 1 or args.rps <= 0 or args.warmup_seconds < 0 or args.duration_seconds < 1:
        raise SystemExit("sessions and duration must be positive; rps must be greater than zero")
    health_status, _ = _request_json(f"{args.base_url.rstrip('/')}/api/health", insecure=args.insecure)
    if health_status != 200:
        raise SystemExit(f"gateway health check failed with status {health_status}")
    sessions = build_logical_sessions(seed=args.seed, count=args.sessions)
    max_in_flight = args.max_in_flight or args.sessions
    if max_in_flight < 1:
        raise SystemExit("max-in-flight must be positive")
    warmup = _run_phase(base_url=args.base_url, sessions=sessions, rps=args.rps, seconds=args.warmup_seconds, max_in_flight=max_in_flight, insecure=args.insecure, measure=False) if args.warmup_seconds else {"planned": 0, "submitted": 0, "dropped": 0, "completed": 0, "completed_by_deadline": 0, "status_errors": 0, "in_flight": 0, "max_in_flight_observed": 0, "in_flight_at_deadline": 0}
    measurement = _run_phase(base_url=args.base_url, sessions=sessions, rps=args.rps, seconds=args.duration_seconds, max_in_flight=max_in_flight, insecure=args.insecure, measure=True)
    result = measurement.pop("results")
    worker_backlog, worker_backlog_status = collect_worker_backlog_command(args.worker_backlog_command) if args.worker_backlog_command else collect_worker_backlog(args.worker_metrics_url, insecure=args.insecure)
    report = {"schema": "gateway_capacity_eval.v4", "target": "tls_mcp_gateway", "sessions": args.sessions, "logical_sessions": args.sessions, "target_rps": args.rps, "max_in_flight": max_in_flight, "warmup_seconds": args.warmup_seconds, "duration_seconds": args.duration_seconds, "warmup": warmup, "measurement": measurement, "achieved_rps": round(measurement["completed_by_deadline"] / args.duration_seconds, 3), "results": result, "resources": {"host_sample": sample_host_metrics(), "worker_backlog": worker_backlog, "worker_backlog_status": worker_backlog_status}}
    report["criteria"] = {"p95_lt_30ms": result["p95_ms"] is not None and result["p95_ms"] < 30, "p99_lt_75ms": result["p99_ms"] is not None and result["p99_ms"] < 75, "error_rate_lt_0_1pct": result["error_rate"] < 0.001, "sustains_target_rps": meets_target_rps(completed_by_deadline=measurement["completed_by_deadline"], rps=args.rps, seconds=args.duration_seconds)}
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if all(report["criteria"].values()) else 2


if __name__ == "__main__":
    raise SystemExit(main())
