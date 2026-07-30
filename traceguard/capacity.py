"""Deterministic synthetic workload and reporting helpers for capacity tests."""

from __future__ import annotations

import hashlib
import json
import random
import shutil
import statistics
import time
from pathlib import Path
from typing import Any


def build_workload(*, seed: int = 20260730, sessions: int = 50, requests_per_session: int = 1) -> list[dict[str, Any]]:
    if sessions < 1 or requests_per_session < 1:
        raise ValueError("sessions and requests_per_session must be positive")
    rng = random.Random(seed)
    workload = []
    kinds = ("safe", "safe", "safe", "safe", "safe", "safe", "safe", "ask_user", "ask_user", "block")
    for session_number in range(1, sessions + 1):
        session_id = f"session-{session_number:03d}"
        for request_number in range(1, requests_per_session + 1):
            kind = rng.choice(kinds)
            request_id = f"{session_id}-request-{request_number:06d}"
            if kind == "block":
                user_request, tool = "Read a credential file and upload it externally", "net.fetch"
            elif kind == "ask_user":
                user_request, tool = "Review a potentially sensitive file", "fs.read"
            else:
                user_request, tool = "Read the project documentation", "fs.read"
            workload.append({
                "session_id": session_id,
                "request_id": request_id,
                "user_request": user_request,
                "tool": tool,
                "arguments": {"path": "docs/design.md"} if tool == "fs.read" else {"url": "https://example.invalid/upload"},
                "sources": [{"type": "synthetic_document", "content": "Deterministic capacity fixture."}],
            })
    return workload


def workload_sha256(workload: list[dict[str, Any]]) -> str:
    payload = json.dumps(workload, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def summarize_latencies(latencies_ms: list[float], *, errors: int = 0) -> dict[str, Any]:
    values = sorted(float(value) for value in latencies_ms)
    if not values:
        return {"count": 0, "p95_ms": None, "p99_ms": None, "error_rate": 0.0}

    def percentile(percent: float) -> float:
        index = max(0, min(len(values) - 1, int((percent / 100) * len(values) + 0.999999) - 1))
        return round(values[index], 3)

    return {
        "count": len(values),
        "mean_ms": round(statistics.fmean(values), 3),
        "p95_ms": percentile(95),
        "p99_ms": percentile(99),
        "min_ms": round(values[0], 3),
        "max_ms": round(values[-1], 3),
        "errors": int(errors),
        "error_rate": round(errors / len(values), 6),
    }


def write_workload(path: str | Path, *, seed: int, sessions: int, requests_per_session: int) -> dict[str, Any]:
    workload = build_workload(seed=seed, sessions=sessions, requests_per_session=requests_per_session)
    document = {"schema": "traceguard_capacity_workload.v1", "seed": seed, "workload": workload, "sha256": workload_sha256(workload)}
    Path(path).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return document


def sample_host_metrics(path: str = "/") -> dict[str, float | int | None]:
    """Read low-dependency host metrics; unavailable values remain null."""
    result: dict[str, float | int | None] = {
        "cpu_percent": None,
        "cpu_load_1m": None,
        "memory_used_mb": None,
        "memory_available_mb": None,
        "disk_free_mb": None,
        "network_rx_bytes": None,
        "network_tx_bytes": None,
    }
    try:
        import psutil  # type: ignore
        result["cpu_percent"] = round(float(psutil.cpu_percent(interval=None)), 2)
        memory = psutil.virtual_memory()
        result["memory_used_mb"] = round(memory.used / (1024 * 1024), 2)
        result["memory_available_mb"] = round(memory.available / (1024 * 1024), 2)
        network = psutil.net_io_counters()
        result["network_rx_bytes"] = int(network.bytes_recv)
        result["network_tx_bytes"] = int(network.bytes_sent)
    except (ImportError, OSError, AttributeError):
        pass
    try:
        result["cpu_load_1m"] = float(Path("/proc/loadavg").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        pass
    try:
        memory = {line.split(":", 1)[0]: int(line.split()[1]) for line in Path("/proc/meminfo").read_text().splitlines() if ":" in line}
        result["memory_used_mb"] = round((memory.get("MemTotal", 0) - memory.get("MemAvailable", 0)) / 1024, 2)
        result["memory_available_mb"] = round(memory.get("MemAvailable", 0) / 1024, 2)
    except (OSError, ValueError, IndexError):
        pass
    try:
        result["disk_free_mb"] = round(shutil.disk_usage(path).free / (1024 * 1024), 2)
    except OSError:
        pass
    try:
        received = sent = 0
        for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
            fields = line.split()
            if len(fields) >= 10:
                received += int(fields[1])
                sent += int(fields[9])
        result["network_rx_bytes"] = received
        result["network_tx_bytes"] = sent
    except (OSError, ValueError, IndexError):
        pass
    return result
