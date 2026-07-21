"""Deterministic local capacity qualification harness."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from time import perf_counter
from typing import Callable

from traceguard.observability import quantile


def run_local_capacity(*, decision: Callable[[dict], object], requests: int = 100, concurrency: int = 10) -> dict[str, object]:
    if requests < 1 or concurrency < 1:
        raise ValueError("invalid_capacity_config")
    workload = [{"request_id": index, "kind": "benign" if index % 2 else "guarded"} for index in range(requests)]
    latencies = []
    errors = 0
    started = perf_counter()
    def invoke(payload):
        nonlocal errors
        tick = perf_counter()
        try:
            decision(payload)
        except Exception:
            errors += 1
        latencies.append((perf_counter() - tick) * 1000)
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        list(pool.map(invoke, workload))
    elapsed = perf_counter() - started
    return {"requests": requests, "concurrency": concurrency, "errors": errors, "error_rate": round(errors / requests, 6), "throughput_rps": round(requests / elapsed, 3) if elapsed else 0.0, "latency_ms": {"p50": quantile(latencies, .5), "p95": quantile(latencies, .95), "p99": quantile(latencies, .99)}}
