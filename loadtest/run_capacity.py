#!/usr/bin/env python3
"""Run the synthetic Gateway capacity workload against /api/simulate."""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from traceguard.capacity import build_workload, sample_host_metrics, summarize_latencies, workload_sha256


def request_json(url: str, *, method: str = "GET", payload: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    data = None if payload is None else json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(url, data=data, method=method, headers=headers)
    try:
        with urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except HTTPError as error:
        return error.code, {"error": "http_error"}
    except (URLError, TimeoutError, OSError):
        return 0, {"error": "transport_error"}


def login(base_url: str, username: str, password: str) -> str:
    status, body = request_json(f"{base_url}/api/auth/login", method="POST", payload={"username": username, "password": password})
    if status != 200 or not body.get("token"):
        raise SystemExit(f"authentication failed with status {status}")
    return str(body["token"])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default=os.environ.get("TRACEGUARD_GATEWAY_URL", "http://127.0.0.1:8765"))
    parser.add_argument("--username", default=os.environ.get("TRACEGUARD_CAPACITY_USERNAME", "capacity-admin"))
    parser.add_argument("--password", default=os.environ.get("TRACEGUARD_CAPACITY_PASSWORD", "capacity-test-password"))
    parser.add_argument("--sessions", type=int, default=50)
    parser.add_argument("--rps", type=float, default=200.0)
    parser.add_argument("--warmup-seconds", type=int, default=120)
    parser.add_argument("--duration-seconds", type=int, default=900)
    parser.add_argument("--seed", type=int, default=20260730)
    parser.add_argument("--out", default="reports/gateway-capacity.json")
    args = parser.parse_args()
    status, _ = request_json(f"{args.base_url}/api/health")
    if status != 200:
        raise SystemExit(f"gateway health check failed with status {status}")
    token = login(args.base_url, args.username, args.password)
    workload = build_workload(seed=args.seed, sessions=args.sessions, requests_per_session=1)
    stop = threading.Event()
    latencies: list[float] = []
    errors = 0
    lock = threading.Lock()

    def send(item: dict) -> None:
        nonlocal errors
        started = time.perf_counter()
        status_code, _ = request_json(f"{args.base_url}/api/simulate", method="POST", payload=item, token=token)
        elapsed = (time.perf_counter() - started) * 1000
        with lock:
            latencies.append(elapsed)
            if not 200 <= status_code < 300:
                errors += 1

    def run_phase(seconds: int, measure: bool) -> None:
        deadline = time.monotonic() + seconds
        interval = 1.0 / args.rps
        next_send = time.monotonic()
        while time.monotonic() < deadline:
            item = workload[int(time.monotonic() * args.rps) % len(workload)]
            if measure:
                send(item)
            else:
                request_json(f"{args.base_url}/api/simulate", method="POST", payload=item, token=token)
            next_send += interval
            time.sleep(max(0.0, next_send - time.monotonic()))

    with ThreadPoolExecutor(max_workers=args.sessions) as executor:
        if args.warmup_seconds:
            run_phase(args.warmup_seconds, False)
        deadline = time.monotonic() + args.duration_seconds
        interval = 1.0 / args.rps
        next_send = time.monotonic()
        while time.monotonic() < deadline:
            executor.submit(send, workload[len(latencies) % len(workload)])
            next_send += interval
            time.sleep(max(0.0, next_send - time.monotonic()))
    result = summarize_latencies(latencies, errors=errors)
    report = {"schema": "gateway_capacity_eval.v1", "sessions": args.sessions, "target_rps": args.rps, "warmup_seconds": args.warmup_seconds, "duration_seconds": args.duration_seconds, "workload_sha256": workload_sha256(workload), "results": result, "resources": {"host_sample": sample_host_metrics(), "worker_backlog": None, "worker_backlog_status": "not_instrumented"}, "criteria": {"p95_lt_30ms": result["p95_ms"] is not None and result["p95_ms"] < 30, "p99_lt_75ms": result["p99_ms"] is not None and result["p99_ms"] < 75, "error_rate_lt_0_1pct": result["error_rate"] < 0.001}}
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if all(report["criteria"].values()) else 2


if __name__ == "__main__":
    raise SystemExit(main())
