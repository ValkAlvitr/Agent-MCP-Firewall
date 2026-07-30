from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from traceguard.mock_soc_receiver import MockSOCReceiver, _validate_fault_status, make_server


def _fault(value: str) -> tuple[str, list[int]]:
    event_id, separator, statuses = value.partition(":")
    if not separator or not event_id or not statuses:
        raise argparse.ArgumentTypeError("fault must be EVENT_ID:STATUS[,STATUS...]")
    try:
        parsed = [int(status) for status in statuses.split(",")]
    except ValueError as error:
        raise argparse.ArgumentTypeError("fault statuses must be integers") from error
    try:
        for status in parsed:
            _validate_fault_status(status)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error
    return event_id, parsed


def _resolve_secret(explicit: str | None, environment: str | None) -> str:
    secret = explicit if explicit is not None else environment
    if secret is None or not secret.strip():
        raise ValueError("--secret or SOC_WEBHOOK_SECRET is required")
    return secret


def _faults(values: list[tuple[str, list[int]]]) -> dict[str, list[int]]:
    merged: dict[str, list[int]] = {}
    for event_id, statuses in values:
        merged.setdefault(event_id, []).extend(statuses)
    return merged


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the TraceGuard mock SOC webhook receiver")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8091)
    parser.add_argument("--secret")
    parser.add_argument("--fault", action="append", type=_fault, default=[])
    args = parser.parse_args()
    try:
        secret = _resolve_secret(args.secret, os.environ.get("SOC_WEBHOOK_SECRET"))
    except ValueError as error:
        parser.error(str(error))
    receiver = MockSOCReceiver(secret=secret, faults=_faults(args.fault))
    server = make_server(args.host, args.port, receiver)
    stop_event = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda _signum, _frame: stop_event.set())
    shutdown_thread = threading.Thread(
        target=lambda: (stop_event.wait(), server.shutdown()),
        name="mock-soc-shutdown",
        daemon=True,
    )
    shutdown_thread.start()
    try:
        server.serve_forever()
    finally:
        server.server_close()
        shutdown_thread.join(timeout=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
