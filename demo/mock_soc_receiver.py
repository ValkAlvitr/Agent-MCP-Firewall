from __future__ import annotations

import argparse
import os
import signal
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from traceguard.mock_soc_receiver import MockSOCReceiver, make_server


def _fault(value: str) -> tuple[str, list[int]]:
    event_id, separator, statuses = value.partition(":")
    if not separator or not event_id or not statuses:
        raise argparse.ArgumentTypeError("fault must be EVENT_ID:STATUS[,STATUS...]")
    try:
        parsed = [int(status) for status in statuses.split(",")]
    except ValueError as error:
        raise argparse.ArgumentTypeError("fault statuses must be integers") from error
    return event_id, parsed


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the TraceGuard mock SOC webhook receiver")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8091)
    parser.add_argument("--secret")
    parser.add_argument("--fault", action="append", type=_fault, default=[])
    args = parser.parse_args()
    secret = args.secret or os.environ.get("SOC_WEBHOOK_SECRET")
    if not secret:
        parser.error("--secret or SOC_WEBHOOK_SECRET is required")
    receiver = MockSOCReceiver(secret=secret, faults=dict(args.fault))
    server = make_server(args.host, args.port, receiver)
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda _signum, _frame: server.shutdown())
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
