#!/usr/bin/env python3
"""Bounded health supervisor for a disposable Compose service."""

from __future__ import annotations

import argparse
import subprocess
import time
from urllib.request import urlopen


def healthy(url: str, timeout: float) -> bool:
    try:
        with urlopen(url, timeout=timeout) as response:
            return 200 <= response.status < 300
    except Exception:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True)
    parser.add_argument("--restart-command", nargs="+", required=True)
    parser.add_argument("--interval", type=float, default=10.0)
    parser.add_argument("--failures", type=int, default=3)
    parser.add_argument("--max-restarts", type=int, default=3)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    if min(args.interval, args.failures, args.max_restarts) < 1:
        parser.error("interval, failures and max-restarts must be positive")
    failures = restarts = 0
    while True:
        if healthy(args.url, min(args.interval, 10.0)):
            failures = 0
        else:
            failures += 1
            if failures >= args.failures:
                if restarts >= args.max_restarts:
                    return 2
                subprocess.run(args.restart_command, check=False)
                restarts += 1
                failures = 0
        if args.once:
            return 0 if failures == 0 else 1
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
