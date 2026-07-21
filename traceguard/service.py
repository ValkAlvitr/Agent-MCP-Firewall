"""Production service entrypoint helpers.

The service commands intentionally keep orchestration separate from domain
logic. Worker scheduling is added in the next Phase 2 task.
"""

from __future__ import annotations

import signal
import threading
from time import sleep


def run_worker(*, interval: float = 5.0) -> None:
    """Run the durable worker process boundary until it receives SIGTERM."""
    stopped = threading.Event()

    def stop(_signum, _frame):
        stopped.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while not stopped.wait(max(0.1, interval)):
        pass
