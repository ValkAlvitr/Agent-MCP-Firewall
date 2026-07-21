"""Production service entrypoint helpers.

The service commands intentionally keep orchestration separate from domain
logic. Worker scheduling is added in the next Phase 2 task.
"""

from __future__ import annotations

import signal
import threading
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class WorkerScheduler:
    """Bounded polling boundary for durable worker jobs.

    Job handlers are injected so the scheduler remains independent of backend
    details. Each handler must be idempotent and perform its own Store lease.
    """

    handlers: tuple[Callable[[], None], ...] = field(default_factory=tuple)

    def run_once(self) -> None:
        for handler in self.handlers:
            handler()


def run_worker(*, interval: float = 5.0, scheduler: WorkerScheduler | None = None) -> None:
    """Run the durable worker process boundary until it receives SIGTERM."""
    scheduler = scheduler or WorkerScheduler()
    stopped = threading.Event()

    def stop(_signum, _frame):
        stopped.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while not stopped.wait(max(0.1, interval)):
        scheduler.run_once()
