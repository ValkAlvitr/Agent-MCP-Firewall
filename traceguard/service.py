"""Production service entrypoint helpers.

The service commands intentionally keep orchestration separate from domain
logic. Worker scheduling is added in the next Phase 2 task.
"""

from __future__ import annotations

import signal
import threading
from dataclasses import dataclass, field
from typing import Callable
from time import perf_counter, time

from traceguard.metrics_http import serve_metrics
from traceguard.observability import MetricRegistry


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


@dataclass
class DurableWorkerScheduler:
    """Run one leased durable job per tick with bounded retry backoff."""

    store: object
    worker_id: str
    handlers: dict[str, Callable[[dict], None]]
    lease_seconds: float = 60.0
    max_backoff_seconds: float = 300.0
    metrics: MetricRegistry | None = None
    batch_handlers: dict[str, Callable[[list[dict]], None]] = field(default_factory=dict)
    batch_size: int = 32
    backlog_refresh_seconds: float = 5.0
    _last_backlog_refresh_at: float | None = field(default=None, init=False, repr=False)

    def run_once(self, *, now: float | None = None) -> dict | None:
        current = time() if now is None else float(now)
        try:
            job = self.store.claim_worker_job(worker_id=self.worker_id, now=current, lease_seconds=self.lease_seconds)
            if job is None:
                return None
            return self._process_claimed_job(job, now=current)
        finally:
            self._refresh_backlog_metrics(now=current)

    def _process_claimed_job(self, job: dict, *, now: float) -> dict:
        job_type = job["job_type"]
        if self.metrics:
            self.metrics.inc("worker_jobs_claimed", labels={"job_type": job_type})
        started = perf_counter()
        handler = self.handlers.get(job_type)
        if handler is None:
            self.store.dead_letter_worker_job(job["id"], worker_id=self.worker_id, error="unsupported_job_type")
            if self.metrics:
                self.metrics.inc("worker_jobs_dead_letter", labels={"job_type": job_type})
            return {"id": job["id"], "status": "dead_letter"}
        try:
            handler(job)
        except Exception:
            delay = min(self.max_backoff_seconds, 2 ** min(int(job["attempts"]), 8))
            self.store.retry_worker_job(job["id"], worker_id=self.worker_id, next_attempt_at=now + delay, error="operation_failed")
            if self.metrics:
                self.metrics.inc("worker_jobs_retried", labels={"job_type": job_type})
                self.metrics.observe("worker_handler_duration_ms", (perf_counter() - started) * 1000, labels={"job_type": job_type})
            return {"id": job["id"], "status": "retry", "delay_seconds": delay}
        self.store.complete_worker_job(job["id"], worker_id=self.worker_id)
        if self.metrics:
            self.metrics.inc("worker_jobs_completed", labels={"job_type": job_type})
            self.metrics.observe("worker_handler_duration_ms", (perf_counter() - started) * 1000, labels={"job_type": job_type})
        return {"id": job["id"], "status": "completed"}

    def _refresh_backlog_metrics(self, *, now: float) -> None:
        if self.metrics is None:
            return
        if self._last_backlog_refresh_at is not None and now - self._last_backlog_refresh_at < self.backlog_refresh_seconds:
            return
        self._last_backlog_refresh_at = now
        try:
            snapshot = self.store.worker_backlog_snapshot(now=now)
            for name, value in {
                "worker_queue_depth": snapshot["queue_depth"],
                "worker_jobs_pending": snapshot["pending"],
                "worker_jobs_running": snapshot["running"],
                "worker_jobs_dead_letter": snapshot["dead_letter"],
                "worker_oldest_pending_age_seconds": snapshot["oldest_pending_age_seconds"],
                "worker_retrying_jobs": snapshot["retrying_count"],
            }.items():
                self.metrics.set_gauge(name, value, labels={"service": "worker"})
        except Exception:
            self.metrics.inc("worker_backlog_snapshot_failures", labels={"service": "worker"})

    def run_until_idle(self, *, now: float | None = None, max_jobs: int = 100) -> int:
        if max_jobs < 1:
            raise ValueError("max_jobs must be positive")
        if not self.batch_handlers:
            completed = 0
            for _ in range(max_jobs):
                if self.run_once(now=now) is None:
                    break
                completed += 1
            return completed

        completed = 0
        current = time() if now is None else float(now)
        if self.batch_size < 1:
            raise ValueError("batch_size must be positive")
        while completed < max_jobs:
            limit = min(self.batch_size, max_jobs - completed)
            try:
                jobs = self.store.claim_worker_jobs(
                    worker_id=self.worker_id,
                    limit=limit,
                    now=current,
                    lease_seconds=self.lease_seconds,
                )
                if not jobs:
                    break
                completed += len(jobs)
                grouped: dict[str, list[dict]] = {}
                for job in jobs:
                    grouped.setdefault(job["job_type"], []).append(job)
                for job_type, batch in grouped.items():
                    handler = self.batch_handlers.get(job_type)
                    if handler is None:
                        for job in batch:
                            self._process_claimed_job(job, now=current)
                        continue
                    started = perf_counter()
                    if self.metrics:
                        for _job in batch:
                            self.metrics.inc("worker_jobs_claimed", labels={"job_type": job_type})
                    try:
                        handler(batch)
                    except Exception:
                        continue
                    self.store.complete_worker_jobs([job["id"] for job in batch], worker_id=self.worker_id)
                    if self.metrics:
                        duration_ms = (perf_counter() - started) * 1000
                        for _job in batch:
                            self.metrics.inc("worker_jobs_completed", labels={"job_type": job_type})
                            self.metrics.observe("worker_handler_duration_ms", duration_ms, labels={"job_type": job_type})
            finally:
                self._refresh_backlog_metrics(now=current)
        return completed


def run_worker(
    *,
    interval: float = 5.0,
    scheduler: WorkerScheduler | DurableWorkerScheduler | None = None,
    metrics: MetricRegistry | None = None,
    metrics_host: str = "127.0.0.1",
    metrics_port: int = 9100,
) -> None:
    """Run the durable worker process boundary until it receives SIGTERM."""
    scheduler = scheduler or WorkerScheduler()
    stopped = threading.Event()

    def stop(_signum, _frame):
        stopped.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    if metrics is not None:
        threading.Thread(
            target=serve_metrics,
            kwargs={"metrics": metrics, "host": metrics_host, "port": metrics_port, "stop": stopped.is_set},
            daemon=True,
        ).start()
    while not stopped.wait(max(0.1, interval)):
        if isinstance(scheduler, DurableWorkerScheduler):
            scheduler.run_until_idle(max_jobs=100)
        else:
            scheduler.run_once()
