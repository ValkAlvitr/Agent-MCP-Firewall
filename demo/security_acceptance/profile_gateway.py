"""Acceptance-only aggregate timing wrapper; never records arguments/results."""
import json
import math
import os
import runpy
import signal
import threading
import time
from pathlib import Path
from contextvars import ContextVar
import traceguard.postgres_store as postgres_module

from traceguard.postgres_store import PostgresAuditStore
from traceguard.runtime import TraceGuardRuntime
from traceguard.mcp_http import StreamableHTTPBackend
from traceguard.audit_pool import AuditStorePool

destination = Path(os.environ.pop('TRACEGUARD_ACCEPTANCE_PROFILE'))
lock = threading.Lock()
stats = {}
histograms = {}
last_publish = 0.0
in_audit_batch = ContextVar('in_audit_batch', default=False)


def publish():
    """Caller holds lock; bounded histograms contain timings only."""
    if not stats:
        return
    snapshot = {}
    for label, row in stats.items():
        summary = dict(row)
        summary['mean_ms'] = row['total_ms'] / row['count']
        for name, quantile in [('p50_ms_upper', .5), ('p95_ms_upper', .95), ('p99_ms_upper', .99)]:
            target = math.ceil(row['count'] * quantile)
            cumulative = 0
            for bucket, count in sorted(histograms[label].items()):
                cumulative += count
                if cumulative >= target:
                    summary[name] = (bucket + 1) / 10 if bucket < 10000 else None
                    break
        snapshot[label] = summary
    temporary = destination.with_suffix('.tmp')
    temporary.write_text(json.dumps(snapshot))
    temporary.replace(destination)


def flush_worker_on_stop(signum, frame):
    with lock:
        publish()
    raise SystemExit(0)


# Direct listeners and forked workers must flush on SIGTERM; a supervisor
# with no timing samples must not overwrite a worker's final snapshot.
signal.signal(signal.SIGTERM, flush_worker_on_stop)
if hasattr(os, 'register_at_fork'):
    os.register_at_fork(after_in_child=lambda: signal.signal(signal.SIGTERM, flush_worker_on_stop))


def instrument(cls, method, label, *, batch_only=False):
    original = getattr(cls, method)

    def timed(*args, **kwargs):
        global last_publish
        if batch_only and not in_audit_batch.get():
            return original(*args, **kwargs)
        start = time.perf_counter()
        try:
            return original(*args, **kwargs)
        finally:
            elapsed = (time.perf_counter() - start) * 1000
            with lock:
                row = stats.setdefault(label, {'count': 0, 'total_ms': 0.0, 'max_ms': 0.0})
                row['count'] += 1
                row['total_ms'] += elapsed
                row['max_ms'] = max(row['max_ms'], elapsed)
                histogram = histograms.setdefault(label, {})
                bucket = min(int(elapsed * 10), 10000)
                histogram[bucket] = histogram.get(bucket, 0) + 1
                now = time.monotonic()
                if now - last_publish >= 1:
                    publish()
                    last_publish = now

    setattr(cls, method, timed)


original_add_events = PostgresAuditStore.add_events


def scoped_add_events(*args, **kwargs):
    token = in_audit_batch.set(True)
    try:
        return original_add_events(*args, **kwargs)
    finally:
        in_audit_batch.reset(token)


PostgresAuditStore.add_events = scoped_add_events
# Jsonb serializes lazily during execution; its dumper timing is nested in SQL
# execution, not part of the earlier redaction/row preparation interval.
import psycopg
from psycopg.types.json import JsonbDumper, JsonbBinaryDumper
instrument(postgres_module, 'redact_audit', 'batch_redaction', batch_only=True)
instrument(psycopg.Cursor, 'executemany', 'batch_sql_execute', batch_only=True)
instrument(psycopg.Cursor, 'execute', 'batch_sql_execute', batch_only=True)
instrument(psycopg.Connection, 'commit', 'batch_commit', batch_only=True)
instrument(JsonbDumper, 'dump', 'batch_json_dump', batch_only=True)
instrument(JsonbBinaryDumper, 'dump', 'batch_json_binary_dump', batch_only=True)
instrument(PostgresAuditStore, '__init__', 'postgres_connect')
instrument(PostgresAuditStore, 'add_events', 'postgres_audit_batch')
instrument(PostgresAuditStore, 'validate_pool_connection', 'postgres_pool_validation')
instrument(AuditStorePool, 'acquire', 'audit_pool_acquire')
instrument(AuditStorePool, 'release', 'audit_pool_release')
instrument(TraceGuardRuntime, 'evaluate_event', 'runtime_evaluation')
instrument(StreamableHTTPBackend, 'request', 'backend_request')
try:
    runpy.run_module('traceguard.cli', run_name='__main__')
finally:
    with lock:
        publish()
