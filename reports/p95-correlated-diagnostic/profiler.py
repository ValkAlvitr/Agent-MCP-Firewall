"""Diagnostic-only request-correlated timing; numeric samples, no payloads."""
import json
import math
import os
from pathlib import Path
import runpy
import signal
import sys
import threading
import time
from contextvars import ContextVar

import psycopg
import traceguard.gateway_http as gateway
from traceguard.audit_pool import AuditStorePool
from traceguard.postgres_store import PostgresAuditStore
from traceguard.runtime import TraceGuardRuntime
from traceguard.mcp_http import StreamableHTTPBackend
from traceguard.mcp_stdio import MCPStdioProxy

output = Path(os.environ.pop('TRACEGUARD_ACCEPTANCE_PROFILE'))
policy = Path(sys.argv[sys.argv.index('--policy') + 1])
current = ContextVar('timing_request', default=None)
audit = ContextVar('timing_audit', default=False)
samples = []
lock = threading.Lock()
dropped = 0


def timed_call(original, label, args, kwargs):
    row = current.get()
    if row is None:
        return original(*args, **kwargs)
    wall = time.perf_counter_ns()
    cpu = time.thread_time_ns()
    try:
        return original(*args, **kwargs)
    finally:
        elapsed_cpu = (time.thread_time_ns() - cpu) / 1e6
        elapsed_wall = (time.perf_counter_ns() - wall) / 1e6
        stage = row.setdefault(label, {'wall_ms': 0., 'thread_cpu_ms': 0., 'calls': 0})
        stage['wall_ms'] += elapsed_wall
        stage['thread_cpu_ms'] += elapsed_cpu
        stage['calls'] += 1


def instrument(cls, method, label, audit_only=False):
    original = getattr(cls, method)
    def timed(*args, **kwargs):
        if audit_only and not audit.get():
            return original(*args, **kwargs)
        return timed_call(original, label, args, kwargs)
    setattr(cls, method, timed)


original_batch = PostgresAuditStore.add_events

def scoped_batch(*args, **kwargs):
    token = audit.set(True)
    try:
        return timed_call(original_batch, 'audit_batch', args, kwargs)
    finally:
        audit.reset(token)

PostgresAuditStore.add_events = scoped_batch
instrument(psycopg.Cursor, 'execute', 'audit_sql', audit_only=True)
instrument(psycopg.Connection, 'commit', 'audit_commit', audit_only=True)
instrument(AuditStorePool, 'acquire', 'pool_acquire')
instrument(AuditStorePool, 'release', 'pool_release')
instrument(TraceGuardRuntime, 'evaluate_event', 'runtime')
instrument(StreamableHTTPBackend, 'request', 'backend')
instrument(MCPStdioProxy, 'handle_request', 'proxy')
original_stat = Path.stat

def policy_stat(self, *args, **kwargs):
    if self == policy:
        return timed_call(original_stat, 'policy_stat', (self, *args), kwargs)
    return original_stat(self, *args, **kwargs)

Path.stat = policy_stat
original_builder = gateway.build_gateway_handler

def build(*args, **kwargs):
    handler = original_builder(*args, **kwargs)
    instrument(handler, '_authenticate', 'authentication')
    original_post = handler.do_POST
    def post(self):
        global dropped
        row = {}
        token = current.set(row)
        try:
            return timed_call(original_post, 'handler', (self,), {})
        finally:
            current.reset(token)
            # Runtime evaluation selects tool calls; initialization is excluded.
            if 'runtime' in row:
                with lock:
                    if len(samples) < 12000:
                        samples.append(row)
                    else:
                        dropped += 1
    handler.do_POST = post
    return handler

gateway.build_gateway_handler = build


def summarize(rows):
    labels = sorted({k for row in rows for k in row})
    result = {}
    for label in labels:
        stages = [row[label] for row in rows if label in row]
        wall = sorted(v['wall_ms'] for v in stages)
        cpu = sorted(v['thread_cpu_ms'] for v in stages)
        result[label] = {
            'requests': len(stages),
            'mean_wall_ms': sum(wall) / len(wall),
            'p95_wall_ms': wall[math.ceil(len(wall) * .95) - 1],
            'mean_thread_cpu_ms': sum(cpu) / len(cpu),
            'mean_wall_minus_thread_cpu_ms': sum(v['wall_ms'] - v['thread_cpu_ms'] for v in stages) / len(stages),
        }
    return result


def publish():
    if not samples:
        return
    ordered = sorted(samples, key=lambda row: row['handler']['wall_ms'])
    tail = ordered[-max(1, math.ceil(len(ordered)*.05)):]
    data = {'schema_version': 'correlated_request_timing.v1', 'samples': len(samples),
            'dropped': dropped, 'tail_samples': len(tail),
            'tail_definition': 'slowest ceil(N*0.05) tool calls by server handler wall time; not client P95 cohort',
            'scope': 'thread CPU excludes other threads/processes; wall minus CPU includes I/O, scheduling, locks and GIL; nested stages are not additive',
            'all_requests': summarize(ordered), 'slowest_5pct_requests': summarize(tail)}
    temporary = output.with_suffix('.tmp')
    temporary.write_text(json.dumps(data))
    temporary.replace(output)


def stop(*_):
    with lock:
        publish()
    raise SystemExit(0)

signal.signal(signal.SIGTERM, stop)
try:
    runpy.run_module('traceguard.cli', run_name='__main__')
finally:
    with lock:
        publish()
