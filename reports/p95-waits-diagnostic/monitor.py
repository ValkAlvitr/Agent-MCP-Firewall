"""Collect aggregate PostgreSQL waits and process counters during load only."""
from collections import Counter
from pathlib import Path
import os
import threading
import time
import psycopg


def measured_load(original, *, processes, dsn, password, **kwargs):
    stopped = threading.Event()
    counts = Counter()
    kernel = {name: Counter() for name in processes if name.startswith('gateway-')}
    errors = Counter()
    ticks = os.sysconf('SC_CLK_TCK')
    rounds = 0
    def counters():
        data = {}
        for name, process in processes.items():
            try:
                raw = Path(f'/proc/{process.pid}/stat').read_text().rsplit(')', 1)[1].split()
                data[name] = (int(raw[11]) + int(raw[12])) / ticks
            except (OSError, ValueError, IndexError):
                errors['process_counter_unavailable'] += 1
        return data
    with psycopg.connect(dsn, password=password, autocommit=True,
                         application_name='p95_wait_sampler') as connection:
        wal_query = 'SELECT wal_records, wal_write, wal_sync, wal_write_time, wal_sync_time FROM pg_stat_wal'
        wal_before = connection.execute(wal_query).fetchone()
        def sample():
            nonlocal rounds
            while not stopped.is_set():
                try:
                    rows = connection.execute("SELECT state, wait_event_type, wait_event FROM pg_stat_activity WHERE application_name='traceguard'").fetchall()
                    for state, kind, event in rows:
                        counts['|'.join([state or 'unknown', kind or 'none', event or 'none'])] += 1
                    for name in kernel:
                        pid = processes[name].pid
                        for task in Path(f'/proc/{pid}/task').iterdir():
                            try:
                                name_wait = (task/'wchan').read_text().strip()
                                kernel[name][name_wait or 'unavailable'] += 1
                            except OSError:
                                errors['thread_ended_or_wchan_unavailable'] += 1
                    rounds += 1
                except Exception as error:
                    errors[type(error).__name__] += 1
                stopped.wait(.02)
        before = counters()
        thread = threading.Thread(target=sample, daemon=True)
        start = time.monotonic()
        thread.start()
        try:
            result = original(**kwargs)
        finally:
            stopped.set()
            thread.join(timeout=10)
        elapsed = time.monotonic() - start
        after = counters()
        if thread.is_alive():
            raise RuntimeError('diagnostic_sampler_did_not_stop')
        # PostgreSQL statistics reporting can lag; these deltas are approximate.
        wal_after = connection.execute(wal_query).fetchone()
    result['wait_diagnostic'] = {'rounds': rounds, 'wall_seconds': elapsed,
        'postgres_state_wait_samples': dict(counts),
        'gateway_kernel_wait_samples': {k:dict(v) for k,v in kernel.items()},
        'process_cpu_seconds_delta': {k:after[k]-v for k,v in before.items() if k in after},
        'wal_delta': dict(zip(['records','writes','syncs','write_ms','sync_ms'], [float(b-a) for a,b in zip(wal_before,wal_after)])),
        'errors': dict(errors), 'sampler_stopped': True,
        'scope': '20ms polling plus collection time; all gateway threads include idle listener/session threads; pg idle ClientRead is not active query waiting; WAL stats can lag; no SQL text or connection credentials recorded'}
    return result
