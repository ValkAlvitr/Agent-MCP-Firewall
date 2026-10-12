"""Bounded upload occupancy on the real acceptance process tree."""
import socket
import ssl
import threading
import time
from pathlib import Path


def run(*, processes, port, cert, token, calls, recover):
    context = ssl.create_default_context(cafile=str(cert))

    def snapshot():
        result = {}
        for name, process in processes.items():
            pending = [process.pid]
            seen = set()
            rss = 0
            while pending:
                pid = pending.pop()
                if pid in seen:
                    continue
                seen.add(pid)
                try:
                    fields = Path(f'/proc/{pid}/status').read_text().splitlines()
                    rss += int(next(line for line in fields if line.startswith('VmRSS:')).split()[1])
                    pending.extend(map(int, Path(f'/proc/{pid}/task/{pid}/children').read_text().split()))
                except (FileNotFoundError, ProcessLookupError, StopIteration):
                    pass
            result[name] = rss
        return result

    def connect(source, timeout=3):
        raw = socket.create_connection(('127.0.0.1', port), timeout=timeout, source_address=(source, 0))
        try:
            return context.wrap_socket(raw, server_hostname='localhost')
        except BaseException:
            raw.close()
            raise

    rows = []
    for name, sources in [('source-100', ['127.0.0.1'] * 100),
                          ('global-128', ['127.0.0.1'] * 64 + ['127.0.0.2'] * 64)]:
        time.sleep(.2)
        clients = []
        samples = [snapshot()]
        stop = threading.Event()
        def sample():
            while not stop.wait(.2):
                samples.append(snapshot())
        sampler = threading.Thread(target=sample, daemon=True)
        sampler.start()
        before = len(calls())
        try:
            for source in sources:
                clients.append(connect(source))
            # Full-sized request minus final byte: do not dispatch it downstream.
            prefix = (f'POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n'
                      'Content-Type: application/json\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n').encode() + b' ' * 1048575
            started = time.monotonic()
            for client in clients:
                client.sendall(prefix)
            extra_outcome = 'handshake_succeeded'
            try:
                extra = connect('127.0.0.1' if name == 'source-100' else '127.0.0.3', timeout=.3)
                extra.close()
            except (OSError, ssl.SSLError) as error:
                extra_outcome = type(error).__name__
            assert extra_outcome != 'handshake_succeeded', extra_outcome
            statuses = []
            for client in clients:
                client.settimeout(13)
                data = b''
                while b'\r\n' not in data:
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                statuses.append(int(data.split()[1]) if data.startswith(b'HTTP/') else None)
                client.close()
            elapsed = time.monotonic() - started
            assert statuses == [408] * len(sources), statuses
            assert len(calls()) == before, 'incomplete request dispatched'
            time.sleep(.5)
            released = snapshot()
            recovery = recover()
            assert recovery['all_requests_passed'], recovery
            rows.append({'case': name, 'connections': len(sources), 'extra_connection_outcome': extra_outcome,
                         'timeout_408_count': statuses.count(408), 'expiry_window_seconds': round(elapsed, 3),
                         'incomplete_backend_calls': 0, 'baseline_rss_kib': samples[0],
                         'sampled_tree_peak_rss_kib': max(sum(v.values()) for v in samples),
                         'per_service_sampled_peak_rss_kib': {key: max(v.get(key, 0) for v in samples) for key in samples[0]},
                         'after_expiry_rss_kib': released, 'recovery': recovery})
        finally:
            for client in clients:
                client.close()
            stop.set()
            sampler.join(2)
    return {'schema_version': 'absolute_upload_full_chain_resources.v1', 'cases': rows,
            'measurement': '200 ms samples of summed /proc VmRSS for acceptance services and descendants; shared pages counted per process, excludes client/runner, kernel and container overhead',
            'limitations': ['One window per limit; not sustained production capacity or OOM qualification',
                            'Global maxconn may queue connections in OS backlog; handshake timeout does not prove immediate rejection',
                            'Per-service peaks occur at different times; do not add them to obtain an observed simultaneous peak']}
