"""Bounded closed-loop smoke load for the current authenticated MCP boundary."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import math
import ssl
import time
from urllib.parse import urlsplit


def run_load(*, base, cert, token, sessions=4, requests_per_session=25):
    if not 1 <= sessions <= 32 or not 1 <= requests_per_session <= 1000:
        raise ValueError('invalid smoke load bounds')
    address = urlsplit(base)
    context = ssl.create_default_context(cafile=str(cert))

    def worker(index):
        connection = http.client.HTTPSConnection(address.hostname, address.port, context=context, timeout=12)
        sid = None
        latencies = []
        errors = 0
        initialized = False
        closed = False

        def rpc(method, params=None, request_id=1):
            payload = {'jsonrpc': '2.0', 'method': method, 'params': params or {}}
            if request_id is not None:
                payload['id'] = request_id
            headers = {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}
            if sid:
                headers['Mcp-Session-Id'] = sid
            connection.request('POST', '/mcp', json.dumps(payload), headers)
            response = connection.getresponse()
            raw = response.read()
            return response.status, response.getheader('Mcp-Session-Id'), json.loads(raw) if raw else {}

        try:
            status, returned_sid, body = rpc('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {},
                                            'clientInfo': {'name': 'bounded-load', 'version': '1'}})
            sid = returned_sid
            if status != 200 or not sid or 'result' not in body:
                raise ValueError('initialize_failed')
            if rpc('notifications/initialized', request_id=None)[0] != 202:
                raise ValueError('notification_failed')
            if 'result' not in rpc('tools/list')[2]:
                raise ValueError('discovery_failed')
            initialized = True
            # One successful read per session warms the connection before timing.
            params = {'name': 'fs.read', 'arguments': {'path': 'README.md'}}
            if 'result' not in rpc('tools/call', params)[2]:
                raise ValueError('warmup_failed')
            for sequence in range(requests_per_session):
                start = time.perf_counter()
                status, _, body = rpc('tools/call', params, sequence + 10)
                latencies.append((time.perf_counter() - start) * 1000)
                meta = body.get('result', {}).get('_meta', {}).get('traceguard', {})
                if status != 200 or 'result' not in body or meta.get('decision') != 'allow':
                    errors += 1
        except Exception:
            # Exceptions may contain URLs/headers; only counters leave the worker.
            errors += requests_per_session - len(latencies)
        finally:
            if sid:
                try:
                    connection.request('DELETE', '/mcp', headers={'Authorization': 'Bearer ' + token,
                                                               'Mcp-Session-Id': sid})
                    response = connection.getresponse()
                    response.read()
                    closed = response.status == 200
                except Exception:
                    pass
            connection.close()
        return latencies, errors, initialized, closed

    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=sessions) as executor:
        rows = list(executor.map(worker, range(sessions)))
    duration = time.perf_counter() - start
    latencies = sorted(value for row in rows for value in row[0])
    planned = sessions * requests_per_session
    errors = sum(row[1] for row in rows)

    def percentile(p):
        return round(latencies[max(0, math.ceil(len(latencies) * p) - 1)], 3) if latencies else None

    return {'schema_version': 'authenticated_mcp_smoke_load.v1',
            'scope': 'closed-loop same-principal loopback HTTPS fixture smoke; not production capacity qualification',
            'routing': 'one principal hashes to one gateway; other gateway instances are not load-balanced for this token',
            'sessions': sessions, 'planned_requests': planned, 'completed_requests': len(latencies),
            'errors': errors, 'error_rate': errors / planned,
            'initialized_sessions': sum(row[2] for row in rows), 'closed_sessions': sum(row[3] for row in rows),
            'warmup_requests': sessions, 'p50_ms': percentile(.5), 'p95_ms': percentile(.95), 'p99_ms': percentile(.99),
            'wall_seconds_including_setup_cleanup': round(duration, 3),
            'successful_requests_per_wall_second': round((planned - errors) / duration, 3),
            'all_requests_passed': errors == 0 and len(latencies) == planned and all(row[2] and row[3] for row in rows)}
