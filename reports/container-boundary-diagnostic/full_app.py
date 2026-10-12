"""Isolated full application startup and authenticated session smoke test."""
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
import argparse
import concurrent.futures
import math
import statistics
import re
import yaml

REPO = Path(__file__).resolve().parents[2]
IMAGE = 'haproxy@sha256:e0d1dc5a92d389551a968627602fcd64b038af819b496c9636bbc38a3cf745b4'
def run(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=240, **kw).stdout.strip()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--load', choices=['none', '100', '128'], default='none')
    parser.add_argument('--p95-requests', type=int, default=0)
    parser.add_argument('--p95-concurrency', type=int, default=1)
    parser.add_argument('--client-keepalive', action='store_true')
    parser.add_argument('--p95-principals', type=int, default=1)
    parser.add_argument('--variant', choices=['guard', 'baseline'], default='guard')
    parser.add_argument('--trial', type=int, default=0)
    parser.add_argument('--guard-memory', default='512m')
    parser.add_argument('--guard-bufsize', type=int, default=2097152)
    parser.add_argument('--load-multi-source', action='store_true')
    parser.add_argument('--combined-load', action='store_true')
    parser.add_argument('--combined-responses', type=int, default=8)
    parser.add_argument('--combined-uploads', type=int, default=32)
    parser.add_argument('--combined-timeout', type=float, default=20)
    parser.add_argument('--combined-response-bytes', type=int, default=65536)
    parser.add_argument('--combined-principals', type=int, default=1)
    parser.add_argument('--report-suffix', default='')
    args = parser.parse_args()
    report = {'scope': 'Generated full application candidate with isolated databases, temporary credentials and mock MCP upstream', 'p95_qualified': False, 'memory_limit_qualified': False}
    required_images = [IMAGE, 'nginx:1.27-alpine', 'python:3.11-slim',
                       'postgres:16', 'alpine:3.20', 'traceguard-container-audit:local']
    missing = []
    report['image_ids'] = {}
    for image in required_images:
        probe = subprocess.run(['docker', 'image', 'inspect', image, '--format', '{{.Id}}'],
                               capture_output=True, text=True, timeout=15)
        if probe.returncode:
            missing.append(image)
        else:
            report['image_ids'][image] = probe.stdout.strip()
    if missing:
        report.update(passed=False, startup_passed=False, missing_images=missing,
                      secrets_created=False, containers_created=False)
        (REPO/'reports/upload-guard-full-app-preflight-20260921.json').write_text(json.dumps(report, indent=2)+'\n')
        print(json.dumps(report, indent=2))
        raise SystemExit(2)
    with tempfile.TemporaryDirectory(prefix='tg-full-app-') as directory:
        root=Path(directory)
        spec=importlib.util.spec_from_file_location('render',REPO/'deploy/upload-guard/render.py')
        renderer=importlib.util.module_from_spec(spec); spec.loader.exec_module(renderer)
        model=renderer.render(root)
        if args.guard_bufsize != 2097152:
            (root/'haproxy.cfg').write_text((root/'haproxy.cfg').read_text().replace('tune.bufsize 2097152', f'tune.bufsize {args.guard_bufsize}'))
        run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(root/'privkey.pem'),'-out',str(root/'fullchain.pem'),'-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'])
        (root/'bundle.pem').write_bytes((root/'fullchain.pem').read_bytes()+(root/'privkey.pem').read_bytes())
        principal_count = max(args.p95_principals, args.combined_principals if args.combined_load else 1)
        if principal_count < 1:
            raise ValueError('principal count must be positive')
        if principal_count > 1:
            # Match A/B consistent-hash placement without persisting usable secrets.
            tokens=[hashlib.sha256(f'traceguard-fixture-{args.trial}-{index}'.encode()).hexdigest()
                    for index in range(principal_count)]
        else:
            tokens=[secrets.token_urlsafe(36)]
        token=tokens[0]
        clients=[{'client_id':f'fixture-{index}','token_sha256':hashlib.sha256(value.encode()).hexdigest(),'user_request':'Fetch trusted package metadata','workspace_root':'/app'} for index,value in enumerate(tokens)]
        (root/'gateway.json').write_text(json.dumps({'clients':clients}))
        for name in ['postgres_password','audit_postgres_password']:
            (root/name).write_text(secrets.token_urlsafe(36))
        for name in ['postgres_password','audit_postgres_password','gateway.json','bundle.pem']:
            (root/name).chmod(0o600)
        run(['docker','run','--rm','--network','none','--user','0:0','-v',f'{root}:/fixture','--entrypoint','sh',IMAGE,'-c','chown 10001 /fixture/postgres_password /fixture/audit_postgres_password /fixture/gateway.json; chown 99 /fixture/bundle.pem'])
        env={**os.environ,'TRACEGUARD_UPLOAD_IMAGE':IMAGE,'TRACEGUARD_UPLOAD_MEMORY_LIMIT':args.guard_memory,'TRACEGUARD_UPLOAD_TLS_BUNDLE':str(root/'bundle.pem'),'TRACEGUARD_UPLOAD_UPSTREAM_CA':str(root/'fullchain.pem'),'TRACEGUARD_UPLOAD_UPSTREAM_NAME':'localhost','TRACEGUARD_GATEWAY_CREDENTIALS_FILE':str(root/'gateway.json'),'TRACEGUARD_POSTGRES_PASSWORD_FILE':str(root/'postgres_password'),'TRACEGUARD_AUDIT_POSTGRES_PASSWORD_FILE':str(root/'audit_postgres_password'),'TRACEGUARD_AUTH_BOOTSTRAP_USERNAME':'fixture-admin','TRACEGUARD_AUTH_BOOTSTRAP_PASSWORD':secrets.token_urlsafe(36),'TRACEGUARD_MCP_BACKEND_ENDPOINT':'http://fixture-mcp:8898/mcp'}
        services=model['services']
        for service in services.values():
            if 'build' in service:
                del service['build']; service['image']='traceguard-container-audit:local'
        if args.variant == 'baseline':
            services.pop('upload-guard')
            services['reverse-proxy']['ports'] = ['127.0.0.1::8443']
            services['reverse-proxy']['networks'] = ['edge', 'private']
            (root/'nginx.conf').write_text((REPO/'deploy/nginx/traceguard.conf').read_text())
        else:
            services['upload-guard']['ports']=['127.0.0.1::8443']
        if principal_count > 1:
            nginx_path = root/'nginx.conf'
            nginx_path.write_text(nginx_path.read_text().replace('http {', "http {\n  log_format upstream_route 'upstream=$upstream_addr';\n  access_log /dev/stdout upstream_route;", 1))
        services['reverse-proxy']['volumes']=[f'{root}/nginx.conf:/etc/nginx/nginx.conf:ro', f'{root}/fullchain.pem:/etc/nginx/tls/fullchain.pem:ro', f'{root}/privkey.pem:/etc/nginx/tls/privkey.pem:ro']
        mock_source = f'{REPO}/demo/mock_streamable_http_mcp_server.py:/fixture/mock.py:ro'
        mock_command = ['python','/fixture/mock.py','--host','0.0.0.0']
        if args.combined_load:
            original_mock = f'{REPO}/demo/mock_streamable_http_mcp_server.py:/fixture/original_mock.py:ro'
            large_mock = f'{REPO}/reports/container-boundary-diagnostic/large_mock.py:/fixture/mock.py:ro'
            mock_volume = [original_mock, large_mock]
            mock_command = ['python', '/fixture/mock.py', '--source', '/fixture/original_mock.py', '--response-bytes', str(args.combined_response_bytes), '--host', '0.0.0.0']
        else:
            mock_volume = [mock_source]
        services['fixture-mcp']={'image':'python:3.11-slim','command':mock_command,'volumes':mock_volume,'networks':['edge'],'read_only':True,'environment':{'PYTHONDONTWRITEBYTECODE':'1'}}
        path=root/'full.yaml'; path.write_text(yaml.safe_dump(model,sort_keys=False)); path.chmod(0o600)
        project='tg-full-'+root.name.rsplit('-',1)[-1]
        cmd=['docker','compose','--project-directory',str(REPO),'-p',project,'-f',str(path)]
        def compose(*args): return run(cmd+list(args),env=env)
        try:
            effective=json.loads(compose('config','--format','json'))
            expected_publisher = 'reverse-proxy' if args.variant == 'baseline' else 'upload-guard'
            assert [n for n,v in effective['services'].items() if v.get('ports')]==[expected_publisher]
            report['only_guard_publishes']=True
            report['guard_memory_fixture'] = args.guard_memory
            report['guard_bufsize_fixture'] = args.guard_bufsize
            compose('up','-d','--no-build','--pull','never','--wait','--wait-timeout','180')
            report['startup_passed']=True
            port=int(compose('port', expected_publisher, '8443').rsplit(':',1)[1])
            ctx=ssl.create_default_context(cafile=str(root/'fullchain.pem'))
            # TLS verifies localhost SAN while connecting to its published loopback port.
            def request(method, ident=1, session=None, auth=True, credential=None):
                c=http.client.HTTPSConnection('localhost',port,context=ctx,timeout=15)
                headers={'Content-Type':'application/json'}
                if auth: headers['Authorization']='Bearer '+(credential or token)
                if session: headers['Mcp-Session-Id']=session
                body={'jsonrpc':'2.0','method':method,'params':{}}
                if ident is not None: body['id']=ident
                c.request('POST','/mcp',json.dumps(body),headers)
                r=c.getresponse(); data=r.read(); result=(r.status,dict((k.lower(),v) for k,v in r.getheaders()),data)
                c.close(); return result
            status,_,_=request('initialize',auth=False); report['anonymous_status']=status; assert status==401
            status,headers,body=request('initialize'); report['initialize_status']=status
            assert status==200 and 'result' in json.loads(body)
            session=headers['mcp-session-id']
            status,_,_=request('notifications/initialized',None,session); report['notification_status']=status; assert status==202
            status,_,body=request('tools/list',2,session); report['tools_list_status']=status
            assert status==200 and 'result' in json.loads(body)
            if args.p95_requests:
                # Four established logical sessions, matching the earlier acceptance load shape.
                session_count = max(4, args.p95_concurrency)
                session_credentials = [tokens[0]]
                sessions = [session]
                for identity in range(session_count - 1):
                    credential = tokens[(identity + 1) % len(tokens)]
                    status, extra_headers, _ = request('initialize', 10 + identity, credential=credential)
                    assert status == 200
                    extra = extra_headers['mcp-session-id']
                    status,_,_=request('notifications/initialized', None, extra, credential=credential)
                    assert status == 202
                    sessions.append(extra)
                    session_credentials.append(credential)
                for index, sid in enumerate(sessions):
                    status,_,_=request('tools/list', 100 + index, sid, credential=session_credentials[index])
                    assert status == 200
                lane_connections = {}
                lane_locks = {}
                connect_counts = {}
                if args.client_keepalive:
                    class CountingHTTPSConnection(http.client.HTTPSConnection):
                        def __init__(self, *values, lane_index, **options):
                            self.lane_index = lane_index
                            super().__init__(*values, **options)
                        def connect(self):
                            connect_counts[self.lane_index] = connect_counts.get(self.lane_index, 0) + 1
                            return super().connect()
                    for lane_index in range(args.p95_concurrency):
                        lane_connections[lane_index] = CountingHTTPSConnection('localhost', port, context=ctx, timeout=15, lane_index=lane_index)
                        lane_locks[lane_index] = __import__('threading').Lock()
                def measured(index, sid=None, lane_index=None):
                    started = time.perf_counter_ns()
                    if args.client_keepalive:
                        c = lane_connections[lane_index]
                        body_value = json.dumps({'jsonrpc':'2.0','method':'tools/list','params':{},'id':1000+index})
                        with lane_locks[lane_index]:
                            c.request('POST','/mcp',body_value,{'Content-Type':'application/json','Authorization':'Bearer '+session_credentials[lane_index],'Mcp-Session-Id':sid})
                            response = c.getresponse(); status=response.status; body=response.read()
                    else:
                        status,_,body = request('tools/list', 1000 + index, sid or sessions[index % len(sessions)])
                    elapsed = (time.perf_counter_ns() - started) / 1_000_000
                    assert status == 200 and 'result' in json.loads(body)
                    return elapsed
                load_started = time.perf_counter_ns()
                if args.p95_concurrency == 1:
                    latencies = [measured(index, sessions[0], 0) for index in range(args.p95_requests)]
                else:
                    assert args.p95_concurrency <= len(sessions)
                    def lane(lane_index):
                        return [measured(index, sessions[lane_index], lane_index)
                                for index in range(lane_index, args.p95_requests, args.p95_concurrency)]
                    with concurrent.futures.ThreadPoolExecutor(max_workers=args.p95_concurrency) as pool:
                        latencies = [value for values in pool.map(lane, range(args.p95_concurrency)) for value in values]
                for connection in lane_connections.values():
                    connection.close()
                load_seconds = (time.perf_counter_ns() - load_started) / 1_000_000_000
                ordered = sorted(latencies)
                report['p95'] = {
                    'variant': args.variant, 'trial': args.trial,
                    'requests': len(ordered), 'errors': 0,
                    'median_ms': statistics.median(ordered),
                    'p95_ms': ordered[math.ceil(len(ordered) * .95) - 1],
                    'max_ms': ordered[-1],
                    'client_connection_reuse': args.client_keepalive,
                    'client_connect_calls': sum(connect_counts.values()) if args.client_keepalive else args.p95_requests,
                    'logical_sessions': len(sessions), 'warmup_requests': len(sessions),
                    'concurrency': args.p95_concurrency, 'load_seconds': load_seconds,
                    'throughput_rps': len(ordered) / load_seconds,
                    'principals': args.p95_principals,
                }
                if args.p95_principals > 1:
                    routes = re.findall(r'upstream=([^\s]+)', compose('logs', '--no-log-prefix', 'reverse-proxy'))
                    report['p95']['nginx_upstream_route_counts'] = {route: routes.count(route) for route in sorted(set(routes))}
            report['audit_session_count'] = int(compose('exec', '-T', 'postgres', 'psql', '-U', 'traceguard', '-d', 'traceguard', '-Atc', "SELECT count(*) FROM audit_sessions WHERE kind='gateway_http'"))
            assert report['audit_session_count'] >= 1
            probe = '''import urllib.request,urllib.error
try:
 r=urllib.request.urlopen(urllib.request.Request('http://traceguard-gateway-1:8080/mcp',data=b'{}',headers={'Content-Type':'application/json'}),timeout=5)
 print(r.status)
except urllib.error.HTTPError as e: print(e.code)
'''
            report['backend_peer_direct_gateway_anonymous_status'] = int(compose('exec', '-T', 'fixture-mcp', 'python', '-c', probe))
            assert report['backend_peer_direct_gateway_anonymous_status'] == 401
            report['gateway_network_isolation'] = False  # Reachable on edge; auth is the boundary.
            if args.load != 'none' or args.combined_load:
                count = (args.combined_uploads + args.combined_responses) if args.combined_load else int(args.load)
                response_sessions = []
                response_credentials = []
                if args.combined_load:
                    if args.combined_responses < 1:
                        raise ValueError('combined response count must be positive')
                    for index in range(args.combined_responses):
                        credential = tokens[index % args.combined_principals]
                        status, extra_headers, _ = request('initialize', 6000 + index, credential=credential)
                        assert status == 200
                        extra_session = extra_headers['mcp-session-id']
                        status, _, _ = request('notifications/initialized', None, extra_session, credential=credential)
                        assert status == 202
                        response_sessions.append(extra_session)
                        response_credentials.append(credential)
                guard_id = compose('ps', '-q', 'upload-guard')
                def memory():
                    out = compose('exec', '-T', 'upload-guard', 'sh', '-c',
                        'for f in memory.limit_in_bytes memory.usage_in_bytes memory.max_usage_in_bytes memory.failcnt; do cat /sys/fs/cgroup/memory/$f; done; cat /sys/fs/cgroup/memory/memory.oom_control')
                    lines = out.splitlines()
                    return dict(zip(['limit_bytes','usage_bytes','peak_bytes','failcnt'], map(int, lines[:4]))) | {'oom_control': lines[4:]}
                backend_before = compose('logs', '--no-log-prefix', 'fixture-mcp')
                def fixture_count():
                    value = compose('exec', '-T', 'fixture-mcp', 'python', '-c', 'import urllib.request; print(urllib.request.urlopen("http://fixture-mcp:8898/__fixture_count").read().decode())')
                    return tuple(map(int, value.split(',')))
                backend_count_before = fixture_count() if args.combined_load else None
                def slow(index):
                    started = time.monotonic()
                    raw = socket.socket()
                    if args.load_multi_source:
                        raw.bind(('127.0.0.2' if index % 2 == 0 else '127.0.0.3', 0))
                    raw.settimeout(20)
                    raw.connect(('127.0.0.1', port))
                    with ctx.wrap_socket(raw, server_hostname='localhost') as conn:
                        conn.sendall(b'POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAuthorization: Bearer '+token.encode()+b'\r\nContent-Length: 1048576\r\n\r\n'+b'x'*1048575)
                        response = conn.recv(4096)
                    return {'status': response.split(b'\r\n')[0].decode(), 'seconds': round(time.monotonic()-started, 3)}
                def slow_response(index):
                    raw = socket.socket()
                    raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                    raw.settimeout(args.combined_timeout)
                    raw.connect(('127.0.0.1', port))
                    conn = ctx.wrap_socket(raw, server_hostname='localhost')
                    request_body = json.dumps({'jsonrpc':'2.0','id':5000+index,'method':'tools/list','params':{'fixture_large':True}}).encode()
                    conn.sendall(b'POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAuthorization: Bearer '+response_credentials[index].encode()+b'\r\nMcp-Session-Id: '+response_sessions[index].encode()+b'\r\nContent-Length: '+str(len(request_body)).encode()+b'\r\nConnection: close\r\n\r\n'+request_body)
                    header = b''
                    while b'\r\n\r\n' not in header:
                        chunk = conn.recv(1)
                        if not chunk: break
                        header += chunk
                    status = header.split(b'\r\n',1)[0].decode(errors='replace')
                    error = None
                    if ' 200 ' not in status:
                        header_lines = header.split(b'\r\n\r\n', 1)[0].split(b'\r\n')[1:]
                        headers = {}
                        for line in header_lines:
                            if b':' in line:
                                key, value = line.split(b':', 1)
                                headers[key.strip().lower()] = value.strip()
                        length = min(int(headers.get(b'content-length', b'0')), 1024)
                        body = b''
                        while len(body) < length:
                            chunk = conn.recv(length - len(body))
                            if not chunk: break
                            body += chunk
                        try:
                            payload = json.loads(body)
                            detail = payload.get('error', {})
                            error = {'code': detail.get('code')}
                            message = detail.get('message')
                            if message == 'TraceGuard gateway error':
                                error['message'] = message
                            elif type(message) is str:
                                error['message_redacted'] = True
                                error['message_bytes'] = len(message.encode('utf-8'))
                        except (ValueError, AttributeError):
                            error = {
                                'body_bytes_read': len(body),
                                'body_parseable_json': False,
                                'safe_response_headers': {
                                    key.decode('ascii', errors='replace'): value.decode('utf-8', errors='replace')[:128]
                                    for key, value in headers.items()
                                    if key in {b'server', b'content-type', b'retry-after'}
                                },
                            }
                    return conn, status, error
                report['load_count'] = count
                report['combined_upload_count'] = args.combined_uploads if args.combined_load else None
                report['load_multi_source'] = args.load_multi_source
                report['memory_before_load'] = memory()
                with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
                    if args.combined_load:
                        upload_futures = [pool.submit(slow, i) for i in range(args.combined_uploads)]
                        response_futures = [pool.submit(slow_response, i) for i in range(args.combined_responses)]
                    else:
                        futures = [pool.submit(slow, i) for i in range(count)]
                    time.sleep(2)
                    report['memory_during_load'] = memory()
                    results = []
                    active_futures = upload_futures if args.combined_load else futures
                    for future in active_futures:
                        try:
                            results.append(future.result())
                        except (OSError, ssl.SSLError) as exc:
                            results.append({'error_type': type(exc).__name__})
                    slow_responses = []
                    if args.combined_load:
                        for future in response_futures:
                            try:
                                slow_responses.append(future.result())
                            except (OSError, ssl.SSLError) as exc:
                                slow_responses.append((None, type(exc).__name__, None))
                        report['slow_response_status_counts'] = {status: sum(item[1] == status for item in slow_responses) for status in sorted({item[1] for item in slow_responses})}
                        report['slow_response_error_details'] = [item[2] for item in slow_responses if item[2] is not None]
                        report['slow_response_open_count'] = sum(conn is not None for conn, _, _ in slow_responses)
                        report['memory_with_slow_responses'] = memory()
                        backend_count_after = fixture_count()
                        report['backend_requests_during_combined_load'] = backend_count_after[0] - backend_count_before[0]
                        report['backend_large_requests_during_combined_load'] = backend_count_after[1] - backend_count_before[1]
                        report['combined_principal_count'] = args.combined_principals
                        if principal_count > 1:
                            routes = re.findall(r'upstream=([^\s]+)', compose('logs', '--no-log-prefix', 'reverse-proxy'))
                            report['combined_route_counts'] = {route: routes.count(route) for route in sorted(set(routes))}
                        for conn, _, _ in slow_responses:
                            if conn is not None: conn.close()
                statuses = {r['status'] for r in results if 'status' in r}
                report['load_status_counts'] = {status: sum(r.get('status') == status for r in results) for status in sorted(statuses)}
                elapsed = [r['seconds'] for r in results if 'seconds' in r]
                report['load_elapsed_range_seconds'] = [min(elapsed), max(elapsed)] if elapsed else []
                report['load_error_counts'] = {kind: sum(r.get('error_type') == kind for r in results) for kind in sorted({r['error_type'] for r in results if 'error_type' in r})}
                report['incomplete_load_not_forwarded'] = (report.get('backend_large_requests_during_combined_load') == args.combined_responses) if args.combined_load else backend_before == compose('logs', '--no-log-prefix', 'fixture-mcp')
                assert report['incomplete_load_not_forwarded']
                accepted = [r for r in results if 'status' in r]
                assert all('408' in r['status'] for r in accepted)
                if args.combined_load:
                    assert len(accepted) == args.combined_uploads and report['slow_response_open_count'] == args.combined_responses
                    assert report['backend_large_requests_during_combined_load'] == args.combined_responses
                    assert all('200' in status for status in report['slow_response_status_counts'])
                elif count == 100:
                    assert len(accepted) == 100
                else:
                    assert 95 <= len(accepted) <= 100 and len(results) == 128
                status,_,_=request('initialize', 3); report['post_load_initialize_status']=status; assert status == 200
                report['memory_after_load'] = memory()
                assert report['memory_after_load']['failcnt'] == 0 and 'oom_kill 0' in report['memory_after_load']['oom_control']
                report['guard_restart_count'] = json.loads(run(['docker','inspect',guard_id]))[0]['RestartCount']
                assert report['guard_restart_count'] == 0
            report['passed']=True
        except Exception as exc:
            report['passed']=False
            # Do not publish command/environment or potentially sensitive logs.
            report['error_type']=type(exc).__name__
            statuses=compose('ps','-a','--format','json')
            entries=json.loads(statuses) if statuses.startswith('[') else [json.loads(line) for line in statuses.splitlines() if line]
            report['services']=[{k:e.get(k) for k in ['Service','State','Health','ExitCode']} for e in entries]
            report['fixture_mcp_log_tail'] = compose('logs', '--no-log-prefix', 'fixture-mcp')[-4000:]
            raise
        finally:
            compose('down','--volumes','--remove-orphans')
            report['cleaned_up']=True
            suffix = '-combined-load' if args.combined_load else (f'-p95-{args.variant}-{args.trial}' if args.p95_requests else (f'-load-{args.load}' if args.load != 'none' else ''))
            if args.report_suffix:
                suffix += f'-{args.report_suffix}'
            (REPO/f'reports/upload-guard-full-app{suffix}-20260922.json').write_text(json.dumps(report,indent=2)+'\n')
            print(json.dumps(report,indent=2))
if __name__=='__main__': main()
