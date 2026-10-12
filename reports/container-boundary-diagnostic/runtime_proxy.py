"""Disposable proxy-only container test; synthetic backend, no application qualification."""
import argparse
import concurrent.futures
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import yaml

REPO = Path(__file__).resolve().parents[2]
IMAGE = 'haproxy@sha256:e0d1dc5a92d389551a968627602fcd64b038af819b496c9636bbc38a3cf745b4'
REPORT = REPO / 'reports/upload-guard-container-proxy-20260921.json'

def run(args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=180, **kwargs).stdout.strip()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--multi-source", action="store_true")
    parser.add_argument("--expect-oom", action="store_true")
    parser.add_argument("--auto-recovery", action="store_true")
    parser.add_argument("--trial", type=int, default=1)
    parser.add_argument("--memory", default="512m")
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()
    if args.auto_recovery:
        args.expect_oom = True
    report_path = REPORT if not (args.multi_source or args.expect_oom) else REPORT.with_name("upload-guard-container-" + ("oom" if args.expect_oom else "128") + "-" + args.memory + "-20260922.json")
    if args.auto_recovery:
        report_path = REPORT.with_name(f'upload-guard-auto-recovery-{args.trial}-20260921.json')
    spec = importlib.util.spec_from_file_location('render', REPO / 'deploy/upload-guard/render.py')
    renderer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(renderer)
    report = {'scope': 'Real Docker proxy-only fixture using generated proxy configurations and synthetic Nginx backend; not full application Compose',
              'memory_limit_qualified': False, 'p95_qualified': False,
              'source_sha256': {p: hashlib.sha256((REPO / p).read_bytes()).hexdigest() for p in ['deploy/upload-guard/render.py', 'deploy/upload-guard/haproxy.cfg', 'deploy/nginx/traceguard.conf']}}
    with tempfile.TemporaryDirectory(prefix='tg-container-proxy-') as tmp:
        root = Path(tmp)
        project = 'tg-proxy-' + root.name.rsplit('-', 1)[-1]
        model = renderer.render(root)
        run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-keyout', str(root/'privkey.pem'), '-out', str(root/'fullchain.pem'), '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'])
        (root/'bundle.pem').write_bytes((root/'fullchain.pem').read_bytes() + (root/'privkey.pem').read_bytes())
        (root/'bundle.pem').chmod(0o600)
        # Match the image's unprivileged runtime UID without making the key public.
        uid = run(['docker', 'run', '--rm', '--network', 'none', '--entrypoint', 'id', IMAGE, '-u'])
        report['haproxy_image_uid'] = int(uid)
        if int(uid) != os.getuid():
            run(['docker', 'run', '--rm', '--network', 'none', '--user', '0:0', '-v', f'{root}:/fixture', '--entrypoint', 'sh', IMAGE, '-c', f'chown {int(uid)} /fixture/bundle.pem'])
        backend_cfg = '''events {}\nhttp { access_log /dev/stdout; server { listen 8080; listen 8765; location / { return 200 '$http_x_real_ip'; } } }\n'''
        (root/'backend.conf').write_text(backend_cfg)
        nginx_image = run(['docker', 'image', 'inspect', 'nginx:1.27-alpine', '--format', '{{index .RepoDigests 0}}'])
        report['images'] = {'haproxy': IMAGE, 'nginx': nginx_image}
        services = model['services']
        proxy = services['reverse-proxy']
        proxy['image'] = nginx_image
        proxy['depends_on'] = ['fixture-backend']
        proxy['volumes'] = [f'{root}/nginx.conf:/etc/nginx/nginx.conf:ro', f'{root}:/etc/nginx/tls:ro']
        guard = services['upload-guard']
        guard['image'] = IMAGE
        guard['mem_limit'] = '32m' if args.expect_oom else args.memory
        if args.expect_oom and not args.auto_recovery:
            guard['restart'] = 'no'  # Preserve the explicit-restart diagnostic.
        if args.auto_recovery:
            assert guard.get('restart') == 'on-failure:3'
        guard['ports'] = ['127.0.0.1::8443']
        guard['environment'] = {'TRACEGUARD_UPLOAD_UPSTREAM_NAME': 'localhost'}
        guard['volumes'][1]['source'] = str(root/'bundle.pem')
        guard['volumes'][2]['source'] = str(root/'fullchain.pem')
        fixture = {'image': nginx_image, 'volumes': [f'{root}/backend.conf:/etc/nginx/nginx.conf:ro'],
                   'networks': {'edge': {}, 'private': {'aliases': ['traceguard-control-plane'] + [f'traceguard-gateway-{i}' for i in (1,2,3)]}},
                   'read_only': True, 'tmpfs': ['/var/cache/nginx', '/var/run']}
        model = {'services': {'reverse-proxy': proxy, 'upload-guard': guard, 'fixture-backend': fixture}, 'networks': model['networks']}
        path = root/'fixture.yaml'
        path.write_text(yaml.safe_dump(model, sort_keys=False))
        command = ['docker', 'compose', '-p', project, '-f', str(path)]
        def memory():
            out = run(command + ['exec', '-T', 'upload-guard', 'sh', '-c', 'for f in memory.limit_in_bytes memory.usage_in_bytes memory.max_usage_in_bytes memory.failcnt; do cat /sys/fs/cgroup/memory/$f; done; cat /sys/fs/cgroup/memory/memory.oom_control'])
            lines = out.splitlines()
            return dict(zip(['limit_bytes','usage_bytes','peak_bytes','failcnt'], map(int, lines[:4]))) | {'oom_control': lines[4:]}
        try:
            effective = json.loads(run(command + ['config', '--format', 'json']))
            assert [n for n,s in effective['services'].items() if s.get('ports')] == ['upload-guard']
            report['effective_restart_policy'] = effective['services']['upload-guard'].get('restart', 'no')
            run(command + ['up', '-d'])
            report['started'] = True
            port = int(run(command + ['port', 'upload-guard', '8443']).rsplit(':',1)[1])
            context = ssl.create_default_context(cafile=str(root/'fullchain.pem'))
            guard_id = run(command + ['ps', '-q', 'upload-guard'])
            guard_state = json.loads(run(['docker', 'inspect', guard_id]))[0]
            networks = guard_state['NetworkSettings']['Networks']
            target = networks[project + '_edge']['IPAddress']
            source_ips = [json.loads(run(['docker', 'network', 'inspect', project + '_' + n]))[0]['IPAM']['Config'][0]['Gateway'] for n in ['edge', 'private']]
            report['multi_source'] = bool(args.multi_source)
            def connect(source=None):
                address = (target, 8443) if source else ('127.0.0.1', port)
                return context.wrap_socket(socket.create_connection(address, timeout=15, source_address=(source, 0) if source else None), server_hostname='localhost')
            def request(body=b'{}', source=None):
                with connect(source) as conn:
                    conn.sendall(b'POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 203.0.113.9\r\nX-Forwarded-For: 203.0.113.9\r\nConnection: close\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)
                    result = b''
                    while chunk := conn.recv(65536): result += chunk
                    return result
            for _ in range(30):
                try:
                    response = request()
                    if b'200 OK' in response: break
                except OSError: pass
                time.sleep(.2)
            assert b'200 OK' in response, response[:100]
            report['forwarded_spoof_overridden'] = b'203.0.113.9' not in response
            assert report['forwarded_spoof_overridden']
            report['complete_1m_status'] = request(b'x'*1048576).split(b'\r\n')[0].decode()
            assert '200' in report['complete_1m_status']
            # Untrusted backend shares private and edge, but never the trusted hop.
            probe = run(command + ['exec', '-T', 'fixture-backend', 'sh', '-c', 'if nc -z -w 2 172.30.254.3 8443; then echo REACHABLE; else echo BLOCKED; fi'])
            report['backend_to_trusted_listener'] = probe
            assert probe == 'BLOCKED', probe
            report['memory_before'] = memory()
            if args.multi_source:
                observed = [request(source=ip).split(b'\r\n\r\n', 1)[1].decode() for ip in source_ips]
                assert observed == source_ips, (observed, source_ips)
                report['distinct_sources_verified'] = len(set(observed)) == 2
            def slow(i):
                start = time.monotonic()
                with connect(source_ips[i % 2] if args.multi_source else None) as conn:
                    conn.sendall(b'POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048576\r\n\r\n'+b'x'*1048575)
                    response = conn.recv(4096)
                return {'status': response.split(b'\r\n')[0].decode(), 'seconds': round(time.monotonic()-start,3)}
            if args.expect_oom:
                started_at = str(int(time.time()))
                before_logs = run(command + ['logs', '--no-log-prefix', 'fixture-backend'])
                with concurrent.futures.ThreadPoolExecutor(max_workers=100) as pool:
                    futures = [pool.submit(slow, i) for i in range(100)]
                    outcomes = []
                    for f in futures:
                        try:
                            outcomes.append(f.result())
                        except OSError as exc:
                            outcomes.append({'error_type': type(exc).__name__})
                state = json.loads(run(['docker', 'inspect', guard_id]))[0]['State']
                events = run(['docker', 'events', '--since', started_at, '--until', str(int(time.time())+1), '--filter', 'container='+guard_id, '--filter', 'event=oom', '--format', '{{json .}}'])
                report['oom_state'] = {k:state[k] for k in ['Status','OOMKilled','ExitCode']}
                report['oom_event_count'] = len(events.splitlines()) if events else 0
                report['load_outcomes'] = outcomes
                report['incomplete_uploads_not_forwarded'] = before_logs == run(command + ['logs', '--no-log-prefix', 'fixture-backend'])
                assert report['incomplete_uploads_not_forwarded']
                assert state['OOMKilled'] or report['oom_event_count'] > 0, 'No confirmed cgroup OOM'
                if not args.auto_recovery:
                    run(command + ['restart', 'upload-guard'])
                recovery_started = time.monotonic()
                report['recovery_samples'] = []
                recovery = b''
                for _ in range(60):
                    inspected = json.loads(run(['docker', 'inspect', guard_id]))[0]
                    report['recovery_samples'].append({'seconds': round(time.monotonic()-recovery_started,3),
                        'status': inspected['State']['Status'], 'restarts': inspected['RestartCount']})
                    try:
                        mappings = inspected['NetworkSettings']['Ports'].get('8443/tcp')
                        if not mappings:
                            time.sleep(.2)
                            continue
                        port = int(mappings[0]['HostPort'])
                        recovery = request()
                        if b'200 OK' in recovery: break
                    except OSError: pass
                    time.sleep(.2)
                assert b'200 OK' in recovery
                report['manual_restart_recovery'] = not args.auto_recovery
                report['automatic_restart_tested'] = args.auto_recovery
                report['automatic_recovery_passed'] = args.auto_recovery
                if args.auto_recovery:
                    assert inspected['RestartCount'] >= 1
                report['lifecycle_events'] = [
                    {'action': e['Action'], 'time_nano': e['timeNano']}
                    for line in run(['docker', 'events', '--since', started_at,
                        '--until', str(int(time.time())+1), '--filter', 'container='+guard_id,
                        '--format', '{{json .}}']).splitlines()
                    if (e := json.loads(line))['Action'] in ('oom', 'die', 'start', 'restart')]
                report['proxy_logs'] = run(command + ['logs', '--no-log-prefix', 'upload-guard'])
            else:
                rounds = []
                for iteration in range(args.rounds if args.multi_source else 1):
                    before_logs = run(command + ['logs', '--no-log-prefix', 'fixture-backend'])
                    count = 128 if args.multi_source else 100
                    with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
                        futures = [pool.submit(slow, i) for i in range(count)]
                        time.sleep(2)
                        occupied = memory()
                        results = [f.result() for f in futures]
                    after_logs = run(command + ['logs', '--no-log-prefix', 'fixture-backend'])
                    assert before_logs == after_logs, 'Incomplete uploads reached backend'
                    assert all('408' in r['status'] for r in results)
                    recovery = request().split(b'\r\n')[0].decode()
                    assert '200' in recovery
                    after = memory()
                    assert after['failcnt'] == 0
                    assert 'oom_kill 0' in after['oom_control']
                    rounds.append({'round': iteration+1, 'memory_occupied': occupied, 'memory_after': after,
                                   'slow_uploads': results, 'incomplete_uploads_not_forwarded': True, 'recovery_status': recovery})
                report['rounds'] = rounds
            report['passed'] = True
        except Exception as exc:
            report['passed'] = False
            report['error'] = str(exc)[:1000]
            raise
        finally:
            run(command + ['down', '--volumes', '--remove-orphans'])
            report['cleaned_up'] = True
            report_path.write_text(json.dumps(report, indent=2)+'\n')
            print(json.dumps({k:v for k,v in report.items() if k not in ('rounds', 'load_outcomes')}, indent=2))

if __name__ == '__main__':
    main()
