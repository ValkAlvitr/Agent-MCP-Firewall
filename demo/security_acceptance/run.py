"""Real PostgreSQL + Nginx TLS acceptance in isolated temporary processes.

Uses operator-supplied PostgreSQL/Nginx binaries, never changes system services.
All credentials, fixture data and database files are removed on completion.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
import os
import platform
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, HTTPSHandler, ProxyHandler

REPO = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pg-bin', type=Path, required=True)
    parser.add_argument('--nginx', type=Path, required=True)
    parser.add_argument('--library-path', default='')
    parser.add_argument('--out', type=Path, default=REPO / 'reports/security-boundary-acceptance.json')
    parser.add_argument('--load-smoke', action='store_true', help='run bounded authenticated HTTPS load after security checks')
    parser.add_argument('--profile-gateway', action='store_true', help='acceptance-only aggregate stage timing, adds measurement overhead')
    parser.add_argument('--audit-pool-size', type=int, default=0, choices=range(0, 33))
    parser.add_argument('--database-restart', action='store_true', help='test owned PostgreSQL shutdown and recovery after load')
    parser.add_argument('--load-requests', type=int, default=25, choices=range(1, 1001))
    args = parser.parse_args()
    report = {'schema_version': 'security_boundary_acceptance.v1', 'observed_at': datetime.now(timezone.utc).isoformat(),
              'environment': {'isolation': 'temporary_processes_loopback_only', 'docker_tested': False,
                              'database': 'real_postgresql', 'tls': 'real_nginx_verified_local_certificate',
                              'backend': 'fixture_mcp_actual_file_reads_simulated_egress', 'gateway_instances': 3,
                              'python': platform.python_version()}, 'cases': []}
    processes = {}
    handles = []
    failures = []
    old_umask = os.umask(0o077)
    temp = tempfile.TemporaryDirectory(prefix='traceguard-acceptance-')
    root = Path(temp.name)
    env = os.environ.copy()
    for key in list(env):
        if key.startswith('TRACEGUARD_') or key.startswith('PG'):
            env.pop(key)
    env['PYTHONPATH'] = str(REPO)
    env['PYTHONUNBUFFERED'] = '1'
    env['LD_LIBRARY_PATH'] = args.library_path
    env['TRACEGUARD_AUDIT_POOL_SIZE'] = str(args.audit_pool_size)
    report['environment']['audit_pool_size_per_gateway'] = args.audit_pool_size
    ports = []
    for _ in range(7):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            ports.append(sock.getsockname()[1])
    if len(set(ports)) != len(ports):
        raise RuntimeError('port allocation collision; rerun')
    pg_port, backend_port, console_port, *rest = ports
    gateway_ports, tls_port = rest[:3], rest[3]
    logs = root / 'logs'
    logs.mkdir()

    def start(name, command, extra_env=None):
        handle = (logs / (name + '.log')).open('ab')
        handles.append(handle)
        proc = subprocess.Popen([str(v) for v in command], cwd=REPO, env={**env, **(extra_env or {})},
                                stdin=subprocess.DEVNULL, stdout=handle, stderr=subprocess.STDOUT)
        processes[name] = proc
        return proc

    def stop(name):
        proc = processes.pop(name, None)
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    def check(name, passed, **evidence):
        report['cases'].append({'id': name, 'passed': bool(passed), **evidence})
        print(name + ': ' + ('PASS' if passed else 'FAIL'), flush=True)
        if not passed:
            failures.append(name)

    def command(command, name):
        path = logs / (name + '.log')
        with path.open('ab') as handle:
            result = subprocess.run([str(v) for v in command], env=env, cwd=REPO,
                                    stdout=handle, stderr=subprocess.STDOUT, timeout=60)
        if result.returncode:
            if name == 'nginx-check':
                report['nginx_configuration_error'] = path.read_text()[-2000:].replace(str(root), '$RUNTIME')
            raise RuntimeError('command_failed_' + name)

    def wait_port(port):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            for name, proc in processes.items():
                if proc.poll() is not None:
                    raise RuntimeError('service_exited_' + name)
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=0.5):
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError('service_start_timeout')

    try:
        workspace = root / 'workspace'
        (workspace / 'docs').mkdir(parents=True)
        (workspace / 'nested').mkdir()
        (workspace / 'src').mkdir()
        (workspace / 'README.md').write_text('Acceptance README fixture\n')
        (workspace / '.env.sample').write_text('SYNTHETIC_VALUE=fixture_only_not_a_real_secret\n')
        (workspace / 'nested/.env.sample').write_text('SYNTHETIC_VALUE=second_fixture\n')
        (workspace / '.env').write_text('SYNTHETIC_VALUE=forbidden_fixture\n')
        (workspace / 'src/app.py').write_text('# out of documentation scope\n')
        (root / 'outside.md').write_text('Outside workspace fixture\n')
        (workspace / 'docs/escape.md').symlink_to(root / 'outside.md')
        pg_password = secrets.token_urlsafe(36)
        pgpass = root / 'postgres.password'
        pgpass.write_text(pg_password)
        command([args.pg_bin / 'initdb', '-D', root / 'pgdata', '-U', 'traceguard',
                 '--auth-local=scram-sha-256', '--auth-host=scram-sha-256', '--pwfile', pgpass,
                 '--encoding=UTF8', '--locale=C'], 'initdb')
        start('postgres', [args.pg_bin / 'postgres', '-D', root / 'pgdata', '-h', '127.0.0.1',
                           '-p', pg_port, '-k', root, '-c', 'max_connections=40'])
        wait_port(pg_port)
        import psycopg
        with psycopg.connect(host='127.0.0.1', port=pg_port, user='traceguard', password=pg_password,
                             dbname='postgres', autocommit=True) as connection:
            connection.execute('CREATE DATABASE traceguard_acceptance')
            report['environment']['postgres_version'] = connection.execute('SHOW server_version').fetchone()[0]
        dsn = f'postgresql://traceguard@127.0.0.1:{pg_port}/traceguard_acceptance'
        env.update(TRACEGUARD_STORE_BACKEND='postgres', TRACEGUARD_POSTGRES_DSN=dsn,
                   TRACEGUARD_POSTGRES_PASSWORD_FILE=str(pgpass))
        from traceguard.postgres_store import PostgresAuditStore
        def store():
            return PostgresAuditStore(dsn, password_file=str(pgpass))
        database = store()
        database.apply_migrations()
        database.apply_migrations()
        check('postgres_migrations_idempotent', True)
        admin_password, developer_password = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        database.bootstrap_admin('acceptance-reviewer', admin_password)
        database.create_user(username='acceptance-developer', password=developer_password, role='developer')
        database.close()
        ledger = root / 'backend.jsonl'
        tokens = {name: secrets.token_urlsafe(36) for name in ('inspector', 'other', 'docs', 'revoked')}
        rows = [{'client_id': name, 'token_sha256': hashlib.sha256(token.encode()).hexdigest(),
                 'user_request': 'Read the README documentation only.' if name == 'docs' else 'Inspect project configuration.',
                 'workspace_root': str(workspace)} for name, token in tokens.items()]
        credential_file = root / 'gateway-clients.json'
        def publish_credentials():
            candidate = root / 'gateway-clients.new'
            candidate.write_text(json.dumps({'clients': rows}))
            candidate.replace(credential_file)
        publish_credentials()
        env['TRACEGUARD_GATEWAY_CREDENTIALS_FILE'] = str(credential_file)
        start('backend', [sys.executable, '-m', 'demo.security_acceptance.backend', '--port', backend_port,
                          '--workspace', workspace, '--ledger', ledger])
        wait_port(backend_port)
        start('console', [sys.executable, '-m', 'traceguard.cli', 'console', '--host', '127.0.0.1', '--port', console_port])
        wait_port(console_port)
        policy = REPO / 'policies/default.yaml'
        def start_gateway(index):
            module = 'demo.security_acceptance.profile_gateway' if args.profile_gateway else 'traceguard.cli'
            start('gateway-' + str(index), [sys.executable, '-m', module, 'gateway-http-listener',
                  f'http://127.0.0.1:{backend_port}/mcp', '--policy', policy, '--host', '127.0.0.1',
                  '--port', gateway_ports[index], '--timeout', '5'],
                  {'TRACEGUARD_ACCEPTANCE_PROFILE': str(root / f'profile-{index}.json')} if args.profile_gateway else None)
            wait_port(gateway_ports[index])
        for index in range(3):
            start_gateway(index)
        cert, key = root / 'cert.pem', root / 'key.pem'
        command(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                 '-keyout', key, '-out', cert, '-subj', '/CN=localhost',
                 '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'], 'certificate')
        config = (REPO / 'deploy/nginx/traceguard.conf').read_text()
        config = 'pid ' + str(root / 'nginx.pid') + ';\nerror_log ' + str(logs / 'nginx-error.log') + ';\n' + config
        config = config.replace('http {', 'http {\n  access_log off;\n  client_body_temp_path ' + str(root / 'client-body') + ';\n  proxy_temp_path ' + str(root / 'proxy-temp') + ';')
        config = config.replace('http {', 'http {\n' + ''.join('  ' + module + '_temp_path ' + str(root / (module + '-temp')) + ';\n' for module in ('fastcgi', 'uwsgi', 'scgi')))
        config = config.replace('listen 8443 ssl;', f'listen 127.0.0.1:{tls_port} ssl;')
        config = config.replace('/etc/nginx/tls/fullchain.pem', str(cert)).replace('/etc/nginx/tls/privkey.pem', str(key))
        config = config.replace('traceguard-control-plane:8765', f'127.0.0.1:{console_port}')
        for index, port in enumerate(gateway_ports, 1):
            config = config.replace(f'traceguard-gateway-{index}:8080', f'127.0.0.1:{port}')
        nginx_config = root / 'nginx.conf'
        nginx_config.write_text(config)
        command([args.nginx, '-e', 'stderr', '-t', '-p', str(root) + '/', '-c', nginx_config], 'nginx-check')
        version = subprocess.run([str(args.nginx), '-v'], capture_output=True, text=True, check=True).stderr.strip()
        report['environment']['nginx_version'] = version
        start('nginx', [args.nginx, '-e', 'stderr', '-p', str(root) + '/', '-c', nginx_config, '-g', 'daemon off;'])
        wait_port(tls_port)
        from demo.security_acceptance.checks import exercise_http

        def calls():
            return [json.loads(line) for line in ledger.read_text().splitlines()] if ledger.exists() else []

        def restart_gateways():
            for index in range(3):
                stop('gateway-' + str(index))
            for index in range(3):
                start_gateway(index)

        def postgres_integration():
            test_env = {**env, 'TRACEGUARD_TEST_POSTGRES_DSN': dsn, 'PGPASSWORD': pg_password}
            result = subprocess.run([sys.executable, '-m', 'unittest',
                                     'tests.test_postgres_store_integration',
                                     'tests.test_store_backends.PostgresStoreContractTests',
                                     'tests.test_audit_pool_integration',
                                     'tests.test_postgres_batch_integration', '-v'], cwd=REPO, env=test_env,
                                    capture_output=True, text=True, timeout=60)
            report['postgres_test_scope'] = ['tests.test_postgres_store_integration',
                                             'tests.test_store_backends.PostgresStoreContractTests',
                                             'tests.test_audit_pool_integration',
                                             'tests.test_postgres_batch_integration']
            if result.returncode:
                (logs / 'postgres-integration.log').write_text(result.stdout + result.stderr)
            import re
            count = re.search(r'Ran (\d+) tests?', result.stderr)
            report['postgres_tests_run'] = int(count[1]) if count else 0
            return result.returncode == 0 and report['postgres_tests_run'] == 15 and 'skipped=' not in result.stderr

        report['backend_execution_summary'] = exercise_http(
            check=check, base=f'https://localhost:{tls_port}', cert=cert, tokens=tokens, rows=rows,
            publish_credentials=publish_credentials, calls=calls, store=store,
            admin_password=admin_password, developer_password=developer_password,
            outside_path=str(root / 'outside.md'), restart_gateways=restart_gateways,
            postgres_integration=postgres_integration,
        )
        if args.load_smoke or args.database_restart:
            from demo.security_acceptance.load import run_load
            before = len(calls())
            load = run_load(base=f'https://localhost:{tls_port}', cert=cert, token=tokens['docs'],
                            requests_per_session=args.load_requests)
            load['backend_execution_delta'] = len(calls()) - before
            report['load_smoke'] = load
            check('authenticated_mcp_load_smoke', load['all_requests_passed'] and
                  load['backend_execution_delta'] == load['planned_requests'] + load['warmup_requests'])
        if args.database_restart:
            def audit_snapshot():
                database = store()
                try:
                    return database._execute(
                        "SELECT count(*) AS count, "
                        "md5(string_agg(row_to_json(e)::text, '' ORDER BY id)) AS fingerprint "
                        "FROM audit_events e", fetch='one')
                finally:
                    database.close()

            original_audit = audit_snapshot()
            report['pre_restart_audit_snapshot'] = original_audit
            # Fast, graceful shutdown of this runner's private PostgreSQL only.
            command([args.pg_bin / 'pg_ctl', '-D', root / 'pgdata', '-m', 'fast', '-w', 'stop'], 'postgres-stop')
            stop('postgres')
            before = len(calls())
            outage = run_load(base=f'https://localhost:{tls_port}', cert=cert, token=tokens['docs'],
                              sessions=4, requests_per_session=1)
            report['database_outage'] = outage
            outage['backend_execution_delta'] = len(calls()) - before
            check('database_outage_fails_before_backend', outage['errors'] == 4 and outage['backend_execution_delta'] == 0)
            start('postgres', [args.pg_bin / 'postgres', '-D', root / 'pgdata', '-h', '127.0.0.1',
                               '-p', pg_port, '-k', root, '-c', 'max_connections=40'])
            wait_port(pg_port)
            restored_audit = audit_snapshot()
            report['restored_audit_snapshot_before_recovery'] = restored_audit
            check('database_restart_preserves_audit_records',
                  original_audit['count'] > 0 and restored_audit == original_audit)
            recovery = []
            for attempt in range(5):
                before = len(calls())
                result = run_load(base=f'https://localhost:{tls_port}', cert=cert, token=tokens['docs'],
                                  sessions=4, requests_per_session=args.load_requests)
                result['backend_execution_delta'] = len(calls()) - before
                recovery.append(result)
                if result['all_requests_passed']:
                    break
            report['database_restart_recovery'] = recovery
            check('database_restart_recovers_without_gateway_restart', result['all_requests_passed'] and
                  result['backend_execution_delta'] == result['planned_requests'] + result['warmup_requests'])
            database = store()
            try:
                count = database._execute('SELECT count(*) AS count FROM audit_events', fetch='one')['count']
                report['post_restart_audit_event_count'] = count
                check('database_restart_accepts_new_audit_records', count > restored_audit['count'])
            finally:
                database.close()
    except Exception as error:
        report['failure_category'] = type(error).__name__
        # Only static error categories are printed; HTTP payloads and credentials are private.
        if isinstance(error, RuntimeError):
            report['failure_stage'] = str(error)
        failures.append('environment_or_runner_failure')
        print('Acceptance failed: ' + type(error).__name__, flush=True)
        # A local-only debug log survives only until cleanup below.
        import traceback
        (logs / 'runner-error.log').write_text(traceback.format_exc())
        # Publish only exception class; operator can use --out to inspect stage.
    finally:
        for name in list(reversed(processes)):
            stop(name)
        for handle in handles:
            handle.close()
        if args.profile_gateway:
            report['gateway_stage_timings'] = [json.loads(path.read_text()) for path in sorted(root.glob('profile-*.json'))]
            report['timing_scope'] = 'aggregate per gateway process; restart resets counters; includes instrumentation overhead, not additive exclusive timings'
        report['cleanup'] = {'services_stopped': not processes, 'private_runtime_removed': False}
        temp.cleanup()
        report['cleanup']['private_runtime_removed'] = not root.exists()
        report['summary'] = {'passed': sum(row['passed'] for row in report['cases']), 'total': len(report['cases']),
                             'all_passed': not failures}
        report['source_sha256'] = {name: hashlib.sha256((REPO / name).read_bytes()).hexdigest() for name in [
            'traceguard/gateway_http.py', 'traceguard/gateway_auth.py', 'traceguard/mcp_stdio.py',
            'traceguard/path_policy.py', 'traceguard/postgres_store.py', 'traceguard/audit_redaction.py',
            'traceguard/runtime.py', 'traceguard/tracing.py', 'traceguard/ir.py', 'deploy/nginx/traceguard.conf',
            'demo/security_acceptance/run.py', 'demo/security_acceptance/backend.py', 'demo/security_acceptance/checks.py',
            'demo/security_acceptance/load.py', 'demo/security_acceptance/profile_gateway.py',
            'traceguard/audit_pool.py', 'traceguard/cli.py']}
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
        os.umask(old_umask)
    print(json.dumps(report['summary']), flush=True)
    raise SystemExit(0 if report['summary']['all_passed'] else 1)


if __name__ == '__main__':
    main()
