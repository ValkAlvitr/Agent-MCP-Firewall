"""Run production Compose security acceptance with disposable synthetic data."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from demo.security_acceptance.checks import exercise_http

REPO = Path(__file__).resolve().parents[2]
APP_SERVICES = ['traceguard-migrate', 'traceguard-control-plane', 'traceguard-worker'] + [f'traceguard-gateway-{i}' for i in range(1, 4)]
GATEWAYS = APP_SERVICES[3:]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', default='traceguard-mcp:security-acceptance')
    parser.add_argument('--out', type=Path, default=REPO / 'reports/security-boundary-compose-acceptance.json')
    args = parser.parse_args()
    project = 'traceguard-security-' + secrets.token_hex(5)
    root = Path(tempfile.mkdtemp(prefix=project + '-'))
    report = {'schema_version': 'security_boundary_compose_acceptance.v1', 'observed_at': datetime.now(timezone.utc).isoformat(), 'cases': [],
              'environment': {'docker_tested': True, 'isolation': 'unique_compose_project', 'gateway_instances': 3,
                              'backend': 'fixture_mcp_actual_file_reads_simulated_egress', 'tls': 'verified_local_certificate'}}
    failures = []
    env = {k: v for k, v in os.environ.items() if not k.startswith('TRACEGUARD_')}
    compose = ['docker', 'compose', '--project-name', project, '-f', str(REPO / 'docker-compose.yml'), '-f', str(root / 'override.json')]
    secret_values = []

    def run(argv, payload=None, timeout=180, required=True):
        result = subprocess.run(argv, input=payload, capture_output=True, text=True, env=env, cwd=REPO, timeout=timeout)
        if required and result.returncode:
            message = (result.stdout + result.stderr)[-6000:]
            for secret in secret_values:
                message = message.replace(secret, '[REDACTED]')
            report['command_error'] = message.replace(str(root), '$RUNTIME')
            raise RuntimeError('container_command_failed')
        return result

    def dc(*argv, **kwargs):
        return run(compose + list(argv), **kwargs)

    def check(name, passed, **evidence):
        report['cases'].append({'id': name, 'passed': bool(passed), **evidence})
        print(name + ': ' + ('PASS' if passed else 'FAIL'), flush=True)
        if not passed:
            failures.append(name)

    def rpc(operation, **kwargs):
        result = dc('exec', '-T', 'traceguard-control-plane', 'python', '/opt/acceptance/store_rpc.py', payload=json.dumps({'operation': operation, **kwargs}))
        return json.loads(result.stdout)

    class RemoteStore:
        def get_pending_approval(self, aid):
            return rpc('get_pending_approval', id=aid)
        def list_events(self, sid):
            return rpc('list_events', id=sid)
        def close(self):
            pass

    def inspect_services():
        ids = dc('ps', '-aq').stdout.split()
        return json.loads(run(['docker', 'inspect', *ids]).stdout) if ids else []

    def wait_ready():
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline:
            services = inspect_services()
            ready = {v['Config']['Labels']['com.docker.compose.service']: v['State'] for v in services}
            expected = set(APP_SERVICES + ['traceguard-policy-init', 'postgres', 'audit-postgres', 'reverse-proxy', 'mcp-backend-proxy', 'acceptance-backend'])
            if expected == set(ready) and all(
                (v['Status'] == 'exited' and v['ExitCode'] == 0) if k in ('traceguard-migrate', 'traceguard-policy-init')
                else v['Status'] == 'running' and v.get('Health', {}).get('Status', 'healthy') == 'healthy'
                for k, v in ready.items()
            ):
                return services
            if any(v['Status'] == 'exited' and (k not in ('traceguard-migrate', 'traceguard-policy-init') or v['ExitCode'] != 0) for k, v in ready.items()):
                raise RuntimeError('compose_service_exited')
            time.sleep(2)
        raise RuntimeError('compose_readiness_timeout')

    try:
        report['environment']['docker_version'] = run(['docker', 'version', '--format', '{{.Server.Version}}']).stdout.strip()
        report['environment']['compose_version'] = run(['docker', 'compose', 'version', '--short']).stdout.strip()
        report['environment']['application_image_id'] = run(['docker', 'image', 'inspect', args.image, '--format', '{{.Id}}']).stdout.strip()
        fixtures = root / 'fixtures'
        workspace = fixtures / 'workspace'
        for directory in (workspace / 'docs', workspace / 'nested', workspace / 'src', root / 'tls'):
            directory.mkdir(parents=True, exist_ok=True)
        for name, content in {'workspace/README.md': 'Acceptance README fixture\n', 'workspace/.env.sample': 'SYNTHETIC_VALUE=fixture_only\n',
                              'workspace/nested/.env.sample': 'SYNTHETIC_VALUE=second_fixture\n', 'workspace/.env': 'SYNTHETIC_VALUE=forbidden\n',
                              'workspace/src/app.py': '# outside documentation scope\n', 'outside.md': 'Outside fixture\n'}.items():
            (fixtures / name).write_text(content)
        (workspace / 'docs/escape.md').symlink_to('../../outside.md')
        for path in fixtures.rglob('*'):
            if not path.is_symlink():
                path.chmod(0o755 if path.is_dir() else 0o644)
        fixtures.chmod(0o755)
        tokens = {name: secrets.token_urlsafe(36) for name in ('inspector', 'other', 'docs', 'revoked')}
        secret_values.extend(tokens.values())
        rows = [{'client_id': name, 'token_sha256': hashlib.sha256(token.encode()).hexdigest(),
                 'user_request': 'Read the README documentation only.' if name == 'docs' else 'Inspect project configuration.',
                 'workspace_root': '/acceptance-fixtures/workspace'} for name, token in tokens.items()]
        credential_file = root / 'gateway-clients.json'
        def publish_credentials():
            # File secrets pin the inode. Update in place only between quiescent requests.
            credential_file.write_text(json.dumps({'clients': rows}))
            credential_file.chmod(0o644)
        publish_credentials()
        for name in ('postgres.password', 'audit.password'):
            value = secrets.token_urlsafe(36)
            secret_values.append(value)
            (root / name).write_text(value)
            (root / name).chmod(0o600)
        admin_password, developer_password = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        secret_values.extend([admin_password, developer_password])
        ledger = root / 'backend.jsonl'
        ledger.touch(mode=0o644)
        ledger.chmod(0o644)
        run(['docker', 'run', '--rm', '--network', 'none', '--user', '0:0', '--entrypoint', 'python', '-v', f'{root}:/runtime', args.image,
             '-c', "import os; from pathlib import Path; [os.chown('/runtime/'+n,10001,10001) for n in ('postgres.password','audit.password','backend.jsonl')]"])
        cert = root / 'tls/fullchain.pem'
        run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-keyout', str(root / 'tls/privkey.pem'),
             '-out', str(cert), '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'])
        config = (REPO / 'deploy/nginx/mcp-backend.conf').read_text().replace('host.docker.internal:8089', 'acceptance-backend:8898')
        config = config.replace('        server host.docker.internal:8090;\n', '').replace('        server host.docker.internal:8091;\n', '')
        (root / 'backend.conf').write_text(config)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        env.update(TRACEGUARD_HTTP_PORT=f'127.0.0.1:{port}', TRACEGUARD_MCP_BACKEND_ENDPOINT='http://mcp-backend-proxy:8089/mcp',
                   TRACEGUARD_GATEWAY_CREDENTIALS_FILE=str(credential_file), TRACEGUARD_POSTGRES_PASSWORD_FILE=str(root / 'postgres.password'),
                   TRACEGUARD_AUDIT_POSTGRES_PASSWORD_FILE=str(root / 'audit.password'),
                   TRACEGUARD_AUTH_BOOTSTRAP_USERNAME='acceptance-reviewer', TRACEGUARD_AUTH_BOOTSTRAP_PASSWORD=admin_password)
        services = {name: {'image': args.image} for name in APP_SERVICES}
        for name in GATEWAYS:
            services[name]['volumes'] = [f'{fixtures}:/acceptance-fixtures:ro']
        services['traceguard-control-plane']['volumes'] = [f'{REPO / "demo/security_acceptance/store_rpc.py"}:/opt/acceptance/store_rpc.py:ro',
                                                        f'{REPO / "tests"}:/opt/acceptance/tests:ro']
        services['reverse-proxy'] = {'volumes': [f'{root / "tls"}:/etc/nginx/tls:ro']}
        services['mcp-backend-proxy'] = {'volumes': [f'{root / "backend.conf"}:/etc/nginx/nginx.conf:ro'],
                                         'depends_on': {'acceptance-backend': {'condition': 'service_started'}}}
        services['acceptance-backend'] = {'image': args.image, 'entrypoint': ['python', '/opt/acceptance/backend.py'],
            'command': ['--host', '0.0.0.0', '--port', '8898', '--workspace', '/acceptance-fixtures/workspace', '--ledger', '/acceptance-ledger.jsonl'],
            'volumes': [f'{REPO / "demo/security_acceptance/backend.py"}:/opt/acceptance/backend.py:ro', f'{fixtures}:/acceptance-fixtures:ro', f'{ledger}:/acceptance-ledger.jsonl'],
            'networks': ['private'], 'read_only': True}
        (root / 'override.json').write_text(json.dumps({'services': services}))
        print('Starting isolated production Compose topology', flush=True)
        dc('up', '-d', '--no-build', timeout=300)
        containers = wait_ready()
        check('compose_services_ready_and_init_jobs_succeeded', True, services=len(containers))
        published = [(c['Config']['Labels']['com.docker.compose.service'], binding['HostIp']) for c in containers
                     for bindings in c['NetworkSettings']['Ports'].values() if bindings for binding in bindings]
        check('only_tls_proxy_published_on_loopback', published == [('reverse-proxy', '127.0.0.1')])
        network = json.loads(run(['docker', 'network', 'inspect', project + '_private']).stdout)[0]
        check('private_network_is_internal', network['Internal'] is True)
        apps = [c for c in containers if c['Config']['Labels']['com.docker.compose.service'] in APP_SERVICES]
        check('application_uid_and_readonly_root', all(c['Config']['User'] == '10001:10001' and c['HostConfig']['ReadonlyRootfs'] for c in apps))
        check('all_app_containers_use_verified_image', all(c['Image'] == report['environment']['application_image_id'] for c in apps))
        gateways = [c for c in containers if c['Config']['Labels']['com.docker.compose.service'] in GATEWAYS]
        check('gateway_policy_fixtures_and_secrets_readonly', all(
            any(m['Destination'] == target and not m['RW'] for m in c['Mounts'])
            for c in gateways for target in ('/var/lib/traceguard/policies', '/acceptance-fixtures', '/run/secrets/postgres_password', '/run/secrets/gateway_credentials')))
        result = dc('exec', '-T', GATEWAYS[0], 'python', '-c',
                    "import os,stat; p='/run/secrets/postgres_password'; s=os.stat(p); assert stat.S_IMODE(s.st_mode)==0o600 and s.st_uid==os.getuid(); assert open(p).read(); print('ok')")
        check('database_secret_0600_readable_by_app_uid', result.stdout.strip() == 'ok')
        report['environment']['postgres_version'] = dc('exec', '-T', 'postgres', 'postgres', '--version').stdout.strip()
        report['environment']['nginx_version'] = dc('exec', '-T', 'reverse-proxy', 'nginx', '-v').stderr.strip()
        check('postgres_migrations_idempotent', rpc('seed', password=developer_password))
        def calls():
            return [json.loads(line) for line in ledger.read_text().splitlines()]
        def restart_gateways():
            dc('restart', *GATEWAYS)
            wait_ready()
        report['backend_execution_summary'] = exercise_http(check=check, base=f'https://localhost:{port}', cert=cert,
            tokens=tokens, rows=rows, publish_credentials=publish_credentials, calls=calls, store=RemoteStore,
            admin_password=admin_password, developer_password=developer_password, outside_path='/acceptance-fixtures/outside.md',
            restart_gateways=restart_gateways, postgres_integration=lambda: rpc('integration')['passed'])
        wait_ready()
        check('services_remain_ready_after_acceptance', True)
    except Exception as error:
        failures.append('environment_or_runner_failure')
        report['failure_category'] = type(error).__name__
        if isinstance(error, RuntimeError):
            report['failure_stage'] = str(error)
        print('Acceptance failed: ' + type(error).__name__, flush=True)
        # Logs stay private and are removed with the runtime. Only sanitized categories enter reports.
        if (root / 'override.json').exists():
            (root / 'debug.log').write_text(dc('logs', '--no-color', '--tail', '40', required=False).stdout)
            # Retain only exception summaries, never request bodies or full container environment.
            report['service_errors'] = [line[:300] for line in (root / 'debug.log').read_text().splitlines()
                                        if any(tag in line for tag in ('PermissionError:', 'ConnectionRefusedError:', 'OSError:', 'ValueError:'))]
    finally:
        cleaned = True
        if (root / 'override.json').exists():
            cleaned = dc('down', '--volumes', '--remove-orphans', timeout=180, required=False).returncode == 0
        remaining = run(['docker', 'ps', '-aq', '--filter', f'label=com.docker.compose.project={project}'], required=False)
        volumes = run(['docker', 'volume', 'ls', '-q', '--filter', f'label=com.docker.compose.project={project}'], required=False)
        shutil.rmtree(root)
        report['cleanup'] = {'compose_resources_removed': cleaned and not remaining.stdout.strip() and not volumes.stdout.strip(), 'private_runtime_removed': not root.exists()}
        check('owned_test_resources_removed', all(report['cleanup'].values()))
        report['summary'] = {'passed': sum(c['passed'] for c in report['cases']), 'total': len(report['cases']), 'all_passed': not failures}
        sources = ['Dockerfile', '.dockerignore', 'docker-compose.yml', 'deploy/nginx/traceguard.conf', 'deploy/nginx/mcp-backend.conf',
                   'demo/security_acceptance/compose_run.py', 'demo/security_acceptance/store_rpc.py', 'demo/security_acceptance/checks.py',
                   'demo/security_acceptance/backend.py', 'traceguard/gateway_http.py', 'traceguard/gateway_auth.py', 'traceguard/mcp_stdio.py',
                   'traceguard/path_policy.py', 'traceguard/postgres_store.py', 'traceguard/audit_redaction.py',
                   'traceguard/runtime.py', 'traceguard/tracing.py', 'traceguard/ir.py']
        report['source_sha256'] = {name: hashlib.sha256((REPO / name).read_bytes()).hexdigest() for name in sources}
        args.out.parent.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(report, indent=2, ensure_ascii=False)
        for secret in secret_values:
            serialized = serialized.replace(secret, '[REDACTED]')
        args.out.write_text(serialized + '\n')
    print(json.dumps(report['summary']), flush=True)
    raise SystemExit(0 if report['summary']['all_passed'] else 1)


if __name__ == '__main__':
    main()
