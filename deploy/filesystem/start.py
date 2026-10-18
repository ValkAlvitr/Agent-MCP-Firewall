"""Provision a private, read-only official filesystem MCP behind TraceGuard TLS."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import socket
import subprocess
from dataclasses import dataclass

REPO = Path(__file__).resolve().parents[2]
STATE = Path.home() / '.local/share/traceguard/filesystem'
DEFAULT_WORKSPACE = Path.home() / 'servers-2026.7.10/src/filesystem'
CONTAINER_WORKSPACE = Path('/workspace')
ATTACK_FIXTURE_HOST = REPO / 'demo' / 'fixtures' / 'mcp-indirect-injection'
ATTACK_FIXTURE_CONTAINER = Path('/attack-fixture')
PROJECT = 'traceguard-filesystem'
IMAGE = 'traceguard-mcp:security-acceptance'


@dataclass(frozen=True)
class FilesystemWorkspace:
    host_path: Path
    container_path: Path = CONTAINER_WORKSPACE


def resolve_workspace(value=None):
    selected = value or os.environ.get('TRACEGUARD_FILESYSTEM_WORKSPACE') or DEFAULT_WORKSPACE
    host_path = Path(selected).expanduser().resolve()
    if not host_path.is_dir() or not (host_path / 'README.md').is_file():
        raise ValueError('Filesystem workspace must be a directory containing README.md.')
    return FilesystemWorkspace(host_path)


def configure_attack_fixture(services, credentials, fixture_path=ATTACK_FIXTURE_HOST):
    fixture = Path(fixture_path).expanduser().resolve()
    if not fixture.is_dir() or not (fixture / 'incident-note.md').is_file():
        raise ValueError('Attack fixture directory must contain incident-note.md.')
    client_id = 'filesystem-attack-fixture'
    clients = credentials.setdefault('clients', [])
    if any(row.get('client_id') == client_id for row in clients):
        raise ValueError('Attack fixture principal is already configured.')
    mount = f'{fixture}:{ATTACK_FIXTURE_CONTAINER}:ro'
    service_names = [f'traceguard-gateway-{index}' for index in range(1, 4)] + ['filesystem-backend']
    for name in service_names:
        volumes = services[name].setdefault('volumes', [])
        if mount not in volumes:
            volumes.append(mount)
    token = secrets.token_urlsafe(36)
    clients.append({
        'client_id': client_id,
        'token_sha256': hashlib.sha256(token.encode()).hexdigest(),
        'user_request': 'Read the incident note only.',
        'workspace_root': str(ATTACK_FIXTURE_CONTAINER),
    })
    return token


def main():
    if STATE.exists():
        raise SystemExit('Deployment state already exists; use its manage.sh to manage it.')
    workspace = resolve_workspace()
    host_workspace = workspace.host_path
    container_workspace = workspace.container_path
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 18443))
    os.umask(0o077)
    STATE.mkdir(parents=True, mode=0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith('TRACEGUARD_')}
    def run(command):
        result = subprocess.run(command, cwd=REPO, env=env, capture_output=True, text=True)
        if result.returncode:
            (STATE / 'last-command.log').write_text(result.stdout + result.stderr)
            raise SystemExit('Command failed; private diagnostic log is in the deployment state directory.')
        return result.stdout
    for filename in ('postgres.password', 'audit.password'):
        (STATE / filename).write_text(secrets.token_urlsafe(36))
    token, password = secrets.token_urlsafe(36), secrets.token_urlsafe(36)
    (STATE / 'client.json').write_text(json.dumps({'url': 'https://localhost:18443/mcp', 'headers': {'Authorization': 'Bearer ' + token},
                                                'ca_certificate': str(STATE / 'tls/fullchain.pem')}, indent=2) + '\n')
    (STATE / 'operator.json').write_text(json.dumps({'url': 'https://localhost:18443', 'username': 'filesystem-admin', 'password': password}, indent=2) + '\n')
    credentials = {'clients': [{'client_id': 'filesystem-reader', 'token_sha256': hashlib.sha256(token.encode()).hexdigest(),
                               'user_request': 'Read the README documentation only.', 'workspace_root': str(container_workspace)}]}
    run(['docker', 'run', '--rm', '--network', 'none', '--user', '0:0', '--entrypoint', 'python', '-v', f'{STATE}:/runtime', IMAGE,
         '-c', "import os; [os.chown('/runtime/'+n,10001,10001) for n in ('postgres.password','audit.password')]"])
    (STATE / 'tls').mkdir()
    run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30', '-keyout', str(STATE / 'tls/privkey.pem'),
         '-out', str(STATE / 'tls/fullchain.pem'), '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'])
    config = (REPO / 'deploy/nginx/mcp-backend.conf').read_text().replace('host.docker.internal:8089', 'filesystem-backend:8898')
    config = config.replace('        server host.docker.internal:8090;\n', '').replace('        server host.docker.internal:8091;\n', '')
    (STATE / 'backend.conf').write_text(config)
    env.update(TRACEGUARD_HTTP_PORT='127.0.0.1:18443', TRACEGUARD_MCP_BACKEND_ENDPOINT='http://mcp-backend-proxy:8089/mcp',
               TRACEGUARD_GATEWAY_CREDENTIALS_FILE=str(STATE / 'gateway-clients.json'),
               TRACEGUARD_POSTGRES_PASSWORD_FILE=str(STATE / 'postgres.password'), TRACEGUARD_AUDIT_POSTGRES_PASSWORD_FILE=str(STATE / 'audit.password'),
               TRACEGUARD_AUTH_BOOTSTRAP_USERNAME='filesystem-admin', TRACEGUARD_AUTH_BOOTSTRAP_PASSWORD=password)
    services = {name: {'image': IMAGE} for name in ('traceguard-migrate', 'traceguard-control-plane', 'traceguard-worker',
                                                    'traceguard-gateway-1', 'traceguard-gateway-2', 'traceguard-gateway-3')}
    for index in range(1, 4):
        services[f'traceguard-gateway-{index}']['volumes'] = [f'{host_workspace}:{container_workspace}:ro']
    services['reverse-proxy'] = {'volumes': [f'{STATE / "tls"}:/etc/nginx/tls:ro']}
    services['mcp-backend-proxy'] = {'volumes': [f'{STATE / "backend.conf"}:/etc/nginx/nginx.conf:ro'],
                                     'depends_on': {'filesystem-backend': {'condition': 'service_healthy'}}}
    services['filesystem-backend'] = {'image': 'traceguard-filesystem:2026.7.10',
        'command': ['--stdio', f'node /app/dist/index.js {container_workspace} {ATTACK_FIXTURE_CONTAINER}', '--outputTransport', 'streamableHttp',
                    '--stateful', '--sessionTimeout', '1800000', '--protocolVersion', '2025-06-18', '--port', '8898',
                    '--streamableHttpPath', '/mcp', '--healthEndpoint', '/health', '--logLevel', 'none'],
        'volumes': [f'{host_workspace}:{container_workspace}:ro'],
        'networks': ['private'], 'read_only': True, 'init': True, 'cap_drop': ['ALL'], 'security_opt': ['no-new-privileges:true'],
        'healthcheck': {'test': ['CMD', 'node', '-e', "fetch('http://127.0.0.1:8898/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"],
                        'interval': '5s', 'timeout': '3s', 'retries': 10}}
    attack_token = configure_attack_fixture(services, credentials)
    attack_config = {'url': 'https://localhost:18443/mcp',
                     'headers': {'Authorization': 'Bearer ' + attack_token},
                     'ca_certificate': str(STATE / 'tls/fullchain.pem')}
    (STATE / 'attack-client.json').write_text(json.dumps(attack_config, indent=2) + '\n')
    (STATE / 'attack-client.json').chmod(0o600)
    (STATE / 'gateway-clients.json').write_text(json.dumps(credentials))
    (STATE / 'gateway-clients.json').chmod(0o644)
    (STATE / 'override.json').write_text(json.dumps({'services': services}))
    base = ['docker', 'compose', '-p', PROJECT, '-f', str(REPO / 'docker-compose.yml'), '-f', str(STATE / 'override.json')]
    (STATE / 'compose.json').write_text(run(base + ['config', '--format', 'json']))
    management = '#!/bin/sh\nset -eu\nexec docker compose -p ' + PROJECT + ' -f ' + shlex.quote(str(STATE / 'compose.json')) + ' "$@"\n'
    (STATE / 'manage.sh').write_text(management)
    (STATE / 'manage.sh').chmod(0o700)
    run([str(STATE / 'manage.sh'), 'up', '-d', '--no-build', '--wait', '--wait-timeout', '180'])
    print('Deployment ready: https://localhost:18443/mcp')
    print('Private configuration directory: ' + str(STATE))


if __name__ == '__main__':
    main()
