"""Read-only capability and Compose topology audit. Never emits environment values."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import sys
import yaml

REPO = Path(__file__).resolve().parents[2]
compose_file = REPO / 'docker-compose.yml'
compose = yaml.safe_load(compose_file.read_text())
services = compose['services']
socket_paths = ['/var/run/docker.sock', f'/run/user/{os.getuid()}/docker.sock',
                f'/run/user/{os.getuid()}/podman/podman.sock']
sockets = []
for path in socket_paths:
    try:
        if not stat.S_ISSOCK(os.stat(path).st_mode):
            continue
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(1)
            probe.connect(path)
        sockets.append(path)
    except OSError:
        pass
cgroups = []
for line in Path('/proc/self/cgroup').read_text().splitlines():
    _, controllers, relative = line.split(':', 2)
    if 'memory' in controllers.split(','):
        cgroups.append(Path('/sys/fs/cgroup/memory') / relative.lstrip('/'))
    elif controllers == '':
        cgroups.append(Path('/sys/fs/cgroup') / relative.lstrip('/'))
report = {
    'schema_version': 'container_boundary_audit.v1',
    'scope': 'Read-only static Compose topology and local runtime capability check; no deployment or OOM test',
    'runtime': {'docker_cli': bool(shutil.which('docker')), 'podman_cli': bool(shutil.which('podman')),
                'reachable_local_container_socket': bool(sockets),
                'memory_cgroup_directory_writable': any(os.access(p, os.W_OK) for p in cgroups)},
    'networks': {name: {'internal': bool(value.get('internal', False))} for name, value in compose['networks'].items()},
    'services': {},
    'published_port_services': [],
    'shared_network_peers': {},
    'compose_sha256': hashlib.sha256(compose_file.read_bytes()).hexdigest(),
}
for name, value in services.items():
    networks = list(value.get('networks', ['default']))
    report['services'][name] = {'networks': networks, 'publishes_ports': bool(value.get('ports')),
                               'host_network': value.get('network_mode') == 'host',
                               'memory_limit_declared': bool(value.get('mem_limit') or value.get('deploy', {}).get('resources', {}).get('limits', {}).get('memory'))}
    if value.get('ports'):
        report['published_port_services'].append(name)
for name in ['reverse-proxy', 'traceguard-gateway-1', 'mcp-backend-proxy']:
    networks = set(report['services'][name]['networks'])
    report['shared_network_peers'][name] = [peer for peer, value in report['services'].items()
                                          if peer != name and networks.intersection(value['networks'])]
report['findings'] = [
    {'id': 'only_nginx_publishes_host_ports', 'passed': report['published_port_services'] == ['reverse-proxy']},
    {'id': 'private_network_internal', 'passed': report['networks']['private']['internal']},
    {'id': 'no_host_network_mode', 'passed': not any(v['host_network'] for v in report['services'].values())},
    {'id': 'haproxy_service_declared', 'passed': any('haproxy' in v.get('image', '').lower() for v in services.values()), 'meaning': 'Image declaration only; does not prove a running deployment'},
    {'id': 'container_memory_limits_verified', 'passed': False, 'meaning': 'No runtime test; current services have no declared memory limits'},
    {'id': 'internal_bypass_prevented', 'passed': False, 'meaning': 'Shared networks provide potential direct paths to gateway listeners; authentication still applies'},
]
report['limitations'] = ['Network membership is potential reachability, not a packet-level probe',
                         'No Docker Compose rendering or runtime test; YAML parsing does not validate Compose merge semantics',
                         'No container OOM, cgroup memory.current, restart, or network firewall evidence',
                         'No memory limit chosen from sampled process RSS']
out = REPO / 'reports/container-boundary-audit-20260921.json'
out.write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps({'runtime': report['runtime'], 'published_port_services': report['published_port_services'],
                  'memory_limits_declared': sum(v['memory_limit_declared'] for v in report['services'].values()),
                  'findings': report['findings']}))
