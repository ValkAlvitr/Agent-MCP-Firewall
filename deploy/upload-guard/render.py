"""Render a standalone, experimental Compose candidate; never deploy it."""
import argparse
import copy
from pathlib import Path
import yaml

REPO = Path(__file__).resolve().parents[2]


def render(output):
    output = Path(output).resolve()
    if "$" in str(output):
        raise ValueError("Output path must not contain Compose interpolation markers")
    base = yaml.safe_load((REPO / 'docker-compose.yml').read_text())
    candidate = copy.deepcopy(base)
    services = candidate['services']
    for name, service in services.items():
        if name.startswith('traceguard-gateway-'):
            service.setdefault('environment', {})[
                'TRACEGUARD_GATEWAY_METRICS_ALLOW_CIDRS'
            ] = '${TRACEGUARD_GATEWAY_METRICS_ALLOW_CIDRS:-}'
    proxy = services['reverse-proxy']
    published = proxy.pop('ports')
    proxy['networks'] = {'upload_hop': {'ipv4_address': '172.30.254.3'}, 'private': {}}
    proxy['volumes'] = [entry for entry in proxy['volumes'] if 'traceguard.conf:' not in entry]
    def bind(source, target):
        return {'type': 'bind', 'source': source, 'target': target,
                'read_only': True, 'bind': {'create_host_path': False}}

    proxy['volumes'].append(bind(str(output / 'nginx.conf'), '/etc/nginx/nginx.conf'))
    services['upload-guard'] = {
        'image': '${TRACEGUARD_UPLOAD_IMAGE:?Set a qualified HAProxy 2.8 image digest}',
        'ports': published,
        'command': ['haproxy', '-W', '-db', '-f', '/usr/local/etc/haproxy/haproxy.cfg'],
        'volumes': [bind(str(output / 'haproxy.cfg'), '/usr/local/etc/haproxy/haproxy.cfg'),
                    bind('${TRACEGUARD_UPLOAD_TLS_BUNDLE:?Set absolute PEM certificate and key bundle path}', '/run/upload-guard/frontend.pem'),
                    bind('${TRACEGUARD_UPLOAD_UPSTREAM_CA:?Set absolute Nginx CA file path}', '/run/upload-guard/upstream-ca.pem')],
        'environment': {'TRACEGUARD_UPLOAD_UPSTREAM_NAME': '${TRACEGUARD_UPLOAD_UPSTREAM_NAME:?Set certificate DNS name}'},
        'mem_limit': '${TRACEGUARD_UPLOAD_MEMORY_LIMIT:?Set memory limit after cgroup qualification}',
        'read_only': True,
        'restart': 'on-failure:3',
        'security_opt': ['no-new-privileges:true'],
        'cap_drop': ['ALL'],
        'networks': {'edge': {}, 'upload_hop': {'ipv4_address': '172.30.254.2'}},
        'depends_on': {'reverse-proxy': {'condition': 'service_started'}},
    }
    candidate['networks']['upload_hop'] = {'internal': True, 'ipam': {'config': [{'subnet': '172.30.254.0/29'}]}}
    original_nginx = (REPO / 'deploy/nginx/traceguard.conf').read_text()
    if original_nginx.count('listen 8443 ssl;') != 1:
        raise ValueError('Expected exactly one edge TLS listener; review candidate generation')
    nginx = original_nginx.replace(
        'listen 8443 ssl;', 'listen 172.30.254.3:8443 ssl proxy_protocol;\n    set_real_ip_from 172.30.254.2;\n    real_ip_header proxy_protocol;')
    haproxy = (REPO / 'deploy/upload-guard/haproxy.cfg').read_text()
    # Semantic checks on the unmerged model, not string searches for port values.
    if [name for name, svc in services.items() if svc.get('ports')] != ['upload-guard']:
        raise ValueError('Only upload-guard may publish ports')
    if any(svc.get('network_mode') == 'host' for svc in services.values()):
        raise ValueError('Host networking bypasses candidate ingress')
    if [name for name, svc in services.items() if 'upload_hop' in svc.get('networks', [])] != ['reverse-proxy', 'upload-guard']:
        raise ValueError('Untrusted service joins the upload hop')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'compose.yaml').write_text(yaml.safe_dump(candidate, sort_keys=False))
    (output / 'nginx.conf').write_text(nginx)
    (output / 'haproxy.cfg').write_text(haproxy)
    return candidate


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    render(args.out.resolve())
    print('Standalone candidate rendered; not deployed or container-qualified.')
