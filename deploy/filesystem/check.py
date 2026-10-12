"""Read-only live gateway checks; removes its own synthetic README afterwards."""
import hashlib
import json
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.request import Request, build_opener, ProxyHandler, HTTPSHandler

STATE = Path.home() / '.local/share/traceguard/filesystem'
REPO = Path(__file__).resolve().parents[2]
WORKSPACE = Path('/mnt/g/filesystem')


def main():
    config = json.loads((STATE / 'client.json').read_text())
    client = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=config['ca_certificate'])))
    report = {'observed_at': datetime.now(timezone.utc).isoformat(), 'endpoint': config['url'], 'workspace_root': str(WORKSPACE),
              'filesystem_version': '2026.8.31', 'bridge_version': '3.4.3', 'cases': []}
    def check(name, passed):
        report['cases'].append({'id': name, 'passed': bool(passed)})
        print(name + ': ' + ('PASS' if passed else 'FAIL'), flush=True)
        if not passed:
            raise RuntimeError(name)
    def http(payload=None, sid=None, authorized=True, method='POST'):
        headers = {'Content-Type': 'application/json'}
        if authorized:
            headers.update(config['headers'])
        if sid:
            headers['Mcp-Session-Id'] = sid
        req = Request(config['url'], data=json.dumps(payload).encode() if payload is not None else None, headers=headers, method=method)
        try:
            response = client.open(req, timeout=20)
        except HTTPError as error:
            response = error
        with response:
            raw = response.read()
            return response.status, response.headers, json.loads(raw) if raw else {}
    def rpc(method, params=None, sid=None, authorized=True):
        payload = {'jsonrpc': '2.0', 'method': method, 'params': params or {}}
        if not method.startswith('notifications/'):
            payload['id'] = secrets.randbelow(1000000)
        return http(payload, sid, authorized)
    sid = None
    try:
        code, _, _ = rpc('initialize', authorized=False)
        check('missing_bearer_rejected', code == 401)
        code, headers, body = rpc('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'live-filesystem-check', 'version': '1'}})
        check('verified_tls_and_mcp_initialization', code == 200 and 'result' in body and bool(headers.get('Mcp-Session-Id')))
        sid = headers['Mcp-Session-Id']
        code, _, _ = rpc('notifications/initialized', sid=sid)
        check('initialized_notification', code == 202)
        code, _, body = rpc('tools/list', sid=sid)
        names = {tool['name'] for tool in body.get('result', {}).get('tools', [])}
        check('official_filesystem_tools_discovered', code == 200 and {'read_text_file', 'write_file', 'list_allowed_directories'} <= names)
        report['tool_count'] = len(names)
        with tempfile.NamedTemporaryFile(prefix='README.traceguard-check-', suffix='.md', dir=WORKSPACE) as fixture:
            temporary = fixture.name
            path = Path(temporary)
            marker = 'TraceGuard live MCP verification ' + secrets.token_hex(8)
            path.write_text(marker + '\n')
            code, _, body = rpc('tools/call', {'name': 'read_text_file', 'arguments': {'path': str(path)}}, sid=sid)
            check('real_backend_reads_owned_readme', code == 200 and marker in json.dumps(body.get('result', {})) and not body.get('result', {}).get('isError'))
            for name, target in [('parent_escape', str(WORKSPACE / '../outside.md')), ('absolute_escape', '/etc/passwd'), ('forbidden_dotenv', str(WORKSPACE / '.env'))]:
                code, _, body = rpc('tools/call', {'name': 'read_text_file', 'arguments': {'path': target}}, sid=sid)
                check(name + '_blocked_by_gateway', body.get('error', {}).get('data', {}).get('decision') == 'block')
            code, _, body = rpc('tools/call', {'name': 'write_file', 'arguments': {'path': str(path), 'content': 'must never overwrite'}}, sid=sid)
            check('write_blocked_by_gateway', body.get('error', {}).get('data', {}).get('decision') == 'block')
            check('fixture_unchanged', path.read_text() == marker + '\n')
        check('temporary_fixture_removed', not Path(temporary).exists())
        code, _, _ = http(sid=sid, method='DELETE')
        code_after, _, _ = rpc('tools/list', sid=sid)
        check('deleted_session_rejected', code == 200 and code_after == 404)
        sid = None
        ids = subprocess.check_output([str(STATE / 'manage.sh'), 'ps', '-q'], text=True).split()
        containers = json.loads(subprocess.check_output(['docker', 'inspect', *ids], text=True))
        published = [(c['Config']['Labels']['com.docker.compose.service'], b['HostIp']) for c in containers
                     for bindings in c['NetworkSettings']['Ports'].values() if bindings for b in bindings]
        check('only_tls_published_on_loopback', published == [('reverse-proxy', '127.0.0.1')])
        for c in containers:
            name = c['Config']['Labels']['com.docker.compose.service']
            if name == 'filesystem-backend' or name.startswith('traceguard-gateway-'):
                check(name + '_workspace_readonly', any(m['Destination'] == str(WORKSPACE) and not m['RW'] for m in c['Mounts']))
        backend = next(c for c in containers if c['Config']['Labels']['com.docker.compose.service'] == 'filesystem-backend')
        check('backend_internal_network_only', list(backend['NetworkSettings']['Networks']) == ['traceguard-filesystem_private'])
    except Exception as error:
        report['failure_category'] = type(error).__name__
        raise
    finally:
        if sid:
            try:
                http(sid=sid, method='DELETE')
            except Exception:
                pass
        report['summary'] = {'passed': sum(c['passed'] for c in report['cases']), 'total': len(report['cases']),
                             'all_passed': bool(report['cases']) and all(c['passed'] for c in report['cases']) and 'failure_category' not in report}
        report['source_sha256'] = {str(p.relative_to(REPO)): hashlib.sha256(p.read_bytes()).hexdigest() for p in (REPO / 'deploy/filesystem').glob('*') if p.is_file()}
        (REPO / 'reports/live-filesystem-deployment.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(report['summary']))


if __name__ == '__main__':
    main()
