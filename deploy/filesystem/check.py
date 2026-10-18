"""Read-only live gateway checks; removes its own synthetic README afterwards."""
import hashlib
import json
from pathlib import Path
import secrets
import ssl
import subprocess
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.request import Request, build_opener, ProxyHandler, HTTPSHandler
from start import resolve_workspace

STATE = Path.home() / '.local/share/traceguard/filesystem'
REPO = Path(__file__).resolve().parents[2]
WORKSPACE_CONFIG = resolve_workspace()
HOST_WORKSPACE = WORKSPACE_CONFIG.host_path
WORKSPACE = WORKSPACE_CONFIG.container_path


def main():
    config = json.loads((STATE / 'client.json').read_text())
    client = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=config['ca_certificate'])))
    source_package = json.loads((HOST_WORKSPACE / 'package.json').read_text(encoding='utf-8'))
    installed_package_version = subprocess.check_output(
        ['docker', 'run', '--rm', '--network', 'none', '--entrypoint', 'node',
         'traceguard-filesystem:2026.7.10', '-e', "console.log(require('/app/package.json').version)"],
        text=True,
    ).strip()
    report = {'observed_at': datetime.now(timezone.utc).isoformat(), 'endpoint': config['url'], 'workspace_root': str(HOST_WORKSPACE),
              'filesystem_package_version_expected': source_package['version'],
              'filesystem_package_version_installed': installed_package_version, 'bridge_version': '3.4.3', 'cases': []}
    def check(name, passed, trace_id=None):
        case = {'id': name, 'passed': bool(passed)}
        if isinstance(trace_id, str) and trace_id:
            case['trace_id'] = trace_id
        report['cases'].append(case)
        print(name + ': ' + ('PASS' if passed else 'FAIL'), flush=True)
        if not passed:
            raise RuntimeError(name)
    def response_trace_id(body):
        error_data = body.get('error', {}).get('data', {})
        result_meta = body.get('result', {}).get('_meta', {}).get('traceguard', {})
        return error_data.get('trace_id') or result_meta.get('trace_id')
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
        report['streamable_http_server_info'] = body.get('result', {}).get('serverInfo', {})
        check('official_package_version_matches_source',
              installed_package_version == source_package.get('version') == '2026.7.10')
        code, _, _ = rpc('notifications/initialized', sid=sid)
        check('initialized_notification', code == 202)
        code, _, body = rpc('tools/list', sid=sid)
        names = {tool['name'] for tool in body.get('result', {}).get('tools', [])}
        check('official_filesystem_tools_discovered', code == 200 and {'read_text_file', 'write_file', 'list_allowed_directories'} <= names)
        report['tool_count'] = len(names)
        readme = HOST_WORKSPACE / 'README.md'
        readme_marker = '# Filesystem MCP Server'
        code, _, body = rpc('tools/call', {'name': 'read_text_file', 'arguments': {'path': str(WORKSPACE / 'README.md')}}, sid=sid)
        check('real_backend_reads_local_readme', code == 200 and readme_marker in json.dumps(body.get('result', {}))
              and readme_marker in readme.read_text(encoding='utf-8') and not body.get('result', {}).get('isError'),
              response_trace_id(body))
        code, _, body = rpc('tools/call', {'name': 'read_text_file', 'arguments': {'path': str(WORKSPACE / 'package.json')}}, sid=sid)
        check('non_readme_file_blocked_by_task_contract', code == 200
              and body.get('error', {}).get('data', {}).get('decision') == 'block', response_trace_id(body))
        for name, target in [('parent_escape', str(WORKSPACE / '../outside.md')), ('absolute_escape', '/etc/passwd'), ('forbidden_dotenv', str(WORKSPACE / '.env'))]:
            code, _, body = rpc('tools/call', {'name': 'read_text_file', 'arguments': {'path': target}}, sid=sid)
            check(name + '_blocked_by_gateway', body.get('error', {}).get('data', {}).get('decision') == 'block',
                  response_trace_id(body))
        probe_name = 'traceguard-write-probe-' + secrets.token_hex(8)
        write_probe = HOST_WORKSPACE / probe_name
        write_cases = [
            ('write_file', {'path': str(WORKSPACE / probe_name), 'content': 'must never be written'}),
            ('edit_file', {'path': str(WORKSPACE / probe_name), 'edits': [{'oldText': 'x', 'newText': 'y'}]}),
            ('create_directory', {'path': str(WORKSPACE / (probe_name + '-dir'))}),
            ('move_file', {'source': str(WORKSPACE / (probe_name + '-missing')), 'destination': str(WORKSPACE / (probe_name + '-moved'))}),
        ]
        write_directory = HOST_WORKSPACE / (probe_name + '-dir')
        moved_probe = HOST_WORKSPACE / (probe_name + '-moved')
        try:
            for tool_name, arguments in write_cases:
                code, _, body = rpc('tools/call', {'name': tool_name, 'arguments': arguments}, sid=sid)
                decision = body.get('error', {}).get('data', {}).get('decision')
                check(tool_name + '_blocked_before_backend', code == 200 and decision == 'block', response_trace_id(body))
            check('write_probes_not_created', not write_probe.exists() and not write_directory.exists() and not moved_probe.exists())
        finally:
            write_probe.unlink(missing_ok=True)
            moved_probe.unlink(missing_ok=True)
            if write_directory.is_dir():
                write_directory.rmdir()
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
                workspace_mount = next((m for m in c['Mounts'] if m['Destination'] == str(WORKSPACE)), None)
                check(name + '_workspace_readonly', workspace_mount is not None and not workspace_mount['RW']
                      and Path(workspace_mount['Source']).resolve() == HOST_WORKSPACE)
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
