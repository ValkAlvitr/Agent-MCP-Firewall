"""Validate bounded ingress keepalive in a disposable checkout only."""
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
PYTHON = '/tmp/traceguard-regression-venv/bin/python'
summary = {'schema_version': 'bounded_front_keepalive.v1', 'production_source_changed': False}
with tempfile.TemporaryDirectory(prefix='traceguard-bounded-keepalive-') as directory:
    root = Path(directory)
    for name in ['traceguard', 'demo', 'policies', 'tests', 'deploy']:
        shutil.copytree(REPO/name, root/name, ignore=shutil.ignore_patterns('__pycache__', '*.pyc', '.env', '.env.live-mcp'))
    patches = []
    for name in ['traceguard/gateway_http.py', 'deploy/nginx/traceguard.conf']:
        old = (root/name).read_text()
        if name.endswith('.py'):
            new = old.replace('import secrets\n', 'import secrets\nimport socket\n')
            new = new.replace('            super().setup()\n', '            super().setup()\n            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)\n')
            new = new.replace('            self.send_header("Connection", "close")', '            keep_alive = self.command == "POST" and status in {200, 202} and not self.close_connection\n            self.send_header("Connection", "keep-alive" if keep_alive else "close")')
            new = new.replace('            self.close_connection = True\n', '            self.close_connection = not keep_alive\n')
        else:
            new = old.replace('    server traceguard-gateway-3:8080;\n', '    server traceguard-gateway-3:8080;\n    keepalive 16;\n    keepalive_timeout 5s;\n    keepalive_requests 10000;\n')
            new = new.replace('      proxy_pass http://traceguard_gateways/mcp;\n', '      proxy_pass http://traceguard_gateways/mcp;\n      proxy_http_version 1.1;\n      proxy_set_header Connection "";\n')
        assert new != old
        (root/name).write_text(new)
        patches.extend(difflib.unified_diff(old.splitlines(True), new.splitlines(True), fromfile='a/'+name, tofile='b/'+name))
    (HERE/'candidate.patch').write_text(''.join(patches))
    shutil.copyfile(HERE/'test_front_keepalive.py', root/'tests/test_front_keepalive.py')
    adapter = 'traceguard/mcp_http_adapters.py'
    assert (root/adapter).read_bytes() == (REPO/adapter).read_bytes()
    summary['backend_adapter_unchanged'] = True
    summary['candidate_sha256'] = {name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in ['traceguard/gateway_http.py','deploy/nginx/traceguard.conf',adapter]}
    env = {**os.environ, 'PYTHONPATH':str(root), 'PATH':str(Path(PYTHON).parent)+':'+os.environ['PATH']}
    with open('/tmp/traceguard-bounded-keepalive-tests.log','w') as log:
        result = subprocess.run([PYTHON,'-m','unittest','tests.test_front_keepalive','tests.test_gateway_connection_limits','tests.test_gateway_read_deadlines','tests.test_gateway_http','tests.test_mcp_http_adapters','tests.test_mcp_http_resilience','-q'],cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT)
    raw = Path('/tmp/traceguard-bounded-keepalive-tests.log').read_text()
    match = re.search(r'Ran (\d+) tests in ([0-9.]+)s',raw)
    summary['regression'] = {'returncode':result.returncode,'run':int(match[1]) if match else None,'failures':re.findall(r'^(?:FAIL|ERROR): (.+)$',raw,re.M)}
    out = REPO/'reports/p95-bounded-keepalive-validation-20260921.json'
    out.write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary),flush=True)
    if result.returncode: raise SystemExit('candidate regression failed; inspect /tmp/traceguard-bounded-keepalive-tests.log')
    report = REPO/'reports/p95-bounded-keepalive-acceptance-20260921.json'
    with open('/tmp/traceguard-bounded-keepalive-acceptance.log','w') as log:
        result = subprocess.run([PYTHON,'-m','demo.security_acceptance.run','--pg-bin','/tmp/traceguard-acceptance-binaries/root/usr/lib/postgresql/16/bin','--nginx','/tmp/traceguard-acceptance-binaries/root/usr/sbin/nginx','--library-path','/tmp/traceguard-acceptance-binaries/root/usr/lib/x86_64-linux-gnu','--load-smoke','--audit-pool-size','4','--load-requests','1000','--database-restart','--out',str(report)],cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT)
    summary['acceptance_returncode'] = result.returncode
    summary['acceptance_report'] = str(report.relative_to(REPO))
    out.write_text(json.dumps(summary,indent=2)+'\n')
    if result.returncode: raise SystemExit('candidate acceptance failed')
    print('acceptance complete',flush=True)
