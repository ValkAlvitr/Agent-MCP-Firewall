"""Reversed-order transport reuse comparison in disposable native copies."""
import difflib
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

REPO=Path(__file__).resolve().parents[2]
PYTHON='/tmp/traceguard-regression-venv/bin/python'
parser=argparse.ArgumentParser()
parser.add_argument('--client-keepalive',action='store_true')
args=parser.parse_args()
with tempfile.TemporaryDirectory(prefix='traceguard-keepalive-') as directory:
    root=Path(directory)
    for name in ['traceguard','demo','policies','tests','deploy']:
        shutil.copytree(REPO/name,root/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc','.env','.env.live-mcp'))
    shutil.copyfile(Path(__file__).with_name('count_gateway.py'),root/'demo/security_acceptance/profile_gateway.py')
    backend=root/'demo/security_acceptance/backend.py'
    gateway=root/'traceguard/gateway_http.py'
    nginx=root/'deploy/nginx/traceguard.conf'
    adapter=root/'traceguard/mcp_http_adapters.py'
    adapter_original=adapter.read_text()
    if args.client_keepalive:
        assert adapter_original.count('max_keepalive_connections=0')==1
        adapter.write_text(adapter_original.replace('max_keepalive_connections=0','max_keepalive_connections=1'))
    backend_original=backend.read_text()
    gateway_original=gateway.read_text()
    nginx_original=nginx.read_text()
    backend_base=backend_original.replace('    sessions = set()', '    connection_counter = 0\n    sessions = set()')
    backend_base=backend_base.replace('    class Handler(BaseHTTPRequestHandler):', '''    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            nonlocal connection_counter
            super().setup()
            with lock:
                connection_counter += 1
                self.connection_sequence = connection_counter
''')
    backend_base=backend_base.replace("row = {'tool': tool,", "row = {'connection_sequence': self.connection_sequence, 'tool': tool,")
    runner=root/'demo/security_acceptance/run.py'
    runner.write_text(runner.read_text().replace("load['backend_execution_delta'] = len(calls()) - before",
        "load['backend_execution_delta'] = len(calls()) - before\n            load['backend_connections_used_for_reads'] = len({row['connection_sequence'] for row in calls()[before:]})"))
    variants=[('baseline-a',False,False),('backend-a',True,False),('upstream-a',False,True),('both-a',True,True),
              ('both-b',True,True),('upstream-b',False,True),('backend-b',True,False),('baseline-b',False,False)]
    if args.client_keepalive:
        variants=[('client-upstream-a',False,True),('client-backend-a',True,False),('client-both-a',True,True),
                  ('client-both-b',True,True),('client-backend-b',True,False),('client-upstream-b',False,True)]
    for label, backend_reuse, upstream_reuse in variants:
        b=backend_base
        if backend_reuse:
            b=b.replace('import secrets','import secrets\nimport socket')
            b=b.replace('    class Handler(BaseHTTPRequestHandler):','    class Handler(BaseHTTPRequestHandler):\n        protocol_version = "HTTP/1.1"')
            b=b.replace('            super().setup()', '            super().setup()\n            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)\n            self.connection.settimeout(5)')
        backend.write_text(b)
        g=gateway_original
        n=nginx_original
        if upstream_reuse:
            g=g.replace('import secrets','import secrets\nimport socket')
            g=g.replace('        protocol_version = "HTTP/1.1"', '''        protocol_version = "HTTP/1.1"
        def setup(self):
            super().setup()
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.connection.settimeout(5)''')
            g=g.replace('            self.send_header("Connection", "close")', '''            keep_alive = self.command == "POST" and status in {200, 202} and not self.close_connection
            self.send_header("Connection", "keep-alive" if keep_alive else "close")''')
            g=g.replace('            self.close_connection = True','            self.close_connection = not keep_alive')
            # Install the cache after selecting the non-default balancing method.
            n=n.replace('    server traceguard-gateway-3:8080;', '    server traceguard-gateway-3:8080;\n    keepalive 16;\n    keepalive_timeout 5s;\n    keepalive_requests 10000;')
            n=n.replace('      proxy_pass http://traceguard_gateways/mcp;', '      proxy_pass http://traceguard_gateways/mcp;\n      proxy_http_version 1.1;\n      proxy_set_header Connection "";')
        gateway.write_text(g)
        nginx.write_text(n)
        patch=[]
        for path,old,new in [('demo/security_acceptance/backend.py',backend_original,b),('traceguard/gateway_http.py',gateway_original,g),('deploy/nginx/traceguard.conf',nginx_original,n),('traceguard/mcp_http_adapters.py',adapter_original,adapter.read_text())]:
            patch.extend(difflib.unified_diff(old.splitlines(True),new.splitlines(True),fromfile='a/'+path,tofile='b/'+path))
        (REPO/'reports/p95-keepalive-diagnostic'/f'{label}.patch').write_text(''.join(patch))
        output=REPO/'reports'/f'p95-keepalive-{label}-20260920.json'
        command=[PYTHON,'-m','demo.security_acceptance.run','--pg-bin','/tmp/traceguard-acceptance-binaries/root/usr/lib/postgresql/16/bin',
                 '--nginx','/tmp/traceguard-acceptance-binaries/root/usr/sbin/nginx','--library-path','/tmp/traceguard-acceptance-binaries/root/usr/lib/x86_64-linux-gnu',
                 '--load-smoke','--audit-pool-size','4','--load-requests','1000','--profile-gateway','--out',str(output)]
        with open('/tmp/traceguard-keepalive-'+label+'.log','w') as log:
            result=subprocess.run(command,cwd=root,env={**os.environ,'PYTHONPATH':str(root),'PATH':str(Path(PYTHON).parent)+':'+os.environ['PATH']},stdout=log,stderr=subprocess.STDOUT)
        if result.returncode:raise SystemExit('acceptance failed: '+label)
        r=json.loads(output.read_text())
        r['experiment']={'label':label,'source_location':'native temporary copy','backend_http11_nodelay':backend_reuse,
                         'httpx_max_keepalive_connections':1 if args.client_keepalive else 0,
                         'nginx_and_successful_gateway_post_keepalive_nodelay':upstream_reuse,
                         'production_source_changed':False,'gateway_counters_scope':'since security-check gateway restart; includes discovery, warmup, cleanup and a few security requests',
                         'backend_counter_scope':'distinct TCP connections serving measured tool reads plus warmup'}
        r['timing_scope']='TCP accept counters only, no per-stage timer'
        r['source_sha256']['traceguard/mcp_http_adapters.py']=hashlib.sha256(adapter.read_bytes()).hexdigest()
        output.write_text(json.dumps(r,indent=2)+'\n')
        print(label,'P95',r['load_smoke']['p95_ms'],'backend connections',r['load_smoke']['backend_connections_used_for_reads'],r['summary'],flush=True)
