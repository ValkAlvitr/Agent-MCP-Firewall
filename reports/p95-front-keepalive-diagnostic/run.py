"""Validate only ingress keepalive; preserve backend isolation implementation."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

REPO=Path(__file__).resolve().parents[2]
PYTHON='/tmp/traceguard-regression-venv/bin/python'
text=(REPO/'reports/p95-keepalive-diagnostic/client-upstream-a.patch').read_text()
selected=''.join('--- a/'+part for part in text.split('--- a/')[1:] if part.splitlines()[0] in ['traceguard/gateway_http.py','deploy/nginx/traceguard.conf'])
patch=Path(__file__).with_name('front-only.patch');patch.write_text(selected)
with tempfile.TemporaryDirectory(prefix='traceguard-front-keepalive-') as directory:
    root=Path(directory)
    for name in ['traceguard','demo','policies','tests','deploy']:
        shutil.copytree(REPO/name,root/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc','.env','.env.live-mcp'))
    applied=subprocess.run(['patch','-p1','-i',str(patch)],cwd=root,capture_output=True,text=True)
    if applied.returncode:raise SystemExit('candidate patch failed')
    shutil.copyfile(Path(__file__).with_name('test_front_keepalive.py'),root/'tests/test_front_keepalive.py')
    adapter=root/'traceguard/mcp_http_adapters.py'
    assert adapter.read_bytes()==(REPO/'traceguard/mcp_http_adapters.py').read_bytes()
    assert 'max_keepalive_connections=0' in adapter.read_text()
    env={**os.environ,'PYTHONPATH':str(root),'PATH':str(Path(PYTHON).parent)+':'+os.environ['PATH']}
    command=[PYTHON,'-m','unittest','tests.test_front_keepalive','tests.test_gateway_http','tests.test_mcp_http_adapters','tests.test_mcp_http_resilience','-v']
    log_path=Path('/tmp/traceguard-front-keepalive-tests.log')
    with log_path.open('w') as log:
        result=subprocess.run(command,cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT)
    raw=log_path.read_text();m=re.search(r'Ran (\d+) tests in ([0-9.]+)s',raw)
    summary={'schema_version':'front_keepalive_validation.v1','candidate':'front-only.patch','production_source_changed':False,
             'backend_adapter_unchanged':True,'backend_adapter_sha256':hashlib.sha256(adapter.read_bytes()).hexdigest(),
             'regression':{'returncode':result.returncode,'run':int(m[1]) if m else None,'elapsed_seconds':float(m[2]) if m else None,
               'failures':re.findall(r'^(?:FAIL|ERROR): (.+)$',raw,re.M),'log_sha256':hashlib.sha256(raw.encode()).hexdigest()},
             'candidate_gateway_sha256':hashlib.sha256((root/'traceguard/gateway_http.py').read_bytes()).hexdigest(),
             'candidate_nginx_sha256':hashlib.sha256((root/'deploy/nginx/traceguard.conf').read_bytes()).hexdigest()}
    out=REPO/'reports/p95-front-keepalive-validation-20260920.json'
    out.write_text(json.dumps(summary,indent=2)+'\n')
    if result.returncode:raise SystemExit('candidate regression failed')
    acceptance=REPO/'reports/p95-front-keepalive-restart-20260920.json'
    command=[PYTHON,'-m','demo.security_acceptance.run','--pg-bin','/tmp/traceguard-acceptance-binaries/root/usr/lib/postgresql/16/bin',
             '--nginx','/tmp/traceguard-acceptance-binaries/root/usr/sbin/nginx','--library-path','/tmp/traceguard-acceptance-binaries/root/usr/lib/x86_64-linux-gnu',
             '--load-smoke','--audit-pool-size','4','--load-requests','1000','--database-restart','--out',str(acceptance)]
    with open('/tmp/traceguard-front-keepalive-acceptance.log','w') as log:
        result=subprocess.run(command,cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT)
    summary['restart_acceptance_returncode']=result.returncode
    summary['restart_acceptance_report']=str(acceptance.relative_to(REPO))
    out.write_text(json.dumps(summary,indent=2)+'\n')
    if result.returncode:raise SystemExit('restart acceptance failed')
    print(json.dumps(summary),flush=True)
