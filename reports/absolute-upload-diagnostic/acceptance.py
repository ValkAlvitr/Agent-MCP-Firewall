"""Wrap the existing real PostgreSQL acceptance in a disposable frontend chain."""
import difflib,json,os,shutil,subprocess,tempfile
from pathlib import Path
REPO=Path(__file__).resolve().parents[2]
HERE=Path(__file__).resolve().parent
PYTHON='/tmp/traceguard-regression-venv/bin/python'
with tempfile.TemporaryDirectory(prefix='traceguard-upload-acceptance-') as directory:
    root=Path(directory)
    for name in ['traceguard','demo','policies','tests','deploy']:
        shutil.copytree(REPO/name,root/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc','.env','.env.live-mcp'))
    runner=root/'demo/security_acceptance/run.py';old=runner.read_text()
    new=old.replace("        config = (REPO / 'deploy/nginx/traceguard.conf').read_text()", "        with socket.socket() as reserved:\n            reserved.bind(('127.0.0.1', 0))\n            nginx_port = reserved.getsockname()[1]\n        config = (REPO / 'deploy/nginx/traceguard.conf').read_text()")
    new=new.replace("f'listen 127.0.0.1:{tls_port} ssl;'", "f'listen 127.0.0.1:{nginx_port} ssl proxy_protocol;\\n set_real_ip_from 127.0.0.1;\\n real_ip_header proxy_protocol;'")
    new=new.replace('        wait_port(tls_port)\n', '        wait_port(nginx_port)\n'+(HERE/'acceptance_frontend.py.txt').read_text())
    assert new!=old
    runner.write_text(new)
    (HERE/'acceptance-runner.patch').write_text(''.join(difflib.unified_diff(old.splitlines(True),new.splitlines(True),fromfile='a/demo/security_acceptance/run.py',tofile='b/demo/security_acceptance/run.py')))
    env={**os.environ,'PYTHONPATH':str(root),'PATH':str(Path(PYTHON).parent)+':'+os.environ['PATH']}
    out=REPO/'reports/absolute-upload-postgres-acceptance-20260921.json'
    with open('/tmp/traceguard-upload-postgres-acceptance.log','w') as log:
        result=subprocess.run([PYTHON,'-m','demo.security_acceptance.run','--pg-bin','/tmp/traceguard-acceptance-binaries/root/usr/lib/postgresql/16/bin','--nginx','/tmp/traceguard-acceptance-binaries/root/usr/sbin/nginx','--library-path','/tmp/traceguard-acceptance-binaries/root/usr/lib/x86_64-linux-gnu','--load-smoke','--audit-pool-size','4','--load-requests','1000','--database-restart','--out',str(out)],cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT)
    if out.exists():print(json.dumps(json.loads(out.read_text()).get('summary')),flush=True)
    raise SystemExit(result.returncode)
