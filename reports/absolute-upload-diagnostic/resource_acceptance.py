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
    shutil.copyfile(HERE/'resource_probe.py',root/'demo/security_acceptance/resource_probe.py')
    injection='''        from demo.security_acceptance.resource_probe import run as probe_resources
        from demo.security_acceptance.load import run_load
        report['upload_resources'] = probe_resources(processes=processes, port=tls_port, cert=cert, token=tokens['docs'], calls=calls,
            recover=lambda: run_load(base=f'https://localhost:{tls_port}', cert=cert, token=tokens['docs'], requests_per_session=5))
        check('absolute_upload_resource_recovery', True)
'''
    new=new.replace('        if args.load_smoke or args.database_restart:',injection+'        if args.load_smoke or args.database_restart:')
    assert new!=old
    runner.write_text(new)
    (HERE/'resource-acceptance-runner.patch').write_text(''.join(difflib.unified_diff(old.splitlines(True),new.splitlines(True),fromfile='a/demo/security_acceptance/run.py',tofile='b/demo/security_acceptance/run.py')))
    env={**os.environ,'PYTHONPATH':str(root),'PATH':str(Path(PYTHON).parent)+':'+os.environ['PATH']}
    out=REPO/'reports/absolute-upload-resource-acceptance-20260921.json'
    with open('/tmp/traceguard-upload-resource-acceptance.log','w') as log:
        result=subprocess.run([PYTHON,'-m','demo.security_acceptance.run','--pg-bin','/tmp/traceguard-acceptance-binaries/root/usr/lib/postgresql/16/bin','--nginx','/tmp/traceguard-acceptance-binaries/root/usr/sbin/nginx','--library-path','/tmp/traceguard-acceptance-binaries/root/usr/lib/x86_64-linux-gnu','--load-smoke','--audit-pool-size','4','--load-requests','100','--out',str(out)],cwd=root,env=env,stdout=log,stderr=subprocess.STDOUT)
    if out.exists():print(json.dumps(json.loads(out.read_text()).get('summary')),flush=True)
    raise SystemExit(result.returncode)
