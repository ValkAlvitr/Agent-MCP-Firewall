import sys,os,json,subprocess
from pathlib import Path
root=Path('/mnt/g/innovation/innovation')
python='/tmp/traceguard-regression-venv/bin/python'
code="""
import sys
from pathlib import Path
from demo.security_acceptance import run
mode=sys.argv.pop(1)
if mode=='policy-native':
    source=Path(run.__file__).read_text()
    old="policy = REPO / 'policies/default.yaml'"
    new="policy = root / 'policy.yaml'; policy.write_bytes((REPO / 'policies/default.yaml').read_bytes())"
    assert source.count(old)==1
    exec(compile(source.replace(old,new),run.__file__,'exec'),run.__dict__)
run.main()
"""
for label,mode in [('policy-native-a','policy-native'),('mounted-4-final','original'),('policy-native-b','policy-native')]:
    out=root/'reports'/f'p95-recheck-{label}-20260920.json'
    cmd=[python,'-c',code,mode,'--pg-bin','/tmp/traceguard-acceptance-binaries/root/usr/lib/postgresql/16/bin','--nginx','/tmp/traceguard-acceptance-binaries/root/usr/sbin/nginx','--library-path','/tmp/traceguard-acceptance-binaries/root/usr/lib/x86_64-linux-gnu','--load-smoke','--audit-pool-size','4','--load-requests','1000','--out',str(out)]
    with open('/tmp/traceguard-p95-'+label+'.log','w') as log:
        p=subprocess.run(cmd,cwd=root,env={**os.environ,'PATH':'/tmp/traceguard-regression-venv/bin:'+os.environ['PATH']},stdout=log,stderr=subprocess.STDOUT)
    if p.returncode:raise SystemExit('Acceptance failed: '+label)
    r=json.loads(out.read_text());r['experiment']={'label':label,'source_location':'mounted_workspace','policy_location':'native_private_runtime_copy' if mode=='policy-native' else 'mounted_workspace','profiler_enabled':False,'production_source_changed':False,'runner_override':'policy file copied byte-for-byte to private runtime directory' if mode=='policy-native' else None}
    out.write_text(json.dumps(r,indent=2)+'\n')
    print(label,json.dumps(r['load_smoke']),flush=True)
